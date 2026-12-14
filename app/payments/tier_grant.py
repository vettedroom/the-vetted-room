"""Issue a tier credential after a paid Creem checkout (demo switch, OFF by default).

READ THIS BEFORE ENABLING
-------------------------
In this product A8/A9 mean "net worth above a threshold, proven by zkTLS"
(see .codebuddy/rules/00-context.md). Treating a **payment** as proof of assets
changes what the credential means and would not survive a due-diligence review.
Therefore this module is deliberately guarded:

* ``CREEM_GRANT_TIER_ON_PAYMENT`` is empty by default -> nothing is issued;
* it only works with a ``creem_test_`` key -> a live key can never buy a tier;
* it does not modify any security-critical file, it only calls their public
  functions (``issue_tier_credential``, ``allocate_status_index_persisted``);
* the placeholder verification session carries ``creem:`` / ``creem_payment:``
  markers so an auditor can tell it was not a real zkTLS verification.

Known deviation: the SD-JWT VC itself still carries the constant
``data_source=zktls_zkme`` claim from the security-critical issuer module,
which we do not change without an explicit diff approval. Disable this switch
before launch and keep A8/A9 issuance exclusive to the zkTLS callback.
"""

from __future__ import annotations

import base64
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.crypto.credential_issuer import issue_tier_credential
from app.crypto.issuer_context import get_issuer_context
from app.crypto.status_list import (
    allocate_status_index_persisted,
    build_status_reference,
)
from app.models.credential import Credential
from app.models.payment import PaymentEvent, PaymentOrder
from app.models.user import User
from app.models.verification_session import VerificationSession
from app.payments.creem_client import is_test_mode

logger = logging.getLogger("vettedroom.creem.grant")

GRANT_EVENT_PREFIX = "grant:"
SOURCE_ACCOUNT_PREFIX = "creem:"
PROOF_PREFIX = "creem_payment:"


def grant_tier() -> str | None:
    tier = (settings.CREEM_GRANT_TIER_ON_PAYMENT or "").strip().upper()
    return tier if tier in ("A8", "A9") else None


def grant_event_id(checkout_id: str) -> str:
    """Idempotency key for a grant, stored in payment_events.event_id."""
    return (GRANT_EVENT_PREFIX + checkout_id)[:128]


def _expiry(sd_jwt: str) -> datetime:
    """Read exp from the issuer-signed JWT; fall back to the configured TTL."""
    try:
        issuer_jwt = sd_jwt.split("~", 1)[0]
        payload = issuer_jwt.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        return datetime.fromtimestamp(float(claims["exp"]), tz=timezone.utc)
    except Exception:  # noqa: BLE001 - best effort, must not block issuance
        return datetime.now(timezone.utc) + timedelta(
            seconds=settings.CREDENTIAL_EXPIRES_IN_S
        )


async def grant_tier_for_paid_order(
    db: AsyncSession, *, order: PaymentOrder, event_id: str
) -> str:
    """Issue a credential inside the webhook's transaction.

    Returns a short status code. Any unexpected exception propagates so the
    caller rolls the whole transaction back and lets Creem retry.

    Idempotency uses ``payment_events`` with ``grant:<checkout_id>``: a manual
    resend from the Creem dashboard carries a *new* event id, but the checkout
    must still produce only one credential.
    """
    tier = grant_tier()
    if tier is None:
        return "disabled"
    if not is_test_mode():
        # ERROR level so the alert handler reports a misconfigured live store.
        logger.error("creem tier grant blocked | reason=live_key tier=%s", tier)
        return "live_blocked"

    checkout_id = str(order.stripe_session_id)
    marker = grant_event_id(checkout_id)
    existing = (
        await db.execute(
            select(PaymentEvent.event_id).where(PaymentEvent.event_id == marker)
        )
    ).scalar_one_or_none()
    if existing is not None:
        return "already_issued"

    if order.user_id is None:
        logger.warning("creem tier grant skipped | reason=no_user")
        return "no_user"

    user = (
        await db.execute(select(User).where(User.id == order.user_id))
    ).scalar_one_or_none()
    if user is None or not (user.holder_public_jwk or "").strip():
        # The holder key is created at Passkey enrollment; without it a VC
        # cannot be key-bound. Do not fabricate one.
        logger.warning("creem tier grant skipped | reason=no_holder_key")
        return "no_holder_key"

    # Placeholder verification session. The existing CHECK constraint only
    # allows zkTLS data sources, so the origin is recorded explicitly in
    # zkme_account / proof_hash instead of pretending a proof was verified.
    session = VerificationSession(
        id=uuid.uuid4(),
        user_id=user.id,
        target_tier=tier,
        data_source="zktls_primus",
        zkme_account=(SOURCE_ACCOUNT_PREFIX + checkout_id)[:256],
        result="passed",
        proof_hash=(PROOF_PREFIX + event_id)[:256],
        concluded_at=func.now(),
    )
    db.add(session)
    await db.flush()  # credentials.session_id has a FK to this row

    credential_id = uuid.uuid4()
    signing_key, issuer_did = get_issuer_context()
    index = await allocate_status_index_persisted(db, str(credential_id))
    sd_jwt = issue_tier_credential(
        tier=tier,
        holder_jwk=json.loads(user.holder_public_jwk),
        signing_key=signing_key,
        status_reference=build_status_reference(index),
        issuer=issuer_did,
        expires_in_s=settings.CREDENTIAL_EXPIRES_IN_S,
    )
    db.add(
        Credential(
            id=credential_id,
            user_id=user.id,
            session_id=session.id,
            tier=tier,
            sd_jwt=sd_jwt,
            status_index=index,
            expires_at=_expiry(sd_jwt),
            status="active",
        )
    )
    db.add(
        PaymentEvent(
            event_id=marker,
            event_type="creem.grant.issued",
            stripe_session_id=checkout_id[:128],
        )
    )
    logger.info("creem tier grant issued | tier=%s", tier)
    return "issued"


__all__ = ["grant_event_id", "grant_tier", "grant_tier_for_paid_order"]
