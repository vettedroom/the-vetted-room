"""Server-authoritative membership entitlements.

RED LINE: payment grants *access*, never a credential. A8/A9 are issued
exclusively by ``POST /api/v1/verify/callback`` after a zkTLS proof. This
module never imports ``tier_grant`` and never writes to ``credentials``.

Paddle and Dodo both write into the same ``payment_orders`` table, so one
``status == 'paid'`` check covers either provider without a fifth flag.
A refunded order has status ``'refunded'`` and is therefore excluded.
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.credential import Credential
from app.models.payment import PaymentOrder
from app.payments.pricing import founding_price_ids

_LIVE_ENV_NAMES = frozenset({"live_mode", "live", "production", "prod"})


async def entitlement_snapshot(db: AsyncSession, user_id: UUID) -> dict[str, bool]:
    """One round-trip: does this user have a paid order and/or a live credential?

    Two scalar subqueries in a single SELECT keep it to one DB hit and work on
    both SQLite and PostgreSQL.
    """
    paid = (
        select(func.count(PaymentOrder.id))
        .where(
            PaymentOrder.user_id == user_id,
            PaymentOrder.status == "paid",
        )
        .scalar_subquery()
    )
    verified = (
        select(func.count(Credential.id))
        .where(
            Credential.user_id == user_id,
            Credential.expires_at > datetime.now(timezone.utc),
        )
        .scalar_subquery()
    )
    # Founding Member is a PAYMENT honour, now scoped to the $299 ladder:
    # a Standard ($999) order does NOT make someone a Founding Member.
    # With no Founding product configured (legacy deploy / unit mocks) the
    # historical "any paid order == founding" behaviour is preserved.
    founding = paid
    configured_founding_ids = founding_price_ids()
    if configured_founding_ids:
        founding = (
            select(func.count(PaymentOrder.id))
            .where(
                PaymentOrder.user_id == user_id,
                PaymentOrder.status == "paid",
                PaymentOrder.price_id.in_(configured_founding_ids),
            )
            .scalar_subquery()
        )
    row = (
        await db.execute(
            select(
                paid.label("paid"),
                verified.label("verified"),
                founding.label("founding"),
            )
        )
    ).one()
    paid_n = int(row[0] or 0) > 0
    # MagicMock-based tests still return the historical 2-tuple; treat their
    # paid flag as founding so the old contract keeps holding.
    founding_n = int(row[2] or 0) if len(row) > 2 else int(row[0] or 0)
    return {
        "paid": paid_n,
        "verified": int(row[1] or 0) > 0,
        "founding": founding_n > 0,
    }


async def has_paid_order(db: AsyncSession, user_id: UUID) -> bool:
    return (await entitlement_snapshot(db, user_id))["paid"]


async def can_access_directory(db: AsyncSession, user_id: UUID) -> bool:
    """Directory gate.

    Default: paid subscribers **OR** already-verified members. Verified beta /
    invite cohorts hold a real seat in the directory; locking them out would
    break the product, and admitting them is NOT a tier grant (they earned it
    through zkTLS, not through payment).

    Set ``DIRECTORY_STRICT_PAID_ONLY=true`` for a strict paywall that also
    locks out verified-but-unpaid members.
    """
    snapshot = await entitlement_snapshot(db, user_id)
    if snapshot["paid"]:
        return True
    if settings.DIRECTORY_STRICT_PAID_ONLY:
        return False
    return snapshot["verified"]


def dodo_live_ready() -> bool:
    """True only when all four Dodo **Live** credentials are present & consistent.

    A ``dodo_test_`` key can never flip the main cashier: deploying this patch
    while the sandbox key is still injected must keep ``/billing`` on Paddle,
    otherwise real customers would be sent to Dodo's test host and no money
    would ever be collected.
    """
    from app.payments import dodo_client as dc  # local import: avoid import cycles

    if (settings.DODO_ENVIRONMENT or "").strip().lower() not in _LIVE_ENV_NAMES:
        return False
    if dc.key_kind(settings.DODO_API_KEY) != "live":
        return False
    return dc.is_dodo_configured()


def resolve_checkout_provider() -> str:
    """Which engine drives the ``/billing`` main checkout button.

    ``auto`` (default) -> ``dodo`` only when :func:`dodo_live_ready`;
    otherwise ``paddle``. Explicit ``dodo`` is still refused without Live
    credentials (fail-closed). ``paddle`` is the instant rollback switch.
    """
    forced = (settings.CHECKOUT_PROVIDER or "auto").strip().lower()
    if forced == "paddle":
        return "paddle"
    if forced == "dodo":
        return "dodo" if dodo_live_ready() else "paddle"
    return "dodo" if dodo_live_ready() else "paddle"


__all__ = [
    "entitlement_snapshot",
    "has_paid_order",
    "can_access_directory",
    "dodo_live_ready",
    "resolve_checkout_provider",
]
