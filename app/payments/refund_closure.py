"""Refund closure for Paddle Billing.

A real refund must revoke the customer's membership credentials. We never
issued a tier at payment time (RED LINE), so the only thing to revoke is the
credential set that makes the account appear verified. Revocation is done in
the same DB transaction as the order status change and is idempotent.

Paddle Billing event semantics (verified against developer docs 2026-12-10):
* there is NO ``refund.created`` event in Billing; refunds are adjustments:
  ``adjustment.created`` with ``action=refund`` and ``status=pending_approval``
  or ``approved``;
* ``adjustment.updated`` is the ONLY event that reports approval/rejection of
  a pending refund, so we handle it too;
* ``refund.created`` is accepted as a harmless legacy alias (Paddle Classic).

Only *effective* refunds revoke. Pending approvals and credits do not.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.crypto.status_list import StatusListError, revoke_credential
from app.models.credential import Credential
from app.models.payment import PaymentOrder

logger = logging.getLogger("vettedroom.refund")

_EFFECTIVE = frozenset({"approved", "completed", "succeeded", "success", "paid"})
_PENDING = frozenset({"pending", "pending_approval", "processing"})
_REJECTED = frozenset({"rejected", "reversed", "canceled", "cancelled"})
_REFUND_ACTIONS = ("refund", "chargeback")


def _action(data: dict[str, Any]) -> str:
    return str(data.get("action") or data.get("type") or "").strip().lower()


def _status(data: dict[str, Any]) -> str:
    return str(data.get("status") or "").strip().lower()


def is_refund_event(event_type: str, data: dict[str, Any]) -> bool:
    """True when the event describes a refund/chargeback adjustment at all."""
    if event_type == "refund.created":
        return _status(data) not in _REJECTED
    if event_type.startswith("adjustment."):
        action = _action(data)
        return any(word in action for word in _REFUND_ACTIONS)
    return False


def is_effective_refund(event_type: str, data: dict[str, Any]) -> bool:
    """Only a final, approved refund may revoke credentials."""
    if not is_refund_event(event_type, data):
        return False
    status = _status(data)
    if event_type == "refund.created":
        return status not in _PENDING | _REJECTED
    # adjustment.*: approved is final; pending_approval must wait for
    # adjustment.updated. Missing status is treated as NOT effective.
    return status in _EFFECTIVE


def is_pending_refund(event_type: str, data: dict[str, Any]) -> bool:
    return is_refund_event(event_type, data) and _status(data) in _PENDING


async def apply_refund_to_order(db: AsyncSession, order: PaymentOrder) -> dict[str, int]:
    """Mark the order refunded and revoke every active credential of its user.

    ``credential_status`` is tombstoned (never deleted) so a revoked credential
    cannot be revived by a later backfill. Already-refunded orders are a no-op,
    which makes replayed webhooks harmless even with a new event_id.
    """
    if order.status == "refunded":
        return {"revoked": 0, "tombstoned": 0}

    order.status = "refunded"
    if order.user_id is None:
        # An erased user's financial record survives; there is no credential
        # left to revoke. This is not an error.
        return {"revoked": 0, "tombstoned": 0}

    rows = (
        await db.execute(
            select(Credential.id).where(
                Credential.user_id == order.user_id,
                Credential.status == "active",
            )
        )
    ).scalars().all()

    revoked = 0
    tombstoned = 0
    for credential_id in rows:
        try:
            await revoke_credential(db, str(credential_id))
            revoked += 1
        except StatusListError:
            # Legacy credential without a status-list row: still mark it
            # revoked locally. It can never be presented as active again.
            await db.execute(
                update(Credential)
                .where(Credential.id == credential_id)
                .values(status="revoked")
            )
            tombstoned += 1

    logger.info(
        "paddle refund applied | credentials_revoked=%s tombstoned=%s grant=not_applicable",
        revoked,
        tombstoned,
    )
    return {"revoked": revoked, "tombstoned": tombstoned}


__all__ = [
    "apply_refund_to_order",
    "is_effective_refund",
    "is_pending_refund",
    "is_refund_event",
]
