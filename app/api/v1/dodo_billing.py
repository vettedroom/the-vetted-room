"""Dodo Payments test channel -- deliberately INDEPENDENT of Paddle Live.

Endpoints (all under a separate prefix; /api/v1/billing/* is untouched)
-----------------------------------------------------------------------
- GET  /api/v1/dodo/config     public, capability probe only (no secrets)
- POST /api/v1/dodo/checkout   auth required, server-side fixed Product ID
- POST /api/v1/dodo/webhook    no auth, Standard Webhooks signature + idempotency
- POST /api/v1/dodo/reconcile  auth required, server-side authoritative lookup
- GET  /api/v1/dodo/orders     auth required, sanitized order list

Security conventions
--------------------
* Product ID comes only from server config; the browser supplies no product,
  price, amount or quantity.
* Raw webhook payloads are never stored or logged. Only the signed envelope's
  ``type`` and a handful of correlation fields are read.
* Order state derives ONLY from verified Dodo events or a server-to-server
  ``GET /payments/{id}``. A browser redirect / ``?status=success`` never marks
  an order paid.
* Dodo uses Standard Webhooks: ``{id}.{timestamp}.{raw_body}``, ``whsec_``
  secret, 300 s replay tolerance. Empty secret is always rejected -- there is
  NO "accept unsigned" back door. ``webhook-id`` is the idempotency key.
* ``DODO_ENABLED`` gates checkout/config only. Webhooks are always verified
  and processed so a queued event is not silently dropped during a cutover.

RED LINE: payment NEVER issues an A8/A9 credential. In this product a tier
means "net worth above a threshold, proven by zkTLS"; only
``POST /api/v1/verify/callback`` may issue one. ``tier_grant`` is NOT imported
here. Refunds only REVOKE credentials (via refund_closure), never issue them.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, Header, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import get_current_user_id
from app.core.config import settings
from app.db.session import get_db
from app.models.payment import PaymentEvent, PaymentOrder
from app.payments import dodo_client as dc
from app.payments import pricing as pricing_rules
from app.payments.refund_closure import apply_refund_to_order

router = APIRouter(prefix="/dodo", tags=["dodo"])

logger = logging.getLogger("vettedroom.dodo_billing")

# Dodo's official event catalog. Only these touch the DB; everything else is
# acknowledged with 200 so Dodo stops retrying.
_EVENT_STATUS: dict[str, str | None] = {
    "payment.succeeded": "paid",
    "payment.failed": "canceled",
    "payment.cancelled": "canceled",
    "payment.processing": None,
}
_EFFECTIVE_REFUND_EVENTS = frozenset({"refund.succeeded", "dispute.lost"})
_FINAL_REFUND_STATUSES = frozenset({"", "succeeded", "completed", "paid"})
_MAP_PREFIX = "dodo:map:"


def _error(status_code: int, code: str, **extra: Any) -> JSONResponse:
    content: dict[str, Any] = {"error": code}
    content.update(extra)
    return JSONResponse(status_code=status_code, content=content)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _effective_refund(event_type: str, status: str) -> bool:
    """Only a FINAL refund / lost dispute may revoke credentials."""
    if event_type == "dispute.lost":
        return True
    if event_type == "refund.succeeded":
        return status in _FINAL_REFUND_STATUSES
    return False


@router.get("/config")
async def dodo_config() -> dict[str, Any]:
    """Front-end capability probe. Never returns keys, secrets or product ids."""
    return {
        "provider": "dodo",
        "enabled": dc.is_dodo_configured(),
        "mode": "test" if dc.is_test_mode() else "live",
        "webhook_configured": dc.webhook_secret_configured(),
        "webhook_secret_source": dc.webhook_secret_source(),
        "webhook_url": settings.DODO_WEBHOOK_URL,
        "checkout_mode": "redirect",  # Dodo's checkout_url is a real hosted page
        "return_url": settings.DODO_RETURN_URL,
        "key_kind": dc.key_kind(settings.DODO_API_KEY) if settings.DODO_API_KEY else "none",
        # Kept for front-end compatibility. Payment never issues a tier.
        "grant_tier_enabled": False,
    }


@router.post("/checkout")
async def create_checkout_endpoint(
    user_id: Any = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Create a Dodo Checkout Session and store one pending order."""
    if not dc.is_dodo_configured():
        return _error(503, "dodo_not_configured")

    # Founding/Standard is decided by the server from paid-member count.
    # The browser never supplies a product id, amount or quantity.
    try:
        product_id, price_tier = await pricing_rules.select_price_id(db, "dodo")
    except pricing_rules.PricingConfigurationError as exc:
        return _error(503, str(exc))
    request_id = uuid4().hex
    try:
        session = await dc.create_checkout(
            user_id=str(user_id),
            product_id=product_id,
            request_id=request_id,
        )
    except dc.DodoConfigurationError as exc:
        return _error(503, str(exc))
    except dc.DodoGatewayError as exc:
        extra: dict[str, Any] = {}
        for field in ("code", "error", "detail", "request_id"):
            value = exc.diagnostic.get(field)
            if value:
                extra[field] = value
        # An upstream 400 is a config problem, NOT an internal crash.
        status = 400 if exc.code == "dodo_invalid_request" else 502
        return _error(status, exc.code, **extra)
    except Exception:  # noqa: BLE001 - never let an unexpected error become a bare 502
        logger.exception("dodo checkout unexpected error")
        return _error(502, "dodo_checkout_internal_error")

    existing = (
        await db.execute(
            select(PaymentOrder.id).where(
                PaymentOrder.stripe_session_id == session["id"]
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        db.add(
            PaymentOrder(
                id=uuid4(),
                user_id=user_id,
                stripe_session_id=session["id"],
                price_id=product_id,
                status="pending",
            )
        )
        await db.commit()

    return JSONResponse(
        status_code=200,
        content={
            "checkout_url": session["url"],
            "session_id": session["id"],
            "mode": session["mode"],
            # Browser redirect is authoritative for NOTHING. Only the signed
            # webhook / server-side reconcile can mark an order paid.
            "grant_tier_enabled": False,
            "price_tier": price_tier,
        },
    )


@router.post("/webhook")
async def dodo_webhook(
    request: Request,
    webhook_id: str | None = Header(default=None, alias="webhook-id"),
    webhook_timestamp: str | None = Header(default=None, alias="webhook-timestamp"),
    webhook_signature: str | None = Header(default=None, alias="webhook-signature"),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Dodo event entry: verify signature -> idempotent event -> update order.

    No login (Dodo calls us server-to-server) and no rate limiting (the path is
    in the middleware exempt list). Any processing error rolls the whole
    transaction back and returns 500 so Dodo retries with backoff.
    """
    # Raw bytes ONLY. No Pydantic model, no request.json(), no re-encoding:
    # Dodo signs the exact bytes it sent; any reserialisation breaks the HMAC.
    raw = await request.body()
    headers = {
        "webhook-id": webhook_id or "",
        "webhook-timestamp": webhook_timestamp or "",
        "webhook-signature": webhook_signature or "",
    }
    secret = dc.webhook_secret()
    secret_source = dc.webhook_secret_source()
    if not secret:
        logger.warning(
            "dodo webhook rejected | reason=secret_missing source=%s", secret_source
        )
        return _error(400, "invalid_signature")

    # verified_event() does verify-then-parse in one pass: the payload is
    # decoded only AFTER the HMAC passes, so no untrusted bytes reach the DB.
    try:
        event = dc.verified_event(raw, headers, secret=secret)
    except dc.DodoWebhookError as exc:
        d = dc.webhook_diagnostic(raw, headers, secret=secret)
        logger.warning(
            "dodo webhook rejected | reason=%s source=%s "
            "headers=%s parse=%s timestamp_valid=%s ts_age_s=%s "
            "tolerance_s=%s ts_fresh=%s signature_count=%s "
            "signature_match=%s secret_present=%s secret_len=%s "
            "secret_kind=%s body_len=%s body_is_bytes=%s",
            exc,
            secret_source,
            d["headers"], d["parse"], d["timestamp_valid"],
            d["ts_age_s"], d["tolerance_s"], d["ts_fresh"],
            d["signature_count"], d["signature_match"],
            d["secret_present"], d["secret_len"], d["secret_kind"],
            d["body_len"], d["body_is_bytes"],
        )
        return _error(400, str(exc))

    event_id = event["event_id"]
    event_type = event["event_type"]
    session_id = event["checkout_session_id"]
    payment_id = event["payment_id"]

    # Idempotent registration. Flush first so a duplicate is rejected BEFORE
    # any state change happens. Dodo's webhook-id stays stable across replays.
    try:
        db.add(
            PaymentEvent(
                event_id=event_id[:128],
                event_type=event_type[:64],
                stripe_session_id=(session_id or payment_id or "")[:128] or None,
            )
        )
        await db.flush()
    except IntegrityError:
        await db.rollback()
        return JSONResponse(
            status_code=200, content={"received": True, "duplicate": True}
        )

    refund_info: dict[str, int] | None = None
    try:
        # Refund / dispute payloads name a payment_id but usually NOT a
        # checkout_session_id. Keep a small payment_id -> session_id map in the
        # existing payment_events table so we never need a schema migration.
        if payment_id and session_id:
            mapping_id = (_MAP_PREFIX + payment_id)[:128]
            known = (
                await db.execute(
                    select(PaymentEvent.event_id).where(
                        PaymentEvent.event_id == mapping_id
                    )
                )
            ).scalar_one_or_none()
            if known is None:
                db.add(
                    PaymentEvent(
                        event_id=mapping_id,
                        event_type="dodo.payment_mapping",
                        stripe_session_id=session_id[:128],
                    )
                )
                await db.flush()
        elif payment_id and not session_id:
            mapping_id = (_MAP_PREFIX + payment_id)[:128]
            mapped = (
                await db.execute(
                    select(PaymentEvent.stripe_session_id).where(
                        PaymentEvent.event_id == mapping_id
                    )
                )
            ).scalar_one_or_none()
            if mapped:
                session_id = str(mapped)

        new_status = _EVENT_STATUS.get(event_type)
        effective_refund = _effective_refund(event_type, event["status"])
        if effective_refund:
            new_status = "refunded"
        elif event_type in _EFFECTIVE_REFUND_EVENTS:
            new_status = None  # pending / review / failed refund: do NOT revoke
            logger.info("dodo refund not final | type=%s status=%s", event_type, event["status"])

        if new_status and session_id:
            order = (
                await db.execute(
                    select(PaymentOrder).where(
                        PaymentOrder.stripe_session_id == session_id
                    )
                )
            ).scalar_one_or_none()
            if order is None:
                # Never fabricate an order from an unmatched event.
                logger.info("dodo event has no matching order | type=%s", event_type)
            elif effective_refund:
                refund_info = await apply_refund_to_order(db, order)
            else:
                order.status = new_status
            # Refund payloads carry the REFUNDED amount (possibly partial), not
            # the original charge. Never overwrite the order's recorded total
            # with it -- that would corrupt the financial record.
            if order is not None and not effective_refund:
                if event["amount_total"] is not None:
                    order.amount_total = event["amount_total"]
                if event["currency"]:
                    order.currency = event["currency"]
        await db.commit()
    except Exception:  # noqa: BLE001 - roll back and let Dodo retry
        await db.rollback()
        logger.exception("dodo webhook processing failed | type=%s", event_type)
        return _error(500, "processing_failed")

    logger.info(
        "dodo event applied | type=%s status=%s refund_revoked=%s grant=not_applicable",
        event_type,
        new_status or "ignored",
        (refund_info or {}).get("revoked", 0),
    )
    return JSONResponse(status_code=200, content={"received": True})


@router.post("/reconcile")
async def reconcile(
    payload: dict[str, Any] = Body(default_factory=dict),
    user_id: Any = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Server-side authoritative check: the browser only names a payment_id.

    We ask Dodo ourselves, then match ``checkout_session_id`` to an order
    belonging to the signed-in user. A client-supplied status is never trusted.
    """
    payment_id = str(payload.get("payment_id") or "").strip()
    if not payment_id:
        return _error(400, "payment_id_required")
    try:
        upstream = await dc.fetch_payment(payment_id)
    except dc.DodoConfigurationError as exc:
        return _error(400, str(exc))
    except dc.DodoGatewayError as exc:
        return _error(502, exc.code)

    session_id = upstream["checkout_session_id"]
    order = None
    if session_id:
        order = (
            await db.execute(
                select(PaymentOrder).where(
                    PaymentOrder.stripe_session_id == session_id,
                    PaymentOrder.user_id == user_id,
                )
            )
        ).scalar_one_or_none()

    updated = False
    if order is not None and upstream["paid"] and order.status != "refunded":
        order.status = "paid"
        if upstream["amount_total"] is not None:
            order.amount_total = upstream["amount_total"]
        if upstream["currency"]:
            order.currency = upstream["currency"]
        await db.commit()
        updated = True

    return JSONResponse(
        status_code=200,
        content={
            "payment_id": upstream["id"],
            "dodo_status": upstream["status"],
            "paid": upstream["paid"],
            "order_found": order is not None,
            "order_status": order.status if order is not None else None,
            "updated": updated,
            "grant_tier_enabled": False,
        },
    )


@router.get("/orders")
async def list_orders(
    user_id: Any = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Current user's Dodo orders (same table as Paddle; no raw payloads)."""
    rows = (
        await db.execute(
            select(PaymentOrder)
            .where(
                PaymentOrder.user_id == user_id,
                # Dodo product ids are pdt_...; Paddle price ids (pri_...) are
                # excluded so each channel's order list stays unambiguous.
                PaymentOrder.price_id.startswith("pdt_"),
            )
            .order_by(PaymentOrder.created_at.desc())
        )
    ).scalars().all()
    return {
        "items": [
            {
                "id": str(row.id),
                "status": row.status,
                "product_id": row.price_id,
                "amount_total": row.amount_total,
                "currency": row.currency,
                # Payment never issues a tier credential (RED LINE).
                "credential_issued": False,
                "created_at": _iso(row.created_at),
            }
            for row in rows
        ]
    }


__all__ = ["router"]
