"""Paddle Billing checkout (active payment channel).

Endpoints
---------
- GET  /api/v1/billing/config    public, answers "is billing enabled" only
- POST /api/v1/billing/checkout  auth required, server-side fixed Price ID
- POST /api/v1/billing/webhook   no auth, Paddle-Signature verification + idempotent transaction
- GET  /api/v1/billing/orders    auth required, sanitized order list

Security conventions
--------------------
* Price ID comes only from server config; the endpoint accepts **no** price,
  product, amount or quantity parameter from the browser.
* Raw webhook payloads are never stored or logged. Only event_id /
  event_type / data.id / totals are read.
* Order state is derived from signed Paddle events only. A browser redirect
  or a ``?status=success`` query string never marks an order as paid.
* ``Paddle-Signature`` = HMAC_SHA256(secret, ``ts + ":" + raw_body``) with a
  5 second replay window (Paddle's SDK default). An empty secret is always
  rejected -- there is deliberately **no** "accept unsigned" back door here
  (unlike the Creem demo build). Paddle's webhook simulator covers testing.
* Idempotency uses ``payment_events.event_id``. Paddle retries live events
  for up to 3 days, and manual replays carry a NEW notification_id but the
  SAME event_id -- which is exactly why event_id must be the primary key.
* Paddle expects a 2xx within ~5 seconds. The handler does one short local
  transaction; do not add slow external calls to this path.

RED LINE: payment NEVER issues an A8/A9 credential. In this product a tier
means "net worth above a threshold, proven by zkTLS" (see .codebuddy/rules).
Only ``POST /api/v1/verify/callback`` may issue one. The Creem-era
``tier_grant`` module is retained as dead legacy code and is NOT imported
here.
"""

from __future__ import annotations

import json
import logging
import re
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
from app.payments import pricing as pricing_rules
from app.payments.paddle_client import (
    PaddleConfigurationError,
    PaddleGatewayError,
    create_checkout,
    fetch_transaction,
    is_paddle_configured,
    is_sandbox,
    verify_webhook_signature,
    webhook_diagnostic,
    webhook_secret,
    webhook_secret_configured,
    webhook_secret_source,
)
from app.payments.refund_closure import (
    apply_refund_to_order,
    is_effective_refund,
    is_pending_refund,
)

router = APIRouter(prefix="/billing", tags=["billing"])

logger = logging.getLogger("vettedroom.billing")

# Client-side tokens are public, but validating the shape here prevents an
# accidental API key (pdl_...) from being pasted into the browser config.
_CLIENT_TOKEN = re.compile(r"^(test|live)_[A-Za-z0-9]{27}$")

# Paddle event -> order status. Only these touch the DB; everything else is
# acknowledged without a write so Paddle stops retrying.
_EVENT_STATUS = {
    "transaction.completed": "paid",
    "transaction.paid": "paid",
    "transaction.payment_failed": "canceled",
    "transaction.canceled": "canceled",
}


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


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _transaction_ref(event_type: str, data: dict[str, Any]) -> str:
    """Locate the Paddle transaction id that correlates to our order.

    For ``transaction.*`` events ``data.id`` is the txn id returned when the
    transaction was created. Adjustment events reference it through
    ``transaction_id``; we only use that when the adjustment is a refund so a
    benign adjustment cannot flip an order's state.
    """
    if event_type.startswith("adjustment.") or event_type == "refund.created":
        action = str(data.get("action") or data.get("type") or "").lower()
        if event_type != "refund.created" and not (
            "refund" in action or "chargeback" in action
        ):
            return ""
        return str(data.get("transaction_id") or data.get("id") or "")
    return str(data.get("id") or "")


def _amount_and_currency(data: dict[str, Any]) -> tuple[int | None, str | None]:
    """Best-effort read of Paddle totals (amounts are strings in minor units).

    Missing/oddly shaped values are simply ignored -- the order status is the
    authoritative fact, never the amount.
    """
    details = _mapping(data.get("details"))
    totals = _mapping(details.get("totals")) or _mapping(data.get("totals"))
    raw = totals.get("total") or totals.get("grand_total")
    amount: int | None = None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        amount = int(raw)
    elif isinstance(raw, str):
        try:
            amount = int(raw.split(".", 1)[0])
        except ValueError:
            amount = None
    currency = data.get("currency_code") or totals.get("currency_code")
    return amount, (currency[:8] if isinstance(currency, str) and currency else None)


@router.get("/config")
async def billing_config() -> dict[str, Any]:
    """Front-end capability probe. Never returns the API key or webhook secret."""
    configured_mode = (settings.PADDLE_CHECKOUT_MODE or "overlay").strip().lower()
    mode = configured_mode if configured_mode in ("overlay", "redirect") else "overlay"
    client_token = (settings.PADDLE_CLIENT_SIDE_TOKEN or "").strip()
    token_valid = bool(_CLIENT_TOKEN.fullmatch(client_token))

    # Paddle's `checkout.url` is an approved-domain payment link of the form
    # `<url>?_ptxn=<txn_id>`; without Paddle.js on that page it does NOT open a
    # hosted cashier. Overlay is therefore the default and is only usable with
    # a correctly shaped client-side token. A malformed token (e.g. a server
    # API key pasted by mistake) is reported, never echoed as a usable token.
    checkout_mode = "overlay" if mode == "overlay" and token_valid else "redirect"
    token_error = ""
    if mode == "overlay" and not token_valid:
        token_error = "client_token_missing" if not client_token else "client_token_invalid"

    # The browser never decides which cashier is primary. "provider" stays
    # "paddle" so the existing UptimeRobot keyword monitors keep their baseline;
    # checkout_provider is the authoritative switch the /billing page reads.
    from app.payments.entitlement import dodo_live_ready, resolve_checkout_provider

    checkout_provider = resolve_checkout_provider()
    paddle_ready = is_paddle_configured()
    live_ready = dodo_live_ready()

    return {
        "provider": "paddle",
        "checkout_provider": checkout_provider,
        "dodo_live_ready": live_ready,
        # The /billing button must stay enabled after the switch even if the
        # Paddle credentials are later removed from systemd.
        "checkout_enabled": paddle_ready if checkout_provider == "paddle" else live_ready,
        "enabled": paddle_ready,
        "mode": "sandbox" if is_sandbox() else "production",
        "sandbox": is_sandbox(),
        "webhook_configured": webhook_secret_configured(),
        "checkout_mode": checkout_mode,
        "client_token": client_token if checkout_mode == "overlay" else "",
        "paddle_js_ready": checkout_mode == "overlay",
        "client_token_error": token_error,
        "success_url": settings.PADDLE_SUCCESS_URL,
        # Kept for front-end compatibility. Payment never issues a tier.
        "grant_tier_enabled": False,
    }


@router.post("/checkout")
async def create_checkout_session_endpoint(
    user_id: Any = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Create a Paddle transaction and store one pending order."""
    if not is_paddle_configured():
        return _error(503, "paddle_not_configured")

    # Dynamic ladder: the browser still supplies NO price. The server picks
    # Founding or Standard from the count of actually-paid members.
    try:
        price_id, price_tier = await pricing_rules.select_price_id(db, "paddle")
    except pricing_rules.PricingConfigurationError as exc:
        return _error(503, str(exc))
    request_id = uuid4().hex
    try:
        session = await create_checkout(
            user_id=str(user_id),
            price_id=price_id,
            request_id=request_id,
        )
    except PaddleConfigurationError as exc:
        return _error(503, str(exc))
    except PaddleGatewayError as exc:
        # Paddle's field-level hints are sanitised in the client; surface them
        # so an operator does not have to dig through journald to see which
        # field Paddle rejected. An upstream 400 is NOT an internal crash.
        extra: dict[str, Any] = {}
        for key in ("fields", "detail", "request_id"):
            value = exc.diagnostic.get(key)
            if value:
                extra[key] = value
        status = 400 if exc.code == "paddle_invalid_request" else 502
        return _error(status, exc.code, **extra)
    except Exception:
        # Last-resort guard: an unexpected exception must not become a bare
        # nginx 502 with no trace. Full traceback stays in local logs only.
        logger.exception("paddle checkout unexpected error | user_id=%s", user_id)
        return _error(502, "paddle_checkout_internal_error")

    # Same Paddle transaction must map to exactly one local order.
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
                price_id=price_id,
                status="pending",
            )
        )
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()  # concurrent duplicate creation is harmless
    return JSONResponse(
        status_code=200,
        content={
            "checkout_url": session["url"],
            "session_id": session["id"],
            "transaction_id": session["id"],
            "mode": session["mode"],
            # Non-sensitive ladder label; the price itself stays server-side.
            "price_tier": price_tier,
        },
    )


@router.post("/reconcile")
async def reconcile_payment(
    body: dict[str, Any] | None = Body(default=None),
    user_id: Any = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Safety net: re-check Paddle directly and settle our pending orders.

    This exists so a webhook outage / signature misconfiguration cannot leave
    a genuinely paid order stuck at ``pending``. It is NOT a replacement for
    the signed webhook and it is NOT a shortcut around it:

      * only orders already owned by the signed-in user are considered;
      * only Paddle's own GET /transactions response can supply the status;
      * a browser-supplied status or amount is never read;
      * the authoritative webhook still wins if it arrives afterwards.
    """
    if not is_paddle_configured():
        return _error(503, "paddle_not_configured")

    requested = str((body or {}).get("transaction_id") or "").strip()
    if requested and not re.fullmatch(r"txn_[a-z\d_]{1,64}", requested):
        return _error(400, "invalid_transaction_id")

    stmt = select(PaymentOrder).where(
        PaymentOrder.user_id == user_id, PaymentOrder.status == "pending"
    )
    if requested:
        stmt = stmt.where(PaymentOrder.stripe_session_id == requested)
    orders = (await db.execute(stmt)).scalars().all()
    if not orders:
        return JSONResponse(status_code=200, content={"checked": 0, "updated": 0, "items": []})

    txn_ids = [str(order.stripe_session_id) for order in orders]
    reconcile_ids = [f"reconcile:{tid}" for tid in txn_ids]
    already = set(
        (
            await db.execute(
                select(PaymentEvent.event_id).where(
                    PaymentEvent.event_id.in_(reconcile_ids)
                )
            )
        ).scalars().all()
    )

    items: list[dict[str, Any]] = []
    updated = 0
    for order, txn_id in zip(orders, txn_ids):
        try:
            txn = await fetch_transaction(txn_id)
        except PaddleConfigurationError as exc:
            return _error(503, str(exc))
        except PaddleGatewayError as exc:
            status = (
                404 if exc.code == "paddle_transaction_not_found"
                else 429 if exc.code == "paddle_rate_limited"
                else 502
            )
            return _error(status, exc.code)
        except Exception:  # noqa: BLE001
            logger.exception("paddle reconcile unexpected error | txn_prefix=%s", txn_id[:8])
            return _error(502, "paddle_reconcile_internal_error")

        paid = bool(txn.get("paid")) and order.status != "paid"
        if paid:
            event_id = f"reconcile:{txn_id}"
            if event_id not in already:
                db.add(
                    PaymentEvent(
                        event_id=event_id[:128],
                        event_type="transaction.reconciled",
                        stripe_session_id=txn_id[:128],
                    )
                )
                already.add(event_id)
            raw_amount = str(txn.get("amount_total") or "")
            if raw_amount:
                try:
                    order.amount_total = int(float(raw_amount))
                except (TypeError, ValueError):
                    pass
            currency = str(txn.get("currency") or "")
            if currency:
                order.currency = currency[:8]
            order.status = "paid"
            updated += 1
        items.append(
            {
                "transaction_id": txn_id,
                "paddle_status": txn.get("status") or "",
                "updated": paid,
            }
        )

    if updated:
        await db.commit()
    logger.info(
        "paddle reconcile applied | checked=%s updated=%s grant=not_applicable",
        len(items), updated,
    )
    return JSONResponse(
        status_code=200,
        content={"checked": len(items), "updated": updated, "items": items},
    )


@router.post("/webhook")
async def paddle_webhook(
    request: Request,
    paddle_signature: str | None = Header(default=None, alias="paddle-signature"),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Paddle event entry: verify signature -> idempotent event -> update order.

    No login (Paddle calls us server-to-server) and no rate limiting (the path
    is in the middleware exempt list). Any processing error rolls the whole
    transaction back and returns 500 so Paddle retries with backoff.
    """
    # Raw bytes ONLY. No Pydantic model, no request.json(), no re-encoding:
    # Paddle signs the exact bytes it sent, and any reserialisation (spacing,
    # key order, escapes) breaks the HMAC.
    raw = await request.body()
    # Resolver normalises pasted whitespace/quotes and falls back to .env when
    # an empty process-env value or a duplicate key shadowed the settings value.
    secret = webhook_secret()
    secret_source = webhook_secret_source()
    if not secret:
        logger.warning(
            "paddle webhook rejected | reason=secret_missing source=%s", secret_source
        )
        return _error(400, "invalid_signature")
    if not verify_webhook_signature(raw, paddle_signature, secret):
        # Safe diagnostic: no secret, no body, no signature values. The
        # match/fresh pair tells us immediately which knob to turn.
        d = webhook_diagnostic(raw, paddle_signature, secret)
        logger.warning(
            "paddle webhook rejected | reason=invalid_signature source=%s "
            "header=%s parse=%s ts_age_s=%s tolerance_s=%s ts_fresh=%s "
            "h1_count=%s signature_match=%s secret_present=%s "
            "secret_len=%s secret_kind=%s body_len=%s body_is_bytes=%s",
            secret_source,
            d["header"], d["parse"], d["ts_age_s"], d["tolerance_s"],
            d["ts_fresh"], d["h1_count"], d["signature_match"],
            d["secret_present"], d["secret_len"], d["secret_kind"],
            d["body_len"], d["body_is_bytes"],
        )
        return _error(400, "invalid_signature")

    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("event is not an object")
        # Paddle sends both; event_id stays stable across replays, so it is
        # the correct idempotency key. notification_id changes on a replay.
        event_id = str(event.get("event_id") or event.get("notification_id") or "")
        event_type = str(event.get("event_type") or "")
        data = _mapping(event.get("data"))
        txn_id = _transaction_ref(event_type, data).strip()
        amount, currency = _amount_and_currency(data)
    except (ValueError, KeyError, TypeError, AttributeError):
        return _error(400, "invalid_payload")

    if not event_id or not event_type:
        return _error(400, "invalid_payload")

    # Idempotent registration. Flush first so a duplicate is rejected BEFORE
    # any state change happens.
    try:
        db.add(
            PaymentEvent(
                event_id=event_id[:128],
                event_type=event_type[:64],
                stripe_session_id=(txn_id or "")[:128] or None,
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
        new_status = _EVENT_STATUS.get(event_type)
        effective_refund = is_effective_refund(event_type, data)
        if effective_refund and txn_id:
            new_status = "refunded"
        elif is_pending_refund(event_type, data):
            # A pending live refund is only a request. Do NOT revoke yet:
            # adjustment.updated carries the final approved/rejected decision.
            new_status = None
            logger.info("paddle refund pending approval | type=%s", event_type)
        if new_status and txn_id:
            result = await db.execute(
                select(PaymentOrder).where(
                    PaymentOrder.stripe_session_id == txn_id
                )
            )
            order = result.scalar_one_or_none()
            if order is None:
                # Never fabricate an order from an unmatched event.
                logger.info("paddle event has no matching order | type=%s", event_type)
            elif effective_refund:
                refund_info = await apply_refund_to_order(db, order)
                if amount is not None:
                    order.amount_total = amount
                if currency:
                    order.currency = currency
            else:
                order.status = new_status
                if amount is not None:
                    order.amount_total = amount
                if currency:
                    order.currency = currency
        await db.commit()
    except Exception:  # noqa: BLE001 - roll back and let Paddle retry
        await db.rollback()
        # Only the event type is logged; never the payload / signature / PII.
        logger.exception("paddle webhook processing failed | type=%s", event_type)
        return _error(500, "processing_failed")

    logger.info(
        "paddle event applied | type=%s status=%s refund_revoked=%s grant=not_applicable",
        event_type,
        new_status or "ignored",
        (refund_info or {}).get("revoked", 0),
    )
    return JSONResponse(status_code=200, content={"received": True})


@router.get("/orders")
async def list_orders(
    user_id: Any = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Current user's orders: no email, address, or raw Paddle payload."""
    rows = (
        await db.execute(
            select(PaymentOrder)
            .where(PaymentOrder.user_id == user_id)
            .order_by(PaymentOrder.created_at.desc())
        )
    ).scalars().all()

    return {
        "items": [
            {
                "id": str(row.id),
                "status": row.status,
                "price_id": row.price_id,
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
