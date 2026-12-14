"""Paddle Billing route tests: signature, config gate, checkout, webhook idempotency.

Covers the Paddle-specific contract that differs from Creem/Stripe:
* ``Paddle-Signature: ts=<unix>;h1=<hex>`` over ``ts:raw_body`` with a 5s
  replay window (Stripe uses a dot separator; Creem has no timestamp at all).
* ``{event_id, event_type, data}`` payloads, not ``{id, eventType, object}``.
* ``transaction.completed`` -> order paid; no credential is ever issued.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401 - register every table
import app.api.v1.billing as billing_module
from app.api.v1.billing import router as billing_router
from app.auth.session import get_current_user_id
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.models.credential import Credential
from app.models.invite_code import InviteCode
from app.models.payment import PaymentEvent, PaymentOrder
from app.models.user import User
from app.payments.paddle_client import (
    PaddleGatewayError,
    api_base,
    is_paddle_configured,
    is_sandbox,
    parse_signature_header,
    verify_webhook_signature,
)

SECRET = "pdl_ntfset_local_test_secret_0123456789abcdef"
USER_ID = uuid4()
TXN_ID = "txn_billing_1"


def _sig(payload: bytes, secret: str = SECRET, ts: str | None = None) -> str:
    stamp = ts or str(int(time.time()))
    digest = hmac.new(
        secret.encode("utf-8"),
        stamp.encode("ascii") + b":" + payload,
        hashlib.sha256,
    ).hexdigest()
    return f"ts={stamp};h1={digest}"


def _event(
    event_id: str = "evt_1",
    event_type: str = "transaction.completed",
    txn_id: str = TXN_ID,
    total: str = "29900",
) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "occurred_at": "2026-12-10T02:00:00.000Z",
            "notification_id": "ntf_" + event_id,
            "data": {
                "id": txn_id,
                "status": "completed",
                "currency_code": "USD",
                "custom_data": {"user_id": str(USER_ID), "request_id": "req_1"},
                "details": {"totals": {"total": total, "currency_code": "USD"}},
            },
        }
    ).encode("utf-8")


def _headers(payload: bytes) -> dict[str, str]:
    return {"paddle-signature": _sig(payload)}


async def _make_db(*, seed_order: bool = True):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    invite_id = uuid4()
    async with maker() as session:
        session.add(
            InviteCode(
                id=invite_id,
                code="INV-BILL-1",
                inviter_id=uuid4(),
                max_uses=10,
                used_count=1,
                is_active=True,
                created_at=now,
            )
        )
        session.add(
            User(
                id=USER_ID,
                email="billing@example.test",
                password_placeholder="placeholder",
                invite_code_id=invite_id,
                created_at=now,
                updated_at=now,
            )
        )
        if seed_order:
            session.add(
                PaymentOrder(
                    id=uuid4(),
                    user_id=USER_ID,
                    stripe_session_id=TXN_ID,
                    price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa",
                    status="pending",
                )
            )
        await session.commit()
    return engine, maker


def _app(maker):
    async def override_db():
        async with maker() as session:
            yield session

    app = FastAPI()
    app.include_router(billing_router)
    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user_id] = lambda: USER_ID
    return app


def _configure(monkeypatch, *, secret: str = SECRET):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_test_local")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_aaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", secret)
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "sandbox")
    monkeypatch.setattr(settings, "PADDLE_API_BASE", "")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_TOLERANCE_S", 5)
    monkeypatch.setattr(settings, "PADDLE_CHECKOUT_MODE", "redirect")
    monkeypatch.setattr(settings, "PADDLE_CLIENT_SIDE_TOKEN", "")
    monkeypatch.setattr(settings, "PADDLE_SUCCESS_URL", "https://thevettedroom.com/dashboard")


# ---------------- Signature ----------------


def test_signature_accepts_valid_digest():
    payload = _event()
    assert verify_webhook_signature(payload, _sig(payload), SECRET) is True


def test_signature_rejects_tampered_body():
    payload = _event()
    assert verify_webhook_signature(payload + b" ", _sig(payload), SECRET) is False


def test_signature_rejects_tampered_timestamp():
    payload = _event()
    header = _sig(payload)
    ts, sig = parse_signature_header(header)
    assert ts and sig
    forged = "ts=" + str(int(ts) + 1) + ";h1=" + sig[0]
    assert verify_webhook_signature(payload, forged, SECRET) is False


def test_signature_rejects_stale_timestamp():
    payload = _event()
    old = str(int(time.time()) - 120)
    assert verify_webhook_signature(payload, _sig(payload, ts=old), SECRET) is False
    # tolerance is configurable; -1 disables it for offline replay debugging
    assert verify_webhook_signature(payload, _sig(payload, ts=old), SECRET, tolerance_s=-1) is True


def test_signature_rejects_malformed_header():
    payload = _event()
    assert verify_webhook_signature(payload, "not-a-header", SECRET) is False
    assert verify_webhook_signature(payload, "ts=abc;h1=" + "a" * 64, SECRET) is False
    assert verify_webhook_signature(payload, "ts=1;h1=short", SECRET) is False
    assert verify_webhook_signature(payload, None, SECRET) is False


def test_signature_rejects_empty_secret():
    payload = _event()
    assert verify_webhook_signature(payload, _sig(payload), "") is False


def test_signature_supports_multiple_h1_and_case_insensitive_hex():
    payload = _event()
    stamp = str(int(time.time()))
    digest = hmac.new(
        SECRET.encode("utf-8"), stamp.encode("ascii") + b":" + payload, hashlib.sha256
    ).hexdigest()
    header = f"ts={stamp};h1={'0' * 64};h1={digest.upper()}"
    parsed = parse_signature_header(header)
    assert parsed is not None and len(parsed[1]) == 2
    assert verify_webhook_signature(payload, header, SECRET) is True


def test_signature_uses_colon_not_dot():
    """Stripe signs `ts.payload`; Paddle signs `ts:payload`."""
    payload = _event()
    stamp = str(int(time.time()))
    wrong = hmac.new(
        SECRET.encode("utf-8"), (stamp + ".").encode() + payload, hashlib.sha256
    ).hexdigest()
    assert verify_webhook_signature(payload, f"ts={stamp};h1={wrong}", SECRET) is False


# ---------------- Gateway / config gate ----------------


def test_api_base_follows_explicit_environment(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_API_BASE", "")
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "sandbox")
    assert api_base() == "https://sandbox-api.paddle.com"
    assert is_sandbox() is True
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "production")
    assert api_base() == "https://api.paddle.com"
    assert is_sandbox() is False
    monkeypatch.setattr(settings, "PADDLE_API_BASE", "https://proxy.internal")
    assert api_base() == "https://proxy.internal"


def test_paddle_config_gate(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "")
    assert is_paddle_configured() is False
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    assert is_paddle_configured() is False  # missing Price ID still disables
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_x")
    assert is_paddle_configured() is True


def test_billing_config_hides_secrets(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_SUPERSECRET")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_SUPERSECRET")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "pdl_ntfset_SUPERSECRET")
    app = FastAPI()
    app.include_router(billing_router)
    body = TestClient(app).get("/billing/config").json()
    dumped = json.dumps(body).lower()
    assert body["provider"] == "paddle"
    assert body["enabled"] is True
    assert body["grant_tier_enabled"] is False
    assert "supersecret" not in dumped


def test_billing_config_reports_webhook_and_mode(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_x")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "production")
    app = FastAPI()
    app.include_router(billing_router)
    body = TestClient(app).get("/billing/config").json()
    assert body["mode"] == "production"
    assert body["webhook_configured"] is False
    # Default is overlay, but without a valid client-side token we fall back
    # to the legacy redirect and tell the browser why.
    assert body["checkout_mode"] == "redirect"
    assert body["client_token_error"] == "client_token_missing"
    assert body["paddle_js_ready"] is False


def test_billing_config_offers_overlay_with_valid_client_token(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_sdbx_apikey_local")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_aaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "sandbox")
    monkeypatch.setattr(settings, "PADDLE_CHECKOUT_MODE", "overlay")
    monkeypatch.setattr(settings, "PADDLE_CLIENT_SIDE_TOKEN", "test_" + "A" * 27)
    app = FastAPI()
    app.include_router(billing_router)
    body = TestClient(app).get("/billing/config").json()
    assert body["checkout_mode"] == "overlay"
    assert body["paddle_js_ready"] is True
    assert body["sandbox"] is True
    assert body["client_token"] == "test_" + "A" * 27
    assert body["client_token_error"] == ""
    assert body["grant_tier_enabled"] is False


def test_billing_config_never_exposes_an_api_key_as_client_token(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_CHECKOUT_MODE", "overlay")
    monkeypatch.setattr(settings, "PADDLE_CLIENT_SIDE_TOKEN", "pdl_sdbx_apikey_secret")
    app = FastAPI()
    app.include_router(billing_router)
    body = TestClient(app).get("/billing/config").json()
    assert body["checkout_mode"] == "redirect"
    assert body["client_token_error"] == "client_token_invalid"
    assert "pdl_" not in str(body)


# ---------------- Checkout ----------------


def test_checkout_fails_closed_without_key(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "")
    app = FastAPI()
    app.include_router(billing_router)
    app.dependency_overrides[get_current_user_id] = lambda: USER_ID
    response = TestClient(app).post("/billing/checkout", json={"price_id": "evil"})
    assert response.status_code == 503
    assert response.json() == {"error": "paddle_not_configured"}


@pytest.mark.asyncio
async def test_checkout_creates_pending_order_and_ignores_frontend_price(monkeypatch):
    engine, maker = await _make_db(seed_order=False)
    _configure(monkeypatch)
    calls = []

    async def fake_create(**kw):
        calls.append(kw)
        return {
            "id": "txn_new_1",
            "url": "https://sandbox-checkout.paddle.com/txn_new_1",
            "request_id": kw["request_id"],
            "mode": "sandbox",
        }

    monkeypatch.setattr(billing_module, "create_checkout", fake_create)
    with TestClient(_app(maker)) as client:
        response = client.post(
            "/billing/checkout",
            json={"price_id": "pri_evil", "custom_price": 1},
        )
    assert response.status_code == 200
    assert response.json()["checkout_url"].startswith("https://")
    assert response.json()["transaction_id"] == "txn_new_1"
    assert calls[0]["price_id"] == "pri_aaaaaaaaaaaaaaaaaaaaaaaaaa"  # front-end parameters ignored
    assert calls[0]["user_id"] == str(USER_ID)
    assert calls[0]["request_id"]

    async with maker() as session:
        orders = (await session.execute(select(PaymentOrder))).scalars().all()
        assert len(orders) == 1
        assert orders[0].status == "pending"
        assert orders[0].stripe_session_id == "txn_new_1"
        assert orders[0].user_id == USER_ID
    await engine.dispose()


@pytest.mark.asyncio
async def test_checkout_gateway_failure_returns_502(monkeypatch):
    engine, maker = await _make_db(seed_order=False)
    _configure(monkeypatch)

    async def boom(**kw):
        raise PaddleGatewayError("paddle_unreachable")

    monkeypatch.setattr(billing_module, "create_checkout", boom)
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/checkout", json={})
    assert response.status_code == 502
    assert response.json() == {"error": "paddle_unreachable"}
    async with maker() as session:
        count = (await session.execute(select(func.count()).select_from(PaymentOrder))).scalar_one()
        assert count == 0
    await engine.dispose()


@pytest.mark.asyncio
async def test_checkout_400_surfaces_paddle_field_hints(monkeypatch):
    """An upstream 400 is a validation problem, reported with safe field hints."""
    engine, maker = await _make_db(seed_order=False)
    _configure(monkeypatch)

    async def boom(**kw):
        raise PaddleGatewayError(
            "paddle_invalid_request",
            diagnostic={
                "error": "invalid_field",
                "fields": "items.0.price_id",
                "detail": "must match the pri_ pattern",
                "request_id": "9346b365-4cad-43a6-b7c1-48ff6a1c7836",
            },
        )

    monkeypatch.setattr(billing_module, "create_checkout", boom)
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/checkout", json={})
    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "paddle_invalid_request"
    assert body["fields"] == "items.0.price_id"
    assert body["request_id"] == "9346b365-4cad-43a6-b7c1-48ff6a1c7836"
    await engine.dispose()


@pytest.mark.asyncio
async def test_checkout_unexpected_error_is_structured_not_bare_502(monkeypatch, caplog):
    """A translation bug must not become an opaque nginx 502."""
    engine, maker = await _make_db(seed_order=False)
    _configure(monkeypatch)

    async def boom(**kw):
        raise RuntimeError("unexpected internal detail that must not leak")

    monkeypatch.setattr(billing_module, "create_checkout", boom)
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/checkout", json={})
    assert response.status_code == 502
    assert response.json() == {"error": "paddle_checkout_internal_error"}
    assert "unexpected internal detail" not in response.text
    assert "paddle checkout unexpected error" in caplog.text
    await engine.dispose()


# ---------------- Webhook ----------------


def test_webhook_rejects_invalid_signature(monkeypatch):
    _configure(monkeypatch)
    app = FastAPI()
    app.include_router(billing_router)
    response = TestClient(app).post("/billing/webhook", content=_event())
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_signature"}


def test_webhook_rejects_when_secret_is_missing(monkeypatch):
    """No 'accept unsigned' back door: an empty secret must reject everything."""
    _configure(monkeypatch, secret="")
    app = FastAPI()
    app.include_router(billing_router)
    payload = _event()
    response = TestClient(app).post(
        "/billing/webhook", content=payload, headers=_headers(payload)
    )
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_signature"}


@pytest.mark.asyncio
async def test_webhook_is_idempotent(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = _event("evt_dup_1")
    with TestClient(_app(maker)) as client:
        first = client.post("/billing/webhook", content=payload, headers=_headers(payload))
        second = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert first.status_code == 200 and first.json()["received"] is True
    assert second.json().get("duplicate") is True
    async with maker() as session:
        count = (await session.execute(select(func.count()).select_from(PaymentEvent))).scalar_one()
        assert count == 1
    await engine.dispose()


@pytest.mark.asyncio
async def test_replay_with_new_notification_id_is_still_deduplicated(monkeypatch):
    """Paddle replays keep event_id but change notification_id."""
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = _event("evt_replay_1")
    replay = json.loads(payload)
    replay["notification_id"] = "ntf_replayed"
    replay_bytes = json.dumps(replay).encode("utf-8")
    with TestClient(_app(maker)) as client:
        client.post("/billing/webhook", content=payload, headers=_headers(payload))
        resp = client.post(
            "/billing/webhook", content=replay_bytes, headers=_headers(replay_bytes)
        )
    assert resp.json().get("duplicate") is True
    async with maker() as session:
        count = (await session.execute(select(func.count()).select_from(PaymentEvent))).scalar_one()
        assert count == 1
    await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_marks_order_paid_with_amount(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = _event("evt_paid_1")
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert response.status_code == 200
    async with maker() as session:
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"
        assert order.amount_total == 29900
        assert order.currency == "USD"
    await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_never_issues_a_credential(monkeypatch):
    """RED LINE: paying $299 must never create an A8/A9 VC."""
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = _event("evt_redline")
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert response.status_code == 200
    async with maker() as session:
        count = (await session.execute(select(func.count()).select_from(Credential))).scalar_one()
        assert count == 0
    await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_ignores_unmapped_event(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = _event("evt_other", event_type="subscription.created")
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert response.status_code == 200
    async with maker() as session:
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "pending"
        events = (await session.execute(select(func.count()).select_from(PaymentEvent))).scalar_one()
        assert events == 1
    await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_rejects_creem_shaped_payload(monkeypatch):
    """Creem used {id, eventType, object}; Paddle needs event_id/event_type."""
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = json.dumps(
        {"id": "evt_old", "eventType": "checkout.completed", "object": {"id": TXN_ID}}
    ).encode("utf-8")
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert response.status_code == 400
    assert response.json() == {"error": "invalid_payload"}
    await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_without_matching_order_does_not_invent_one(monkeypatch):
    engine, maker = await _make_db(seed_order=False)
    _configure(monkeypatch)
    payload = _event("evt_orphan")
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert response.status_code == 200
    async with maker() as session:
        count = (await session.execute(select(func.count()).select_from(PaymentOrder))).scalar_one()
        assert count == 0
    await engine.dispose()


@pytest.mark.asyncio
async def test_failed_payment_marks_order_canceled(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    payload = _event("evt_failed", event_type="transaction.payment_failed")
    with TestClient(_app(maker)) as client:
        response = client.post("/billing/webhook", content=payload, headers=_headers(payload))
    assert response.status_code == 200
    async with maker() as session:
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "canceled"
    await engine.dispose()


# ---------------- Reconciliation safety net ----------------


def _install_fake_lookup(monkeypatch, status="completed", paid=True):
    async def fake(txn_id: str):
        return {
            "id": txn_id,
            "status": status,
            "paid": paid,
            "amount_total": "29900",
            "currency": "USD",
        }

    monkeypatch.setattr(billing_module, "fetch_transaction", fake)


@pytest.mark.asyncio
async def test_reconcile_paid_transaction_settles_own_order(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    _install_fake_lookup(monkeypatch)
    with TestClient(_app(maker)) as client:
        resp = client.post("/billing/reconcile", json={})
    assert resp.status_code == 200
    assert resp.json()["checked"] == 1
    assert resp.json()["updated"] == 1
    async with maker() as session:
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"
        assert order.amount_total == 29900
        events = (await session.execute(select(PaymentEvent))).scalars().all()
        assert [e.event_id for e in events] == [f"reconcile:{TXN_ID}"]
    await engine.dispose()


@pytest.mark.asyncio
async def test_reconcile_never_trusts_client_status_or_amount(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    _install_fake_lookup(monkeypatch, status="b-ready", paid=False)
    with TestClient(_app(maker)) as client:
        resp = client.post(
            "/billing/reconcile",
            json={"transaction_id": TXN_ID, "status": "paid", "amount_total": 1},
        )
    assert resp.status_code == 200
    assert resp.json()["updated"] == 0
    async with maker() as session:
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "pending"
        assert order.amount_total is None
    await engine.dispose()


@pytest.mark.asyncio
async def test_reconcile_cannot_touch_another_users_transaction(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    _install_fake_lookup(monkeypatch)
    with TestClient(_app(maker)) as client:
        resp = client.post("/billing/reconcile", json={"transaction_id": "txn_someone_else"})
    assert resp.status_code == 200
    assert resp.json() == {"checked": 0, "updated": 0, "items": []}
    async with maker() as session:
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "pending"
    await engine.dispose()


@pytest.mark.asyncio
async def test_reconcile_rejects_malformed_transaction_id(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    with TestClient(_app(maker)) as client:
        resp = client.post("/billing/reconcile", json={"transaction_id": "../../admin"})
    assert resp.status_code == 400
    assert resp.json() == {"error": "invalid_transaction_id"}
    await engine.dispose()


def test_webhook_failure_logs_safe_diagnostic(monkeypatch, caplog):
    """A wrong secret must produce actionable logs without leaking secrets."""
    import logging

    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", SECRET)
    app = FastAPI()
    app.include_router(billing_router)
    payload = _event()
    with caplog.at_level(logging.WARNING, logger="vettedroom.billing"):
        response = TestClient(app).post(
            "/billing/webhook", content=payload, headers={"paddle-signature": "ts=1;h1=deadbeef"}
        )
    assert response.status_code == 400
    line = caplog.text
    assert "signature_match=" in line and "parse=" in line and "ts_fresh=" in line
    assert SECRET not in line
    assert "deadbeef" not in line
