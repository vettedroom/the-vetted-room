"""RED LINE guard: payment must never issue an A8/A9 credential.

The Creem-era ``tier_grant`` module is retained as dead legacy code, but no
request path imports it any more. These tests replace the old "demo grant"
orchestration suite: they assert that the retired switch cannot resurrect
credential issuance through the Paddle webhook, and that the startup hook
screams if the switch ever reappears from an old .env backup.

A8 / A9 mean "net worth above a threshold, proven by zkTLS" and may only be
issued by POST /api/v1/verify/callback.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import logging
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
from app.main import _warn_about_release_flags
from app.models.credential import Credential
from app.models.invite_code import InviteCode
from app.models.payment import PaymentOrder
from app.models.user import User
from app.payments import tier_grant

SECRET = "pdl_ntfset_legacy_red_line_test"
USER_ID = uuid4()
TXN_ID = "txn_red_line_1"


def _sig(payload: bytes) -> str:
    stamp = str(int(time.time()))
    digest = hmac.new(
        SECRET.encode("utf-8"), stamp.encode("ascii") + b":" + payload, hashlib.sha256
    ).hexdigest()
    return f"ts={stamp};h1={digest}"


def _event(event_id: str = "evt_red_line") -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": "transaction.completed",
            "data": {
                "id": TXN_ID,
                "currency_code": "USD",
                "details": {"totals": {"total": "29900"}},
            },
        }
    ).encode("utf-8")


async def _make_db():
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
                code="INV-REDLINE-1",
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
                email="redline@example.test",
                password_placeholder="placeholder",
                invite_code_id=invite_id,
                created_at=now,
                updated_at=now,
            )
        )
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


def _configure(monkeypatch, *, legacy_switch: str = ""):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_aaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", "sandbox")
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_TOLERANCE_S", 5)
    monkeypatch.setattr(settings, "CREEM_GRANT_TIER_ON_PAYMENT", legacy_switch)


def _post(app, event_id: str = "evt_red_line"):
    payload = _event(event_id)
    with TestClient(app) as client:
        return client.post(
            "/billing/webhook",
            content=payload,
            headers={"paddle-signature": _sig(payload)},
        )


def test_legacy_grant_switch_is_off_by_default():
    assert tier_grant.grant_tier() is None


def test_billing_module_does_not_import_tier_grant():
    """No request path may reach the retired credential-granting module."""
    source = inspect.getsource(billing_module)
    assert "from app.payments.tier_grant import" not in source
    assert "grant_tier_for_paid_order" not in source
    assert not hasattr(billing_module, "tier_grant")


def test_billing_config_reports_grant_disabled(monkeypatch):
    _configure(monkeypatch)
    app = FastAPI()
    app.include_router(billing_router)
    body = TestClient(app).get("/billing/config").json()
    assert body["grant_tier_enabled"] is False


@pytest.mark.asyncio
async def test_paid_webhook_never_issues_credential_even_if_legacy_switch_is_set(monkeypatch):
    """Strongest guard: restoring the old .env value must NOT buy an A8."""
    engine, maker = await _make_db()
    _configure(monkeypatch, legacy_switch="A8")
    assert _post(_app(maker)).status_code == 200
    async with maker() as session:
        creds = (await session.execute(select(func.count()).select_from(Credential))).scalar_one()
        assert creds == 0
        order = (await session.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"  # billing still works, no VC issued
    await engine.dispose()


@pytest.mark.asyncio
async def test_orders_never_report_credential_issued(monkeypatch):
    engine, maker = await _make_db()
    _configure(monkeypatch)
    app = _app(maker)
    assert _post(app, "evt_orders_1").status_code == 200
    with TestClient(app) as client:
        body = client.get("/billing/orders").json()
    assert body["items"][0]["credential_issued"] is False
    await engine.dispose()


def test_startup_errors_if_legacy_grant_switch_reappears(monkeypatch, caplog):
    _configure(monkeypatch, legacy_switch="A8")
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    monkeypatch.setattr(settings, "ALLOW_MOCK", False)
    with caplog.at_level(logging.ERROR):
        _warn_about_release_flags()
    assert "LEGACY PAYMENT-TO-TIER SWITCH IS SET" in caplog.text
    assert "never issue" in caplog.text
