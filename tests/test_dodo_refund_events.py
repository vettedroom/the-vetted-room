"""Dodo refund / chargeback closure contract.

The boss asked whether ``refund.created`` / ``adjustment.created`` are handled.
Those are PADDLE Billing event names, NOT Dodo's. Dodo's official catalog
publishes ``refund.succeeded`` and ``dispute.lost``. This module pins the
Dodo-side truth:

  - the effective-refund event table is Dodo's, not Paddle's;
  - a final refund / lost dispute revokes credentials via refund_closure;
  - pending / failed / opened never revoke.
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1 import dodo_billing
from app.core.config import settings as app_settings
from app.db.base import Base
from app.db.session import get_db
from app.models.credential import Credential
from app.models.payment import PaymentOrder
from tests.test_dodo_client import PAYMENT_ID, SECRET, SESSION_ID, USER_ID, _event, _sign


@pytest.fixture(autouse=True)
def _dodo_defaults(monkeypatch):
    """Clean test-mode Dodo config; module-local fixtures are not shared."""
    monkeypatch.setattr(app_settings, "DODO_ENABLED", True)
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "test_mode")
    monkeypatch.setattr(app_settings, "DODO_API_KEY", "dodo_test_unit_key")
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "pdt_test_299")
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_TOLERANCE_S", 300)
    monkeypatch.setattr(app_settings, "DODO_API_BASE", "")
    monkeypatch.setattr(app_settings, "DODO_RETURN_URL", "https://thevettedroom.com/dashboard")


@pytest_asyncio.fixture
async def dodo_db():
    """Own DB fixture: module-local pytest fixtures are not shared across files."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def override_db():
        async with maker() as session:
            yield session

    app = FastAPI()
    app.include_router(dodo_billing.router)
    app.dependency_overrides[get_db] = override_db
    try:
        yield maker, app
    finally:
        await engine.dispose()


def test_dodo_event_catalog_uses_official_refund_events() -> None:
    """Dodo does not emit Paddle's refund.created / adjustment.created."""
    assert dodo_billing._EFFECTIVE_REFUND_EVENTS == frozenset(
        {"refund.succeeded", "dispute.lost"}
    )
    assert "refund.created" not in dodo_billing._EVENT_STATUS
    assert "adjustment.created" not in dodo_billing._EVENT_STATUS
    assert not dodo_billing._effective_refund("refund.created", "approved")
    assert not dodo_billing._effective_refund("adjustment.created", "approved")
    # Final refund / lost dispute revoke; pending / failed do not.
    assert dodo_billing._effective_refund("refund.succeeded", "succeeded")
    assert dodo_billing._effective_refund("refund.succeeded", "")
    assert dodo_billing._effective_refund("dispute.lost", "")
    assert not dodo_billing._effective_refund("refund.failed", "failed")
    assert not dodo_billing._effective_refund("dispute.opened", "open")
    assert not dodo_billing._effective_refund("refund.succeeded", "pending")


@pytest.mark.asyncio
async def test_lost_dispute_revokes_and_keeps_charge_total(dodo_db) -> None:
    """A lost dispute is a final chargeback and must revoke like a refund."""
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="paid",
            amount_total=29900, currency="USD",
        ))
        await db.commit()

    from fastapi.testclient import TestClient
    client = TestClient(app)
    paid = _event()
    assert client.post(
        "/dodo/webhook", content=paid,
        headers=_sign(paid, event_id="msg_dispute_paid")
    ).status_code == 200

    dispute = json.dumps({
        "business_id": "bus_test",
        "type": "dispute.lost",
        "timestamp": "2026-12-10T11:00:00Z",
        "data": {
            "payload_type": "Dispute",
            "payment_id": PAYMENT_ID,
            "dispute_id": "disp_1",
            "status": "lost",
        },
    }).encode()
    assert client.post(
        "/dodo/webhook", content=dispute,
        headers=_sign(dispute, event_id="msg_dispute_lost")
    ).status_code == 200

    async with maker() as db:
        order = (await db.execute(
            select(PaymentOrder).where(PaymentOrder.stripe_session_id == SESSION_ID)
        )).scalar_one()
        assert order.status == "refunded"
        assert order.amount_total == 29900  # chargeback did not overwrite the charge
        assert (await db.execute(select(Credential))).scalars().all() == []
