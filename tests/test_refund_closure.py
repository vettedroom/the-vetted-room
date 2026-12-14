"""Paddle refund closure: a real refund revokes credentials in the same txn.

The webhook must distinguish an approved refund from a pending approval and
from a credit. Replay and idempotency are asserted, as is the reconciliation
helper that reads Paddle's authoritative adjustments API.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from fastapi.testclient import TestClient
from openvc.keys import P256SigningKey
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401 - register tables
from app.api.v1.billing import router as billing_router
from app.crypto.credential_issuer import build_issuer_did
from app.crypto.status_list import (
    configure_status_list,
    make_status_resolver,
    reset_status_list,
)
from app.db.base import Base
from app.db.session import get_db
from app.models.credential import Credential
from app.models.invite_code import InviteCode
from app.models.payment import PaymentEvent, PaymentOrder
from app.models.status_list import CredentialStatus
from app.models.user import User
from app.models.verification_session import VerificationSession
from app.payments import paddle_client as pc
from app.payments.refund_closure import is_effective_refund, is_pending_refund

SECRET = "pdl_ntfset_refund_secret_0123456789"
USER_ID = uuid4()
TXN = "txn_refund_1"


def _payload(event_id: str, event_type: str, action: str, status: str) -> bytes:
    return json.dumps(
        {
            "event_id": event_id,
            "event_type": event_type,
            "notification_id": "ntf_" + event_id,
            "data": {
                "id": "adj_01",
                "action": action,
                "status": status,
                "type": "full",
                "transaction_id": TXN,
                "currency_code": "USD",
                "totals": {"total": "29900", "currency_code": "USD"},
            },
        }
    ).encode("utf-8")


def _headers(body: bytes) -> dict[str, str]:
    stamp = str(int(time.time()))
    digest = hmac.new(
        SECRET.encode("utf-8"), stamp.encode("ascii") + b":" + body, hashlib.sha256
    ).hexdigest()
    return {"paddle-signature": f"ts={stamp};h1={digest}"}


@pytest_asyncio.fixture
async def refund_db(monkeypatch):
    reset_status_list()
    key = P256SigningKey.generate("0")
    configure_status_list(
        signing_key=key,
        issuer=build_issuer_did(key),
        uri="https://vettedroom.com/status/1",
        size=128,
    )
    monkeypatch.setattr(pc.settings, "PADDLE_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(pc.settings, "PADDLE_WEBHOOK_TOLERANCE_S", 5)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    invite_id = uuid4()
    async with maker() as db:
        db.add(
            InviteCode(
                id=invite_id,
                code="INV-REFUND",
                inviter_id=uuid4(),
                max_uses=10,
                used_count=0,
                is_active=True,
                created_at=now,
            )
        )
        db.add(
            User(
                id=USER_ID,
                email="refund@example.test",
                password_placeholder="placeholder",
                invite_code_id=invite_id,
                created_at=now,
                updated_at=now,
            )
        )
        db.add(
            PaymentOrder(
                id=uuid4(),
                user_id=USER_ID,
                stripe_session_id=TXN,
                price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa",
                status="paid",
            )
        )
        for index in (0, 1):
            cred_id = uuid4()
            session_id = uuid4()
            db.add(
                VerificationSession(
                    id=session_id,
                    user_id=USER_ID,
                    target_tier="A8",
                    data_source="zktls_zkme",
                    zkme_account="acct",
                    result="passed",
                    concluded_at=now,
                )
            )
            db.add(
                Credential(
                    id=cred_id,
                    user_id=USER_ID,
                    session_id=session_id,
                    tier="A8",
                    sd_jwt="header.body.sig",
                    status_index=index,
                    expires_at=now + timedelta(days=365),
                )
            )
            db.add(
                CredentialStatus(
                    status_index=index, credential_id=str(cred_id), state=0
                )
            )
        await db.commit()

    async def override_db():
        async with maker() as session:
            yield session

    app = FastAPI()
    app.include_router(billing_router)
    app.dependency_overrides[get_db] = override_db
    try:
        yield app, maker, make_status_resolver()
    finally:
        await engine.dispose()
        reset_status_list()


async def _post(app, body: bytes):
    client = TestClient(app)
    return client.post("/billing/webhook", content=body, headers=_headers(body))


@pytest.mark.asyncio
async def test_approved_adjustment_refund_revokes_all_credentials(refund_db) -> None:
    app, maker, resolver = refund_db
    body = _payload("evt_refund_approved", "adjustment.created", "refund", "approved")
    assert (await _post(app, body)).status_code == 200

    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "refunded"
        states = (
            await db.execute(select(CredentialStatus.state).order_by(CredentialStatus.status_index))
        ).scalars().all()
        assert states == [1, 1]
        statuses = (
            await db.execute(select(Credential.status).order_by(Credential.status_index))
        ).scalars().all()
        assert statuses == ["revoked", "revoked"]
        events = (
            await db.execute(select(func.count()).select_from(PaymentEvent))
        ).scalar_one()
        assert events == 1


@pytest.mark.asyncio
async def test_pending_approval_does_not_revoke_early(refund_db) -> None:
    app, maker, _ = refund_db
    body = _payload(
        "evt_refund_pending", "adjustment.created", "refund", "pending_approval"
    )
    assert (await _post(app, body)).status_code == 200
    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"
        states = (
            await db.execute(select(CredentialStatus.state).order_by(CredentialStatus.status_index))
        ).scalars().all()
        assert states == [0, 0]


@pytest.mark.asyncio
async def test_adjustment_updated_approval_revokes(refund_db) -> None:
    app, maker, _ = refund_db
    body = _payload("evt_refund_updated", "adjustment.updated", "refund", "approved")
    assert (await _post(app, body)).status_code == 200
    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "refunded"


@pytest.mark.asyncio
async def test_replayed_refund_is_idempotent(refund_db) -> None:
    app, maker, _ = refund_db
    body = _payload("evt_refund_replay", "adjustment.created", "refund", "approved")
    first = await _post(app, body)
    second = await _post(app, body)
    assert first.status_code == 200 and second.status_code == 200
    assert second.json().get("duplicate") is True
    async with maker() as db:
        assert (
            await db.execute(select(func.count()).select_from(PaymentEvent))
        ).scalar_one() == 1


@pytest.mark.asyncio
async def test_credit_adjustment_never_revokes(refund_db) -> None:
    app, maker, resolver = refund_db
    body = _payload("evt_credit", "adjustment.created", "credit", "approved")
    assert (await _post(app, body)).status_code == 200
    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"


def test_refund_classifier() -> None:
    assert is_effective_refund("adjustment.created", {"action": "refund", "status": "approved"})
    assert not is_effective_refund(
        "adjustment.created", {"action": "refund", "status": "pending_approval"}
    )
    assert is_pending_refund(
        "adjustment.created", {"action": "refund", "status": "pending_approval"}
    )
    assert not is_effective_refund("adjustment.created", {"action": "credit", "status": "approved"})
    assert is_effective_refund("refund.created", {})


@pytest.mark.asyncio
async def test_list_refund_adjustments_uses_authoritative_endpoint(monkeypatch) -> None:
    monkeypatch.setattr(pc.settings, "PADDLE_API_KEY", "pdl_key")
    monkeypatch.setattr(pc.settings, "PADDLE_ENVIRONMENT", "production")
    monkeypatch.setattr(pc.settings, "PADDLE_API_BASE", "")

    class _Response:
        status_code = 200

        def json(self):
            return {
                "data": [
                    {
                        "id": "adj_1",
                        "transaction_id": TXN,
                        "action": "refund",
                        "status": "approved",
                    },
                    {"id": "no_txn"},
                ]
            }

    calls: list[tuple[str, dict]] = []

    class _Client:
        async def get(self, url, *, params, headers):  # noqa: ANN001
            calls.append((url, params))
            return _Response()

    found = await pc.list_refund_adjustments([TXN, TXN], client=_Client())
    assert calls[0][0] == "https://api.paddle.com/adjustments"
    assert calls[0][1]["status"] == "approved"
    assert calls[0][1]["transaction_id"] == TXN  # deduplicated
    assert len(found) == 1 and found[0]["id"] == "adj_1"
