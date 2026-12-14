"""GDPR 硬删除测试：个人数据清零、状态位留墓碑、财务记录脱敏保留。"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.crypto.status_list as status_list_module
import app.models  # noqa: F401
from app.api.v1.admin import EraseRequest, erase_user
from app.core.config import settings
from app.db.base import Base
from app.models.connection import Connection
from app.models.credential import Credential
from app.models.invite_code import InviteCode
from app.models.message import Message
from app.models.payment import PaymentOrder
from app.models.status_list import CredentialStatus
from app.models.user import User
from app.models.verification_session import VerificationSession


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _seed(engine) -> tuple[uuid.UUID, int]:
    """造一个完整用户：邀请码 / 验证会话 / 凭证 / 状态位 / 连接 / 私信 / 订单。"""
    maker = async_sessionmaker(engine, expire_on_commit=False)
    invite_id = uuid.uuid4()
    user_id = uuid.uuid4()
    other_id = uuid.uuid4()
    session_id = uuid.uuid4()
    credential_id = uuid.uuid4()
    connection_id = uuid.uuid4()
    index = 7
    now = _now()

    async with maker() as db:
        db.add(
            InviteCode(
                id=invite_id,
                code="INVITE-TEST-0001",
                inviter_id=uuid.uuid4(),
                max_uses=10,
                used_count=1,
                is_active=True,
                created_at=now,
            )
        )
        for uid, email in ((user_id, "owner@example.test"), (other_id, "peer@example.test")):
            db.add(
                User(
                    id=uid,
                    email=email,
                    password_placeholder="placeholder",
                    invite_code_id=invite_id,
                    short_bio="hello",
                    created_at=now,
                    updated_at=now,
                )
            )
        db.add(
            VerificationSession(
                id=session_id,
                user_id=user_id,
                target_tier="A8",
                data_source="zktls_primus",
                zkme_account="account-identifier",
                result="passed",
            )
        )
        db.add(
            Credential(
                id=credential_id,
                user_id=user_id,
                session_id=session_id,
                tier="A8",
                sd_jwt="eyJhbGciOiJFUzI1NiJ9.payload.signature",
                status_index=index,
                expires_at=now + timedelta(days=365),
                status="active",
                created_at=now,
            )
        )
        db.add(
            CredentialStatus(
                status_index=index,
                credential_id=str(credential_id),
                state=0,
                created_at=now,
                updated_at=now,
            )
        )
        db.add(
            Connection(
                id=connection_id,
                requester_id=user_id,
                target_id=other_id,
                status="approved",
                created_at=now,
            )
        )
        db.add(
            Message(
                id=uuid.uuid4(),
                connection_id=connection_id,
                sender_id=user_id,
                content="private note",
                created_at=now,
            )
        )
        db.add(
            PaymentOrder(
                id=uuid.uuid4(),
                user_id=user_id,
                stripe_session_id="cs_test_order_1",
                price_id="price_test_1",
                status="paid",
                amount_total=9900,
                currency="usd",
                created_at=now,
                updated_at=now,
            )
        )
        await db.commit()
    return user_id, index


@pytest.mark.asyncio
async def test_erase_removes_pii_but_keeps_status_tombstone(monkeypatch):
    monkeypatch.setattr(settings, "DATA_ERASURE_ENABLED", True)
    monkeypatch.setattr(settings, "DATA_ERASURE_REQUIRE_CONFIRM", True)
    monkeypatch.setattr(settings, "STRIPE_KEEP_FINANCIAL_RECORDS", True)
    revoke = AsyncMock()
    monkeypatch.setattr(status_list_module, "revoke_status_index_persisted", revoke)

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    user_id, index = await _seed(engine)

    async with maker() as db:
        response = await erase_user(
            user_id, EraseRequest(confirm="ERASE", reason="account closure"), None, db
        )

    assert response.status_code == 200
    body = response.body.decode("utf-8")
    assert '"status":"erased"' in body
    assert "owner@example.test" not in body

    # 状态位必须被置 INVALID，且 credential_id 不再关联自然人
    assert revoke.await_count == 1
    assert revoke.await_args.args[1] == index

    async with maker() as db:
        for model in (User, Credential, VerificationSession, Connection, Message):
            column = (
                User.id if model is User else
                Credential.user_id if model is Credential else
                VerificationSession.user_id if model is VerificationSession else
                Message.sender_id if model is Message else
                Connection.requester_id
            )
            # 另一个用户仍应存在，按 user_id 精确核对本次删除对象
            if model is User:
                count = (await db.execute(
                    select(func.count()).select_from(User).where(User.id == user_id)
                )).scalar_one()
            elif model is Connection:
                count = (await db.execute(
                    select(func.count()).select_from(Connection).where(
                        (Connection.requester_id == user_id) | (Connection.target_id == user_id)
                    )
                )).scalar_one()
            else:
                count = (await db.execute(
                    select(func.count()).select_from(model).where(column == user_id)
                )).scalar_one()
            assert count == 0, f"{model.__name__} still has rows"

        status_row = (
            await db.execute(
                select(CredentialStatus).where(CredentialStatus.status_index == index)
            )
        ).scalar_one()
        assert status_row.state == 1
        assert status_row.credential_id.startswith("erased:")

        order = (
            await db.execute(select(PaymentOrder))
        ).scalar_one()
        assert order.user_id is None  # 财务事实保留，人与数据解绑

    await engine.dispose()


@pytest.mark.asyncio
async def test_erase_requires_confirmation(monkeypatch):
    monkeypatch.setattr(settings, "DATA_ERASURE_ENABLED", True)
    monkeypatch.setattr(settings, "DATA_ERASURE_REQUIRE_CONFIRM", True)
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    user_id, _ = await _seed(engine)

    async with maker() as db:
        response = await erase_user(user_id, EraseRequest(confirm=""), None, db)
        assert response.status_code == 400
        assert (await db.execute(select(func.count()).select_from(User))).scalar_one() == 2

    await engine.dispose()


@pytest.mark.asyncio
async def test_erase_unknown_user_is_404(monkeypatch):
    monkeypatch.setattr(settings, "DATA_ERASURE_ENABLED", True)
    monkeypatch.setattr(settings, "DATA_ERASURE_REQUIRE_CONFIRM", False)
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async with maker() as db:
        response = await erase_user(uuid.uuid4(), None, None, db)
        assert response.status_code == 404

    await engine.dispose()
