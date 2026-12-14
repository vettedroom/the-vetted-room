"""Admin aggregate metrics for the investor-facing Overview screen.

Aggregates only: no emails, no fingerprints, no amounts, no per-user rows.
Tier counts follow the directory rule (latest active, unexpired credential
per user), not lifetime issuance.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1.admin import admin_metrics
from app.crypto.credential_issuer import build_issuer_did
from openvc.keys import P256SigningKey

from app.crypto.status_list import (
    allocate_status_index,
    configure_status_list,
    reset_status_list,
)
from app.db.base import Base
from app.models.credential import Credential
from app.models.payment import PaymentOrder
from app.models.user import User
from app.models.verification_session import VerificationSession


@pytest_asyncio.fixture
async def metrics_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield maker
    finally:
        await engine.dispose()


def _user(email: str, created_at: datetime) -> User:
    return User(
        id=uuid4(), email=email, password_placeholder="x",
        invite_code_id=uuid4(), created_at=created_at, updated_at=created_at,
    )


def _session(user: User) -> VerificationSession:
    return VerificationSession(
        id=uuid4(), user_id=user.id, target_tier="A8",
        data_source="zktls_zkme", zkme_account="TEST_ACCOUNT",
        result="passed", concluded_at=datetime.now(timezone.utc),
    )


@pytest.mark.asyncio
async def test_metrics_aggregates_registrations_paid_and_tiers(metrics_db) -> None:
    reset_status_list()
    key = P256SigningKey.generate("metrics")
    configure_status_list(
        signing_key=key, issuer=build_issuer_did(key),
        uri="https://thevettedroom.com/.well-known/status-list", size=128,
    )

    now = datetime.now(timezone.utc)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    yesterday = today - timedelta(days=1)

    async with metrics_db() as db:
        u_today = _user("today@example.com", now)
        u_old = _user("old@example.com", yesterday)
        u_unverified = _user("unverified@example.com", yesterday)
        db.add_all([u_today, u_old, u_unverified])
        await db.flush()

        # Three paid orders but only two distinct paid users (u_today twice).
        # The refunded order must NOT count as currently paid.
        db.add_all([
            PaymentOrder(
                id=uuid4(), user_id=u_today.id, stripe_session_id="cs_1",
                price_id="pri_299", status="paid", amount_total=29900, currency="USD",
            ),
            PaymentOrder(
                id=uuid4(), user_id=u_today.id, stripe_session_id="cs_2",
                price_id="pri_299", status="paid", amount_total=29900, currency="USD",
            ),
            PaymentOrder(
                id=uuid4(), user_id=u_old.id, stripe_session_id="cs_3",
                price_id="pri_299", status="paid", amount_total=29900, currency="USD",
            ),
            PaymentOrder(
                id=uuid4(), user_id=u_unverified.id, stripe_session_id="cs_4",
                price_id="pri_299", status="refunded", amount_total=29900, currency="USD",
            ),
        ])

        s_today, s_old, s_unverified = (
            _session(u_today), _session(u_old), _session(u_unverified)
        )
        db.add_all([s_today, s_old, s_unverified])
        await db.flush()

        db.add_all([
            Credential(
                id=uuid4(), user_id=u_today.id, session_id=s_today.id,
                tier="A8", sd_jwt="s1",
                status_index=allocate_status_index("metrics-a8"),
                status="active",
                created_at=now - timedelta(days=2),
                expires_at=now + timedelta(days=30),
            ),
            Credential(
                id=uuid4(), user_id=u_old.id, session_id=s_old.id,
                tier="A9", sd_jwt="s2",
                status_index=allocate_status_index("metrics-a9"),
                status="active",
                created_at=now - timedelta(days=2),
                expires_at=now + timedelta(days=30),
            ),
            # Revoked credentials must not count as verified holders.
            Credential(
                id=uuid4(), user_id=u_unverified.id, session_id=s_unverified.id,
                tier="A8", sd_jwt="s3",
                status_index=allocate_status_index("metrics-revoked"),
                status="revoked",
                created_at=now - timedelta(days=10),
                expires_at=now + timedelta(days=30),
            ),
        ])
        await db.commit()

    result = await admin_metrics(_=None, db=metrics_db())
    assert result["registrations"] == {"total": 3, "today": 1}
    assert result["paid"] == {"users": 2, "orders": 3}
    assert result["tiers"] == {"A8": 1, "A9": 1, "verified_total": 2}
    assert result["generated_at"]
    # No personal / financial detail leaks through the aggregate response.
    blob = str(result)
    for forbidden in ("@example.com", "29900", "today@example", "fingerprint"):
        assert forbidden not in blob


@pytest.mark.asyncio
async def test_metrics_empty_database_returns_zeroes(metrics_db) -> None:
    result = await admin_metrics(_=None, db=metrics_db())
    assert result["registrations"] == {"total": 0, "today": 0}
    assert result["paid"] == {"users": 0, "orders": 0}
    assert result["tiers"] == {"A8": 0, "A9": 0, "verified_total": 0}
