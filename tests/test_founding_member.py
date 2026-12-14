"""Founding Member chip, directory gate and primary-cashier switch.

The important invariants:

* The main ``/billing`` cashier only switches to Dodo when **Live** credentials
  are complete. A ``dodo_test_`` key can never route real customers to Dodo's
  test host (fail-closed).
* A paid order yields ``founding_member=True`` but NEVER a tier: ``tier`` stays
  ``None`` until zkTLS verification issues an A8/A9 credential.
* The directory gate is enforced server-side on ``GET /api/v1/members``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401 - register every table
from app.api.v1.billing import billing_config
from app.api.v1.me import get_me
from app.api.v1.members import list_members
from app.core.config import settings as app_settings
from app.db.base import Base
from app.models.payment import PaymentOrder
from app.payments import entitlement as ent

ROOT = Path(__file__).resolve().parents[1]
SECRET = "whsec_" + base64.b64encode(b"vettedroom-unit-signing-key-32bytes!").decode("ascii")


def drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


@pytest.fixture(autouse=True)
def _clean_config(monkeypatch):
    """Start from a complete *sandbox* Dodo config (4 injected variables)."""
    monkeypatch.setattr(app_settings, "CHECKOUT_PROVIDER", "auto")
    monkeypatch.setattr(app_settings, "DIRECTORY_STRICT_PAID_ONLY", False)
    monkeypatch.setattr(app_settings, "DODO_ENABLED", True)
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "test_mode")
    monkeypatch.setattr(app_settings, "DODO_API_KEY", "dodo_test_unit_key")
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "pdt_test_299")
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_TOLERANCE_S", 300)
    monkeypatch.setattr(app_settings, "DODO_API_BASE", "")


def _live(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "live")
    monkeypatch.setattr(app_settings, "DODO_API_KEY", "dodo_live_unit_key")


def _gate_db(paid: int, verified: int) -> MagicMock:
    db = MagicMock()
    result = MagicMock()
    result.one.return_value = (paid, verified)
    db.execute = AsyncMock(return_value=result)
    return db


# ---------------------------------------------------------------------------
# 1. Primary cashier switch (fail-closed)
# ---------------------------------------------------------------------------
def test_auto_stays_on_paddle_with_sandbox_credentials() -> None:
    assert ent.dodo_live_ready() is False
    assert ent.resolve_checkout_provider() == "paddle"


def test_auto_switches_to_dodo_only_with_all_four_live_credentials(monkeypatch) -> None:
    _live(monkeypatch)
    assert ent.dodo_live_ready() is True
    assert ent.resolve_checkout_provider() == "dodo"


def test_explicit_dodo_still_refuses_a_test_key(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "CHECKOUT_PROVIDER", "dodo")
    assert ent.resolve_checkout_provider() == "paddle"


def test_paddle_is_an_instant_rollback_even_with_live_credentials(monkeypatch) -> None:
    _live(monkeypatch)
    monkeypatch.setattr(app_settings, "CHECKOUT_PROVIDER", "paddle")
    assert ent.resolve_checkout_provider() == "paddle"


@pytest.mark.parametrize("missing", ("DODO_API_KEY", "DODO_PRODUCT_ID", "DODO_WEBHOOK_SECRET"))
def test_missing_live_credential_blocks_the_switch(monkeypatch, missing: str) -> None:
    _live(monkeypatch)
    monkeypatch.setattr(app_settings, missing, "")
    assert ent.dodo_live_ready() is False
    assert ent.resolve_checkout_provider() == "paddle"


def test_live_key_with_test_environment_does_not_switch(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DODO_API_KEY", "dodo_live_unit_key")
    assert ent.dodo_live_ready() is False
    assert ent.resolve_checkout_provider() == "paddle"


def test_billing_config_reports_switch_without_leaking_secrets() -> None:
    body = drive(billing_config())
    assert body["checkout_provider"] == "paddle"
    assert body["dodo_live_ready"] is False
    assert "checkout_enabled" in body
    assert "provider" in body  # UptimeRobot keyword baseline stays stable
    assert "DODO_API_KEY" not in json.dumps(body)
    assert "whsec_" not in json.dumps(body)


# ---------------------------------------------------------------------------
# 2. Entitlement snapshot (real SQLite: proves the scalar subqueries execute)
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture
async def maker():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.mark.asyncio
async def test_paid_order_from_either_provider_counts(maker) -> None:
    uid = uuid4()
    async with maker() as db:
        db.add(PaymentOrder(stripe_session_id="cks_dodo_1", price_id="pdt_299", status="paid", user_id=uid))
        db.add(PaymentOrder(stripe_session_id="txn_paddle_1", price_id="pri_299", status="pending", user_id=uid))
        await db.commit()
        snap = await ent.entitlement_snapshot(db, uid)
    assert snap["paid"] is True
    assert snap["verified"] is False


@pytest.mark.asyncio
async def test_refunded_order_no_longer_unlocks(maker) -> None:
    uid = uuid4()
    async with maker() as db:
        db.add(PaymentOrder(stripe_session_id="cks_refunded", price_id="pdt_299", status="refunded", user_id=uid))
        await db.commit()
        snap = await ent.entitlement_snapshot(db, uid)
    assert snap["paid"] is False


@pytest.mark.asyncio
async def test_another_users_order_does_not_unlock(maker) -> None:
    owner, other = uuid4(), uuid4()
    async with maker() as db:
        db.add(PaymentOrder(stripe_session_id="cks_other", price_id="pdt_299", status="paid", user_id=owner))
        await db.commit()
        assert (await ent.entitlement_snapshot(db, other))["paid"] is False


def test_directory_unlocks_for_paid_even_while_unverified() -> None:
    assert drive(ent.can_access_directory(_gate_db(1, 0), uuid4())) is True


def test_directory_unlocks_for_verified_beta_member() -> None:
    assert drive(ent.can_access_directory(_gate_db(0, 1), uuid4())) is True


def test_directory_locks_unpaid_unverified_user() -> None:
    assert drive(ent.can_access_directory(_gate_db(0, 0), uuid4())) is False


def test_strict_paywall_locks_verified_but_unpaid_member(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DIRECTORY_STRICT_PAID_ONLY", True)
    assert drive(ent.can_access_directory(_gate_db(0, 1), uuid4())) is False


# ---------------------------------------------------------------------------
# 3. Server-side directory gate
# ---------------------------------------------------------------------------
def test_members_endpoint_returns_403_when_locked() -> None:
    resp = drive(list_members(db=_gate_db(0, 0), viewer_id=uuid4()))
    assert isinstance(resp, JSONResponse)
    assert resp.status_code == 403
    assert json.loads(resp.body)["error"] == "directory_locked"


def test_members_endpoint_serves_data_for_paid_user() -> None:
    db = MagicMock()
    gate = MagicMock()
    gate.one.return_value = (1, 0)
    rows = MagicMock()
    rows.all.return_value = [(uuid4(), "A8", "hello", True)]
    founding = MagicMock()
    founding.scalars.return_value.all.return_value = []
    db.execute = AsyncMock(side_effect=[gate, rows, founding])
    body = drive(list_members(db=db, viewer_id=uuid4()))
    assert len(body["members"]) == 1
    assert set(body["members"][0].keys()) == {
        "id", "tier", "short_bio", "founding_member", "is_genesis_node"
    }
    assert body["members"][0]["is_genesis_node"] is True
    assert body["members"][0]["founding_member"] is False


def test_members_endpoint_serves_data_for_verified_user() -> None:
    db = MagicMock()
    gate = MagicMock()
    gate.one.return_value = (0, 1)
    rows = MagicMock()
    rows.all.return_value = []
    founding = MagicMock()
    founding.scalars.return_value.all.return_value = []
    db.execute = AsyncMock(side_effect=[gate, rows, founding])
    assert drive(list_members(db=db, viewer_id=uuid4())) == {"members": []}


# ---------------------------------------------------------------------------
# 4. /me: Founding Member is a payment flag, not a tier
# ---------------------------------------------------------------------------
def test_me_reports_founding_member_but_no_tier() -> None:
    user = MagicMock()
    user.id = uuid4()
    user.email = "member@example.com"
    user.short_bio = ""
    user.holder_public_jwk = None
    r_user = MagicMock()
    r_user.scalar_one_or_none.return_value = user
    r_cred = MagicMock()
    r_cred.scalar_one_or_none.return_value = None
    r_ent = MagicMock()
    r_ent.one.return_value = (1, 0)
    db = MagicMock()
    db.execute = AsyncMock(side_effect=[r_user, r_cred, r_ent])

    body = json.loads(drive(get_me(user_id=user.id, db=db)).body)
    assert body["founding_member"] is True
    assert body["tier"] is None  # RED LINE: payment never grants a tier


def test_me_reports_no_founding_member_without_a_paid_order() -> None:
    user = MagicMock()
    user.id = uuid4()
    user.email = "member@example.com"
    user.short_bio = ""
    user.holder_public_jwk = None
    r_user = MagicMock()
    r_user.scalar_one_or_none.return_value = user
    r_cred = MagicMock()
    r_cred.scalar_one_or_none.return_value = None
    r_ent = MagicMock()
    r_ent.one.return_value = (0, 0)
    db = MagicMock()
    db.execute = AsyncMock(side_effect=[r_user, r_cred, r_ent])
    assert json.loads(drive(get_me(user_id=user.id, db=db)).body)["founding_member"] is False


# ---------------------------------------------------------------------------
# 5. Static front-end + RED LINE guards
# ---------------------------------------------------------------------------
def _html(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_dashboard_has_founding_chip_and_directory_lock() -> None:
    html = _html("app/static/dashboard.html")
    assert "foundingBadge" in html
    assert "Founding Member" in html
    assert "not a verification credential" in html
    assert "me.founding_member" in html
    assert "showDirectoryLock" in html
    assert "directory_locked" in html
    assert "/api/v1/dodo/reconcile" in html


def test_billing_switches_cashier_and_keeps_paddle_fallback() -> None:
    html = _html("app/static/billing.html")
    assert "billingCfg.checkout_provider === \"dodo\"" in html
    assert "/api/v1/dodo/checkout" in html
    assert "/api/v1/dodo/orders" in html
    assert "confirmDodoPayment" in html
    assert "cfg.checkout_enabled" in html
    assert "https://cdn.paddle.com/paddle/v2/paddle.js" in html
    assert "Paddle.Checkout.open" in html
    assert "Secure checkout is hosted by Paddle" not in html
    assert "payment never grants a tier" in html


def test_no_payment_module_imports_tier_grant() -> None:
    for relative in (
        "app/payments/entitlement.py",
        "app/api/v1/me.py",
        "app/api/v1/members.py",
    ):
        text = _html(relative)
        assert "import tier_grant" not in text, relative
        assert "from app.payments.tier_grant" not in text, relative
