"""Founding -> Standard pricing ladder ($299 -> $999).

Invariants locked here:
* only genuinely PAID distinct members consume a Founding slot;
* the product id is chosen on the server, never from a browser parameter;
* a missing Standard product id fails closed instead of silently charging $299;
* the public progress endpoint leaks no product ids, emails or member ids.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401
from app.api.v1.pricing import pricing_status
from app.core.config import settings as app_settings
from app.db.base import Base
from app.models.payment import PaymentOrder
from app.payments import pricing

ROOT = Path(__file__).resolve().parents[1]


@pytest_asyncio.fixture
async def maker():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture(autouse=True)
def _config(monkeypatch):
    monkeypatch.setattr(app_settings, "FOUNDING_MEMBER_LIMIT", 100)
    monkeypatch.setattr(app_settings, "PADDLE_PRICE_ID", "pri_founding_299")
    monkeypatch.setattr(app_settings, "PADDLE_STANDARD_PRICE_ID", "pri_standard_999")
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "pdt_founding_299")
    monkeypatch.setattr(app_settings, "DODO_STANDARD_PRODUCT_ID", "pdt_standard_999")


def _add_paid(db, n: int, status: str = "paid", same_user: bool = False) -> None:
    shared = uuid4()
    for i in range(n):
        db.add(
            PaymentOrder(
                stripe_session_id="txn_%s_%s" % (status, uuid4().hex),
                user_id=shared if same_user else uuid4(),
                price_id="pri_founding_299",
                status=status,
            )
        )


@pytest.mark.asyncio
async def test_founding_slots_count_distinct_paid_members_only(maker) -> None:
    async with maker() as db:
        _add_paid(db, 3, same_user=True)          # one human, 3 orders
        _add_paid(db, 4, status="pending")        # abandoned cashiers
        _add_paid(db, 2, status="refunded")
        await db.commit()
        assert await pricing.founding_progress(db) == (1, 100)


@pytest.mark.asyncio
async def test_select_founding_product_before_limit(maker) -> None:
    async with maker() as db:
        _add_paid(db, 99)
        await db.commit()
        assert await pricing.select_price_id(db, "paddle") == ("pri_founding_299", "founding")
        assert await pricing.select_price_id(db, "dodo") == ("pdt_founding_299", "founding")


@pytest.mark.asyncio
async def test_select_standard_product_at_limit(maker) -> None:
    async with maker() as db:
        _add_paid(db, 100)
        await db.commit()
        assert await pricing.select_price_id(db, "paddle") == ("pri_standard_999", "standard")
        assert await pricing.select_price_id(db, "dodo") == ("pdt_standard_999", "standard")


@pytest.mark.asyncio
async def test_missing_standard_price_fails_closed(maker, monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "PADDLE_STANDARD_PRICE_ID", "")
    monkeypatch.setattr(app_settings, "DODO_STANDARD_PRODUCT_ID", "")
    async with maker() as db:
        _add_paid(db, 100)
        await db.commit()
        with pytest.raises(pricing.PricingConfigurationError, match="standard_price_not_configured"):
            await pricing.select_price_id(db, "paddle")
        with pytest.raises(pricing.PricingConfigurationError, match="standard_price_not_configured"):
            await pricing.select_price_id(db, "dodo")


@pytest.mark.asyncio
async def test_public_status_is_aggregate_only_and_switches_price(maker) -> None:
    async with maker() as db:
        _add_paid(db, 99)
        await db.commit()
        body = await pricing_status(db)
        assert body == {
            "founding_limit": 100,
            "founding_claimed": 99,
            "founding_spots_left": 1,
            "founding_available": True,
            "price_usd": 299,
            "display_price": "$299/year",
            "tier_label": "Founding Member",
        }
        blob = json.dumps(body)
        for leak in ("pri_", "pdt_", "@", "user_id", "revenue"):
            assert leak not in blob

        db.add(
            PaymentOrder(
                stripe_session_id="txn_final_one",
                user_id=uuid4(),
                price_id="pri_founding_299",
                status="paid",
            )
        )
        await db.commit()
        after = await pricing_status(db)
        assert after["founding_available"] is False
        assert after["display_price"] == "$999/year"
        assert after["founding_spots_left"] == 0


@pytest.mark.asyncio
async def test_founding_honour_excludes_standard_price_orders(maker) -> None:
    uid = uuid4()
    async with maker() as db:
        db.add(
            PaymentOrder(
                stripe_session_id="txn_standard",
                user_id=uid,
                price_id="pri_standard_999",
                status="paid",
            )
        )
        await db.commit()
        assert pricing.is_founding_price("pri_standard_999") is False
        assert pricing.is_founding_price("pdt_founding_299") is True


def test_both_checkouts_resolve_price_server_side() -> None:
    paddle = (ROOT / "app/api/v1/billing.py").read_text(encoding="utf-8")
    dodo = (ROOT / "app/api/v1/dodo_billing.py").read_text(encoding="utf-8")
    assert 'pricing_rules.select_price_id(db, "paddle")' in paddle
    assert 'pricing_rules.select_price_id(db, "dodo")' in dodo
    for text in (paddle, dodo):
        # The checkout handlers must not accept a price from the browser.
        assert "price_id:" not in text.split("async def create_")[1][:600]


def test_pricing_page_has_progress_and_keeps_plain_text_price() -> None:
    text = (ROOT / "app/static/pricing.html").read_text(encoding="utf-8")
    assert "$299/year" in text
    assert "/api/v1/pricing/status" in text
    assert "foundingLadder" in text
    assert "founding_spots_left" in text
    assert "founding_available" in text
