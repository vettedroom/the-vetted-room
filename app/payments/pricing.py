"""Server-authoritative Founding / Standard pricing ladder.

The browser never sends a price, product, amount or quantity. This module
picks one of TWO **preconfigured** product ids from server config based on
how many distinct members have actually paid:

    paid_members < FOUNDING_MEMBER_LIMIT -> Founding price ($299)
    paid_members >= FOUNDING_MEMBER_LIMIT -> Standard price ($999)

Why count ``status == 'paid'`` and not pending checkouts
-------------------------------------------------------
A pending checkout is not a customer. Counting pending rows would let an
abandoned cashier burn a Founding slot, and would let a single visitor hold
many slots by opening the cashier repeatedly.

Fail-closed rules
-----------------
* Existing ``PADDLE_PRICE_ID`` / ``DODO_PRODUCT_ID`` stay the Founding ids,
  so a live deployment does not silently change price on patch apply.
* The Standard id is a NEW, explicit config value. If it is missing when the
  limit is reached, checkout returns 503 ``pricing_not_configured``. We would
  rather collect no money than charge the wrong price.
* This module NEVER imports a credential issuer and NEVER grants a tier.
  Payment still only records an order; A8/A9 come solely from zkTLS.
"""

from __future__ import annotations

from typing import Literal

from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.payment import PaymentOrder

Provider = Literal["paddle", "dodo"]

FOUNDING_PRICE_USD = 299
STANDARD_PRICE_USD = 999
FOUNDING_LABEL = "founding"
STANDARD_LABEL = "standard"


class PricingConfigurationError(RuntimeError):
    """A required server-side product id is missing."""


def founding_limit() -> int:
    """Normalised limit; a nonsensical value falls back to the safe default."""
    try:
        value = int(settings.FOUNDING_MEMBER_LIMIT)
    except (TypeError, ValueError):
        return 100
    return value if value > 0 else 100


def founding_price_id(provider: Provider) -> str:
    """Legacy config value == the $299 Founding product on both gateways."""
    value = (
        settings.PADDLE_PRICE_ID
        if provider == "paddle"
        else settings.DODO_PRODUCT_ID
    )
    return (value or "").strip()


def standard_price_id(provider: Provider) -> str:
    value = (
        settings.PADDLE_STANDARD_PRICE_ID
        if provider == "paddle"
        else settings.DODO_STANDARD_PRODUCT_ID
    )
    return (value or "").strip()


def founding_price_ids() -> list[str]:
    """All configured Founding product ids (used by the honour badge query)."""
    return [pid for pid in (founding_price_id("paddle"), founding_price_id("dodo")) if pid]


def is_founding_price(price_id: str | None) -> bool:
    return bool(price_id) and price_id in founding_price_ids()


async def founding_progress(db: AsyncSession) -> tuple[int, int]:
    """Return ``(paid_members, founding_limit)`` in one read.

    ``count(distinct user_id)`` ignores NULL user ids, so GDPR-erased orders
    (which keep the financial fact but drop the personal link) do not consume
    a Founding slot from a living member.
    """
    stmt = select(func.count(distinct(PaymentOrder.user_id))).where(
        PaymentOrder.status == "paid"
    )
    claimed = int((await db.execute(stmt)).scalar_one() or 0)
    return claimed, founding_limit()


async def select_price_id(db: AsyncSession, provider: Provider) -> tuple[str, str]:
    """Resolve the product id and its ladder label for a NEW checkout.

    Returns ``(product_id, label)`` where label is ``"founding"`` or
    ``"standard"``. A missing product id raises, and callers map that to a
    503 - never to a silent downgrade to the other price.
    """
    claimed, limit = await founding_progress(db)
    if claimed < limit:
        pid = founding_price_id(provider)
        if not pid:
            raise PricingConfigurationError("founding_price_not_configured")
        return pid, FOUNDING_LABEL

    pid = standard_price_id(provider)
    if not pid:
        raise PricingConfigurationError("standard_price_not_configured")
    return pid, STANDARD_LABEL


async def public_pricing_status(db: AsyncSession) -> dict[str, object]:
    """Unauthenticated, aggregate-only status for the public Pricing page.

    Deliberately returns NO product ids, emails, user ids, per-member state or
    revenue. Just the count and the currently advertised price.
    """
    claimed, limit = await founding_progress(db)
    founding_available = claimed < limit
    usd = FOUNDING_PRICE_USD if founding_available else STANDARD_PRICE_USD
    return {
        "founding_limit": limit,
        "founding_claimed": claimed,
        "founding_spots_left": max(0, limit - claimed),
        "founding_available": founding_available,
        "price_usd": usd,
        "display_price": "$%d/year" % usd,
        "tier_label": "Founding Member" if founding_available else "Standard Membership",
    }


__all__ = [
    "PricingConfigurationError",
    "founding_limit",
    "founding_price_id",
    "founding_price_ids",
    "founding_progress",
    "is_founding_price",
    "public_pricing_status",
    "select_price_id",
    "standard_price_id",
]
