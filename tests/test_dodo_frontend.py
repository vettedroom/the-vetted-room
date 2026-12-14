"""Dodo sandbox checkout page: public, no Paddle.js, no secrets, no tier grant.

The boss needs a page that can actually start a $299 test payment. This lives
at /dodo as an explicitly registered static route (not the SPA fallback) so a
direct visit never lands on the marketing homepage.
"""

from __future__ import annotations

import re

import httpx
import pytest

from app.main import _PAGE_BY_PATH, app

_CJK = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]")


async def _get(path: str, method: str = "GET") -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path)


@pytest.mark.asyncio
async def test_dodo_page_is_public_and_shows_price() -> None:
    resp = await _get("/dodo")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/html")
    assert "$299/year" in resp.text


@pytest.mark.asyncio
async def test_dodo_page_is_not_the_homepage() -> None:
    resp = await _get("/dodo")
    assert "Dodo Payments Checkout" in resp.text
    assert "VERIFICATION-BASED PRIVATE NETWORK" not in resp.text


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/dodo", "/dodo/"])
async def test_dodo_page_works_with_trailing_slash(path: str) -> None:
    assert (await _get(path)).status_code == 200


@pytest.mark.asyncio
async def test_dodo_page_supports_head() -> None:
    assert (await _get("/dodo", "HEAD")).status_code == 200


def test_dodo_route_is_explicitly_registered() -> None:
    """A crawler/direct visit must not be swallowed by the SPA fallback."""
    assert _PAGE_BY_PATH.get("dodo") == "dodo.html"


@pytest.mark.asyncio
async def test_dodo_page_calls_the_dodo_endpoints() -> None:
    resp = await _get("/dodo")
    for path in (
        "/api/v1/dodo/config",
        "/api/v1/dodo/checkout",
        "/api/v1/dodo/reconcile",
        "/api/v1/dodo/orders",
    ):
        assert path in resp.text, path


@pytest.mark.asyncio
async def test_dodo_page_does_not_load_paddle_js() -> None:
    resp = await _get("/dodo")
    assert "cdn.paddle.com" not in resp.text
    assert "Paddle.Checkout.open" not in resp.text
    assert "sessionStorage.getItem(\"vr_session_token\")" in resp.text


@pytest.mark.asyncio
async def test_dodo_page_contains_no_secrets_or_cjk() -> None:
    resp = await _get("/dodo")
    for forbidden in ("DODO_API_KEY=", "DODO_WEBHOOK_SECRET=", "whsec_", "dodo_test_", "dodo_live_"):
        assert forbidden not in resp.text, forbidden
    assert not _CJK.search(resp.text)


@pytest.mark.asyncio
async def test_dodo_page_never_claims_a_tier_is_granted() -> None:
    """RED LINE: payment must not issue an A8/A9 credential."""
    resp = await _get("/dodo")
    for forbidden in ("issue-a8", "tier_grant", "grantTier", "grant_tier_enabled\": true"):
        assert forbidden not in resp.text, forbidden
    assert "payment never grants a tier" in resp.text


@pytest.mark.asyncio
async def test_billing_page_keeps_paddle_and_links_to_dodo() -> None:
    """Front-end adaptation is additive: Paddle Live is untouched."""
    resp = await _get("/billing")
    assert resp.status_code == 200
    assert "https://cdn.paddle.com/paddle/v2/paddle.js" in resp.text
    assert "Paddle.Checkout.open" in resp.text
    assert "dodo-test-link" in resp.text
    assert "/api/v1/dodo/config" in resp.text
    assert "/dodo" in resp.text
