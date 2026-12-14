"""Paddle merchant review compliance pages.

Paddle's manual review checks the live site for reachable policy pages, a
clearly displayed price, and legal links in the footer. These are static,
unauthenticated URLs: a reviewer must be able to open them with no session.

The critical routing assertion is that /privacy, /terms and /refund return the
actual policy HTML and NOT the SPA landing page -- the fallback would otherwise
silently serve index.html and the reviewer would see the wrong content.
"""

from __future__ import annotations

import re
from pathlib import Path

import httpx
import pytest

from app.main import app

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"

CJK = re.compile(
    r"[\u2e80-\u2fdf\u3000-\u303f\u3040-\u30ff\u3400-\u4dbf"
    r"\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]"
)

LEGAL_SLUGS = ("privacy", "terms", "refund")
LEGAL_LABELS = ("Privacy Policy", "Terms of Service", "Refund Policy")
PUBLIC_PAGES = (
    "index",
    "register",
    "verify",
    "billing",
    "privacy",
    "terms",
    "refund",
    "pricing",
)


def _html(name: str) -> str:
    return (STATIC / f"{name}.html").read_text(encoding="utf-8")


# --------------------------------------------------------------------------
# Content of the three policy pages
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", ("privacy", "terms", "refund"))
def test_policy_page_is_english_and_locked(name: str) -> None:
    text = _html(name)
    assert CJK.findall(text) == [], f"{name}.html contains CJK"
    assert re.search(r'<html[^>]*lang="en"', text)
    assert 'translate="no"' in text
    assert 'name="google" content="notranslate"' in text
    title = re.search(r"<title>(.*?)</title>", text, re.S)
    assert title and "Vetted Room" in title.group(1)


@pytest.mark.parametrize(
    ("name", "anchor"),
    [
        ("privacy", "Privacy Policy"),
        ("terms", "Terms of Service"),
        ("refund", "14-day money-back guarantee"),
    ],
)
def test_policy_page_has_substance(name: str, anchor: str) -> None:
    text = _html(name)
    assert anchor in text
    # A reviewer must see all three links from any policy page too.
    for label in LEGAL_LABELS:
        assert f">{label}<" in text, f"{name}.html missing footer link {label}"


def test_refund_page_copies_required_clause_verbatim() -> None:
    text = _html("refund")
    assert (
        "All sales are final. We offer a 14-day money-back guarantee if the "
        "credential verification fails due to platform errors. Contact support "
        "for refunds."
    ) in text


@pytest.mark.parametrize("slug", LEGAL_SLUGS)
def test_every_policy_page_links_to_all_three_slugs(slug: str) -> None:
    text = _html(slug)
    for target in LEGAL_SLUGS:
        assert f'href="/{target}"' in text, f"{slug}.html missing /{target}"


# --------------------------------------------------------------------------
# Footer links on every public page
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", PUBLIC_PAGES)
def test_public_page_footer_has_all_legal_links(name: str) -> None:
    text = _html(name)
    for label, slug in zip(LEGAL_LABELS, LEGAL_SLUGS):
        match = re.search(
            r'<a[^>]*href="/' + slug + r'"[^>]*>\s*' + re.escape(label) + r'\s*</a>',
            text,
        )
        assert match, f"{name}.html footer missing link {label} -> /{slug}"


# --------------------------------------------------------------------------
# Price visibility
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", ("index", "billing", "pricing"))
def test_price_is_displayed(name: str) -> None:
    text = _html(name)
    assert "$299" in text, f"{name}.html does not show the price"
    assert "/year" in text, f"{name}.html does not show the /year period"


# --------------------------------------------------------------------------
# Routing: the pages must be reachable at clean URLs, unauthenticated
# --------------------------------------------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("slug", "anchor"),
    [
        ("privacy", "Privacy Policy"),
        ("terms", "Terms of Service"),
        ("refund", "Refund Policy"),
    ],
)
async def test_policy_url_serves_real_page(slug: str, anchor: str) -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get(f"/{slug}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert anchor in response.text
    # The SPA fallback must NOT have substituted the landing page.
    assert "Enter with an Invitation Code" not in response.text, (
        f"/{slug} was served index.html by the fallback"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("slug", LEGAL_SLUGS)
async def test_policy_url_works_with_head_and_trailing_slash(slug: str) -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        head = await client.head(f"/{slug}")
        slash = await client.get(f"/{slug}/")
    assert head.status_code == 200
    assert slash.status_code == 200


# --------------------------------------------------------------------------
# Dedicated pricing page (Paddle review form requires a Pricing page URL)
# --------------------------------------------------------------------------

def test_pricing_page_is_english_and_shows_plain_text_price() -> None:
    text = _html("pricing")
    assert CJK.findall(text) == [], "pricing.html contains CJK"
    assert re.search(r'<html[^>]*lang="en"', text)
    assert 'translate="no"' in text
    assert 'name="google" content="notranslate"' in text
    title = re.search(r"<title>(.*?)</title>", text, re.S)
    assert title and "Pricing" in title.group(1)
    # The crawler reads HTML text, not JS-rendered content.
    assert "$299/year" in text
    assert "Annual membership" in text
    # Payment must never be described as issuing a tier.
    assert "Payment alone does not issue a tier credential" in text


def test_pricing_route_is_registered_explicitly() -> None:
    """The fallback must not be the only way to reach /pricing."""
    paths = {getattr(route, "path", None) for route in app.routes}
    assert "/pricing" in paths


@pytest.mark.asyncio
async def test_pricing_url_is_public_and_serves_real_page() -> None:
    # No Authorization header: a merchant-review crawler has no login state.
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/pricing")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "$299/year" in response.text
    assert "<title>Vetted Room · Pricing</title>" in response.text
    # The SPA fallback must NOT have substituted the landing page.
    assert "Enter with an Invitation Code" not in response.text, (
        "/pricing was served index.html by the fallback"
    )


@pytest.mark.asyncio
async def test_pricing_url_works_with_head_and_trailing_slash() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        head = await client.head("/pricing")
        slash = await client.get("/pricing/")
    assert head.status_code == 200
    assert slash.status_code == 200
    assert "$299/year" in slash.text
