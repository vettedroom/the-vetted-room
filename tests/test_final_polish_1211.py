"""Final UX / trust / safety polish (2026-12-11).

Static guards for the 8-point pre-launch list:
  1. Founding Member step-2 hint
  2. premium empty states (directory + connections)
  3. public /about page + footer links everywhere
  4. support@ in every footer
  5. cookie consent loaded BEFORE any optional third-party resource
  6. 60s mobile zkTLS timeout + retry affordance
  7. (refund closure is covered by test_dodo_refund_events.py)
  8. Admin Overview wired to /api/v1/admin/metrics
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.main import app

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"
CJK = re.compile(
    r"[\u2e80-\u2fdf\u3000-\u303f\u3040-\u30ff\u3400-\u4dbf"
    r"\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]"
)


def _html(name: str) -> str:
    return (STATIC / f"{name}.html").read_text(encoding="utf-8")


# --- 1. Founding Member step-2 guidance ------------------------------------
def test_founding_member_shows_step2_hint_to_paid_users() -> None:
    dash = _html("dashboard")
    assert "Step 2: Verify your asset tier to unlock the black-gold A8 card." in dash
    assert 'id="foundingNextStep"' in dash
    # The hint lives INSIDE the founding badge, so it inherits display:none
    # until /me reports founding_member=true.
    badge = dash.index('id="foundingBadge"')
    hint = dash.index('id="foundingNextStep"')
    assert badge < hint < dash.index("Membership Tier", badge)


# --- 2. Premium empty states ------------------------------------------------
def test_empty_states_use_premium_invite_copy() -> None:
    dash = _html("dashboard")
    inviter = "Invite your network or wait for approvals."
    assert inviter in dash
    assert dash.count(inviter) >= 3  # directory + active + outgoing
    assert "No established connections yet." not in dash
    assert "No outgoing requests." not in dash
    # The old copy may survive only as a secondary hint, never as the headline.
    assert dash.index(inviter) < dash.index(
        "No members match this search.", dash.index(inviter)
    )


# --- 3 & 4. About Us + support email ----------------------------------------
PUBLIC_PAGES = (
    "index", "register", "verify", "billing", "pricing",
    "privacy", "terms", "refund", "dodo", "about",
)


def test_about_page_is_public_english_and_black_gold() -> None:
    text = _html("about")
    assert CJK.findall(text) == []
    assert re.search(r'<html[^>]*lang="en"', text)
    assert "Vetted Room" in re.search(r"<title>(.*?)</title>", text, re.S).group(1)
    assert "zkTLS" in text
    assert "SD-JWT" in text
    assert "support@thevettedroom.com" in text
    assert "Payment never issues a tier" in text
    assert 'href="/about"' in text


@pytest.mark.parametrize("name", PUBLIC_PAGES)
def test_every_public_footer_has_about_and_support(name: str) -> None:
    text = _html(name)
    assert re.search(r'<a[^>]*href="/about"[^>]*>\s*About Us\s*</a>', text), name
    assert re.search(
        r'<a[^>]*href="mailto:support@thevettedroom\.com"[^>]*>\s*support@thevettedroom\.com\s*</a>',
        text,
    ), name


def test_about_route_serves_real_page_not_spa() -> None:
    from fastapi.testclient import TestClient
    client = TestClient(app)
    resp = client.get("/about")
    assert resp.status_code == 200
    assert "About Us" in resp.text
    assert "zkTLS" in resp.text
    assert "<title>Vetted Room · About Us</title>" in resp.text
    assert "Vetted Room · Verification" not in resp.text  # not the SPA landing page


# --- 5. Cookie consent ------------------------------------------------------
def test_cookie_consent_on_every_page_and_before_optional_resources() -> None:
    for name in PUBLIC_PAGES + ("dashboard", "admin", "diag"):
        text = _html(name)
        assert "/static/vendor/vr-cookie-consent.js" in text, name
    consent = (STATIC / "vendor" / "vr-cookie-consent.js").read_text(encoding="utf-8")
    # No optional third-party request before a stored decision exists.
    assert "applyOptional" in consent
    assert "if (!optional) return;" in consent
    assert "window.crossOriginIsolated" in consent
    assert "gtag" not in consent.lower()
    assert "googletagmanager" not in consent.lower()
    # Google Fonts is only injected from inside applyOptional, never in <head>.
    for name in PUBLIC_PAGES:
        assert "fonts.googleapis.com" not in _html(name), name


# --- 6. Mobile zkTLS timeout + retry ---------------------------------------
def test_mobile_zk_proof_has_60s_timeout_and_retry() -> None:
    dash = _html("dashboard")
    assert 'id="btnIssueRetry"' in dash
    assert 'id="btnIssueRetry"' in dash and "Retry verification" in dash
    assert "Network timeout, please try again" in dash
    assert "network_timeout:" in dash  # humanError mapping
    # The 60s race is applied to the actual attestation call, not just asset boot.
    assert "60000" in dash
    start = dash.rindex("zk.startAttestation(")  # the mobile page-core call
    # Use rfind: the timeout wrapper sits immediately before the call.
    window = dash[max(0, start - 1000):start]
    assert "setTimeout" in window and "network_timeout" in window
    # Retry button is hidden by default and re-fires the main verification button.
    assert re.search(
        r'getElementById\("btnIssueRetry"\)\.addEventListener\("click"', dash
    )


# --- 8. Admin Overview ------------------------------------------------------
def test_admin_overview_wired_to_metrics_endpoint() -> None:
    admin = _html("admin")
    assert 'data-view="overview"' in admin
    assert "/api/v1/admin/metrics" in admin
    assert function_present(admin, "renderOverview")
    assert function_present(admin, "loadMetrics")
    assert "Registrations today" in admin
    assert "Tier A8" in admin and "Tier A9" in admin
    assert "No email addresses, asset amounts" in admin
    assert admin.index('data-view="overview"') < admin.index('data-view="invites"')


def function_present(source: str, name: str) -> bool:
    return bool(re.search(r"function\s+" + re.escape(name) + r"\s*\(", source))


def test_admin_session_scope_includes_metrics() -> None:
    # The API contract must advertise the new scope for older cached clients.
    from app.api.v1.admin import admin_session
    coro = admin_session(_=None)
    try:
        coro.send(None)
    except StopIteration as exc:
        result = exc.value
    assert "metrics" in result["scope"]
