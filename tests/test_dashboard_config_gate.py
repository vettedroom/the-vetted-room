"""Dashboard must not lock the UI when /config fails, and must diagnose the
production hard gate when both channels are reported disabled.

Regression for the 1214 report: a member with a valid session saw a grey
"Asset Verification Unavailable" even though ENABLE_MOCK_DEMO / ALLOW_MOCK
were true. Root cause is the server-side production hard gate, not the token.
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "app" / "static" / "dashboard.html"


def _html() -> str:
    return DASHBOARD.read_text(encoding="utf-8")


def test_config_endpoint_is_the_source_of_truth() -> None:
    html = _html()
    assert 'primusCfg = await api("/api/v1/primus/config")' in html
    # enabled -> live, mock_enabled -> demo; both false -> unavailable.
    assert "if (primusCfg.enabled)" in html
    assert "else if (primusCfg.mock_enabled)" in html


def test_api_helper_attaches_bearer_token() -> None:
    """The frontend DOES send the session token; missing_session from a bare
    browser visit is expected and unrelated to the in-page request."""
    html = _html()
    assert 'headers["Authorization"] = "Bearer " + (token() || "")' in html
    assert 'sessionStorage.getItem("vr_session_token")' in html


def test_config_fetch_failure_keeps_button_clickable() -> None:
    """catch() must not disable the button or leave a silent grey state."""
    html = _html()
    assert "} catch (err) {" in html
    assert "primusCfg = { enabled: false, config_error: true };" in html
    assert 'label.textContent = "Verify Tier (Retry)";' in html
    assert "The button stays active" in html
    # The old silent fallback must be gone.
    assert "primusCfg = { enabled: false };\n    }" not in html


def test_both_disabled_surfaces_production_gate_diagnosis() -> None:
    """Grey state must tell the operator about ENVIRONMENT, not just 'contact admin'."""
    html = _html()
    assert "Asset Verification Unavailable" in html
    assert "Check ENVIRONMENT / PADDLE_ENVIRONMENT" in html
    assert "production hard gate" in html
    assert "mock_mode_switch.py status" in html
    assert "Neither live verification nor offline demo is enabled" not in html


def test_dom_refs_are_outside_try_so_catch_can_restyle() -> None:
    """DOM lookups must precede try; otherwise catch cannot relabel the button."""
    html = _html()
    block_start = html.index("// Read the Primus flag.")
    try_start = html.index("try {", block_start)
    catch_start = html.index("} catch (err) {", try_start)
    prelude = html[block_start:try_start]
    for ref in (
        'getElementById("btnIssueLabel")',
        'getElementById("primusHint")',
        'getElementById("btnIssue")',
    ):
        assert ref in prelude


def test_no_cjk_in_inline_scripts() -> None:
    import re

    html = _html()
    scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)</script>", html)
    joined = "\n".join(scripts)
    assert not re.search(r"[\u4e00-\u9fff\uf900-\ufaff]", joined)
