"""Regression tests for the 1214C mobile door-pass QR + cookie-bar fix.

Two real mobile defects are locked down here:

1. The door-pass QR was an inline <svg width="100%" height="100%"> injected
   into a flex child. Mobile WebKit can compute zero size for that SVG, so the
   white .bg-white box rendered empty even though the QR matrix was correct.
   Fix: draw onto a <canvas> with explicit device-pixel width/height.

2. The persistent "Cookie settings" link was position:fixed;bottom:6px, which
   overlapped the dashboard's fixed bottom tab bar. Fix: lift it (and the
   banner) above #tabbar, and give scroll panels bottom safe-area padding.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASH = (ROOT / "app" / "static" / "dashboard.html").read_text(encoding="utf-8")
COOKIE = (ROOT / "app" / "static" / "vendor" / "vr-cookie-consent.js").read_text(encoding="utf-8")


def test_doorpass_uses_canvas_with_explicit_pixel_dimensions():
    assert "function drawDoorPassQr(holder, url)" in DASH
    # Explicit device-pixel dimensions, not percentage-only SVG sizing.
    assert "canvas.width = px;" in DASH
    assert "canvas.height = px;" in DASH
    assert "var px = Math.round(160 * dpr);" in DASH
    # Canvas rendering is what showDoorPass calls now.
    assert "drew = drawDoorPassQr(holder, passUrl);" in DASH
    # Confirm a real canvas landed, not just any node.
    assert 'holder.querySelector("canvas")' in DASH
    assert "canvas.width > 0" in DASH


def test_canvas_result_recorded_for_diag():
    assert 'sessionStorage.setItem("vr_doorpass_render", "ok-canvas")' in DASH
    assert 'sessionStorage.setItem("vr_doorpass_render", "failed")' in DASH


def test_no_svg_attach_left_in_doorpass_path():
    # The old SVG attach path is exactly what caused the zero-size white box.
    assert "VRQR.attach(holder" not in DASH
    assert "holder.querySelector(\"svg\")" not in DASH


def test_cookie_link_hidden_on_dashboard():
    # Most reliable fix: hide the floating link entirely on the dashboard,
    # where it overlaps the fixed bottom tab bar. Withdrawal stays available
    # on the public pages that also load the consent script.
    assert "[data-vr-consent-open] { display: none !important; }" in DASH


def test_cookie_link_uses_hardcoded_pixels_no_env():
    # Android/HarmonyOS WebViews ignore env() and drop the whole calc()
    # declaration, falling back to 6px over the tab bar. Use plain pixels.
    assert 'document.getElementById("tabbar")' in COOKIE
    assert "var hasTabbar" in COOKIE
    assert 'var linkBottom = hasTabbar ? "80px" : "6px";' in COOKIE
    assert 'bottom:" + linkBottom + ";z-index:9998' in COOKIE
    # No calc()/env() may remain in executable positioning code (ignore comments).
    code_only = "\n".join(
        line.split("//", 1)[0] for line in COOKIE.splitlines() if not line.lstrip().startswith("*")
    )
    assert "env(" not in code_only
    assert "calc(" not in code_only


def test_cookie_banner_uses_hardcoded_pixels():
    assert 'wrap.style.bottom = "88px";' in COOKIE


def test_scroll_panels_have_bottom_safe_area_padding():
    # The real scroll container is .panel (body does not scroll in this app).
    assert "padding: 1.1rem 1rem calc(5.5rem + env(safe-area-inset-bottom));" in DASH
