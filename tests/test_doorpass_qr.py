"""Door-pass QR must render even when /static/vendor/vr-qr.js is missing.

Regression for the 1214 report: a Mock A8 card was issued successfully but the
Door Pass area was a blank white box. Root cause: the renderer lived in a
separate vr-qr.js that was not shipped in most patches; showDoorPass's
fail-quiet branch then emptied the white holder and left no QR.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "app" / "static" / "dashboard.html"
VRQR = ROOT / "app" / "static" / "vendor" / "vr-qr.js"


def _html() -> str:
    return DASHBOARD.read_text(encoding="utf-8")


def test_renderer_is_inlined_as_fallback() -> None:
    """The library must be embedded so a missing vendor file cannot blank the QR."""
    html = _html()
    assert "VRQR_INLINE_FALLBACK" in html
    assert "if (!window.VRQR) {" in html
    # The full implementation is present, not just the external script tag.
    assert "global.VRQR = { encode: encode, matrix: encode, svg: svg, attach: attach };" in html


def test_external_script_tag_still_present() -> None:
    html = _html()
    assert '<script src="/static/vendor/vr-qr.js"></script>' in html


def test_svg_has_explicit_dimensions() -> None:
    """The library's SVG still declares dimensions for non-canvas consumers."""
    assert 'width="100%" height="100%" viewBox=' in VRQR.read_text(encoding="utf-8")


def test_show_doypass_does_not_fail_silent() -> None:
    html = _html()
    assert "if (!window.VRQR)" in html
    # The old silent branch left an empty white box; it must now log a diagnostic.
    assert "console.error(\"[Vetted Room] door pass renderer unavailable" in html


def test_doypass_is_shown_and_qr_attached() -> None:
    html = _html()
    # The visible door-pass QR is now drawn on a canvas with explicit pixels;
    # the SVG attach path computed zero size on mobile WebKit and was removed.
    assert "drew = drawDoorPassQr(holder, passUrl);" in html
    assert "card.classList.remove(\"hidden\")" in html


def test_no_cjk_in_inline_scripts() -> None:
    html = _html()
    scripts = re.findall(r"<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)</script>", html)
    joined = "\n".join(scripts)
    assert not re.search(r"[\u4e00-\u9fff\uf900-\ufaff]", joined)
