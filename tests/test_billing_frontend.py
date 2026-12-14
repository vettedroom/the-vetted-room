"""Static guards for the Paddle.js checkout integration on /billing.

These tests are deliberately source-level: the browser path can only be
verified end-to-end with real Paddle credentials, but the contract that
breaks the cashier (wrong CDN, wrong option name, wrong environment) is
fully detectable without a network call.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "app" / "static" / "billing.html"
DASHBOARD = ROOT / "app" / "static" / "dashboard.html"


def _source() -> str:
    return PAGE.read_text(encoding="utf-8")


def test_billing_page_loads_paddle_js_v2_from_official_cdn():
    source = _source()
    assert 'src="https://cdn.paddle.com/paddle/v2/paddle.js"' in source
    # Paddle Classic uses /paddle/paddle.js and Paddle.Setup(); neither works.
    assert "Paddle.Setup" not in source
    assert "cdn.paddle.com/paddle/paddle.js" not in source


def test_billing_page_opens_server_transaction_in_overlay():
    source = _source()
    open_call = source[source.index("Paddle.Checkout.open({") :]
    open_call = open_call[: open_call.index("});") + 3]
    # Official v2 option is transactionId (lower-case d), not transaction_id
    # or transactionID, and NOT an items array (that would create a second
    # transaction our pending order cannot correlate with).
    assert "transactionId: transactionId" in open_call
    assert "transaction_id" not in open_call
    assert "items:" not in open_call
    assert 'displayMode: "overlay"' in open_call
    assert "successUrl: billingCfg.success_url" in open_call


def test_billing_page_sets_sandbox_environment_before_initialize():
    source = _source()
    assert source.index('Paddle.Environment.set("sandbox")') < source.index(
        "Paddle.Initialize({"
    )


def test_billing_page_reopens_payment_link_transaction():
    source = _source()
    assert 'params.get("_ptxn")' in source
    assert "/^txn_[a-z0-9]+$/" in source


def test_billing_page_never_contains_server_secrets_or_amounts():
    source = _source()
    assert "PADDLE_API_KEY" not in source
    assert "pdl_" not in source
    assert "priceId:" not in source
    assert "amount:" not in source


def test_billing_page_no_longer_bounces_to_payment_link_by_default():
    source = _source()
    redirect = "location.href = data.checkout_url;"

    # Dodo is a different beast: its checkout_url IS a genuine hosted cashier,
    # so the primary Dodo branch legitimately redirects. It must be gated on
    # the server-side provider switch and reject non-https URLs first.
    dodo_marker = 'billingCfg && billingCfg.checkout_provider === "dodo"'
    assert dodo_marker in source
    dodo_start = source.index(dodo_marker)
    dodo_end = source.index('api("/api/v1/billing/checkout"', dodo_start)
    dodo_branch = source[dodo_start:dodo_end]
    assert redirect in dodo_branch
    assert "/^https:\\/\\//.test(data.checkout_url)" in dodo_branch

    # Outside that branch (the Paddle path) a bare bounce lands on the
    # approved-domain page with no cashier. Exactly ONE remains: the explicit
    # legacy break-glass branch. The default path opens a Paddle.js overlay.
    paddle_source = source[:dodo_start] + source[dodo_end:]
    assert paddle_source.count(redirect) == 1
    assert "Legacy explicit redirect mode" in source
    assert 'billingCfg.checkout_mode === "overlay"' in paddle_source


def test_billing_reconciles_after_checkout_completed():
    source = _source()
    assert 'fetch("/api/v1/billing/reconcile"' in source
    assert "reconcileNow()" in source
    # The browser only asks; it must never assert a paid status itself.
    assert '"status": "paid"' not in source
    assert '"amount_total"' not in source


def test_dashboard_reconciles_after_payment_return():
    source = DASHBOARD.read_text(encoding="utf-8")
    assert 'fetch("/api/v1/billing/reconcile"' in source
    assert 'p.get("_ptxn")' in source
    assert '"status": "paid"' not in source


def test_billing_inline_javascript_parses():
    if shutil.which("node") is None:
        return
    blocks = re.findall(
        r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
        _source(),
        re.S | re.I,
    )
    blocks = [block for block in blocks if block.strip()]
    assert blocks, "no inline script found"
    for block in blocks:
        result = subprocess.run(
            ["node", "--check", "-"], input=block, text=True, capture_output=True
        )
        assert result.returncode == 0, result.stderr[:400]
