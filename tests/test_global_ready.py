"""出海前静态与错误面回归：英文锁定、翻译拦截、错误码稳定、Demo 凭证开关。

这些用例不触库、不联网，只校验「用户可见面」不会退化：
- 5 个页面零中文字符，且带 lang=en / translate=no / notranslate
- 共享错误归一化模块的映射表存在且不含字面中文
- 验签失败只返回稳定原因码，绝不回显异常文本
- Demo 凭证接口在 ENABLE_MOCK_DEMO=false 时必须先被 404 拦住
"""

from __future__ import annotations

import inspect
import json
import re
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.api.v1.credential import _reason_from_exception, present_verify
from app.api.v1.demo import demo_issue_a8
from app.core.config import settings

from tests.conftest import FakeRedis

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"
PAGES = ["index", "register", "dashboard", "verify", "admin"]

CJK = re.compile(
    r"[\u2e80-\u2fdf\u3000-\u303f\u3040-\u30ff\u3400-\u4dbf"
    r"\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]"
)


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("page", PAGES)
def test_page_has_zero_cjk(page: str) -> None:
    text = _read(f"{page}.html")
    hits = CJK.findall(text)
    assert hits == [], f"{page}.html still contains CJK: {sorted(set(hits))[:10]}"


@pytest.mark.parametrize("page", PAGES)
def test_page_locks_english_and_blocks_translation(page: str) -> None:
    text = _read(f"{page}.html")
    assert re.search(r'<html[^>]*lang="en"', text), f"{page} missing lang=en"
    assert 'translate="no"' in text, f"{page} missing translate=no"
    assert 'name="google" content="notranslate"' in text, f"{page} missing notranslate meta"


@pytest.mark.parametrize("page", PAGES)
def test_page_has_english_title(page: str) -> None:
    text = _read(f"{page}.html")
    title = re.search(r"<title>(.*?)</title>", text, re.S)
    assert title, f"{page} missing title"
    assert not CJK.search(title.group(1)), f"{page} title is not English"
    assert "Vetted Room" in title.group(1)


@pytest.mark.parametrize("page", PAGES)
def test_page_uses_shared_error_normalizer(page: str) -> None:
    text = _read(f"{page}.html")
    assert "/static/vendor/vr-i18n.js" in text, f"{page} does not load vr-i18n.js"
    if page != "index":
        # 首页没有 API 调用，只需加载共享模块；其余页面必须走归一化出口。
        assert "vrSafeMessage" in text, f"{page} does not use vrSafeMessage"


def test_dashboard_key_copy_is_exact() -> None:
    text = _read("dashboard.html")
    required = [
        "Verify Tier",
        "Skip live verification, generate Demo Credential",
        "Your keys remain on your device. We verify your tier, never your balance.",
        "Member Directory",
        "Search by alias or bio",
        "All Tiers",
        "Invite your network or wait for approvals.",
        "My Connections",
        "Established Connections",
        "Outgoing Requests",
        "Retry Session",
        "Unverified",
        "Add a bio · Click to edit",
        "Membership Tier",
        "ES256 Fingerprint",
    ]
    missing = [p for p in required if p not in text]
    assert missing == [], f"missing copy: {missing}"


def test_dashboard_has_no_legacy_or_raw_leaks() -> None:
    text = _read("dashboard.html")
    forbidden = [
        "sessionStorage.vr_session_token was not found",
        "Verify Assets",
        "Retry reading session",
        "No matching members.",
        "esm.sh",
        "cdn.jsdelivr.net",
        "unpkg.com",
    ]
    found = [f for f in forbidden if f in text]
    assert found == [], f"legacy/CDN leftovers: {found}"


def test_verify_page_keeps_demo_bypass_and_english_cta() -> None:
    text = _read("verify.html")
    assert "/api/v1/demo/issue-a8?force=1" in text
    assert "Experience the full verification flow" in text
    assert "Reason: " not in text, "raw reason label must be replaced by mapped copy"
    assert "invalid_challenge" in text, "reason map should still know the code"


def test_admin_uses_sign_out_not_exit() -> None:
    text = _read("admin.html")
    assert "Sign Out" in text
    assert ">Exit<" not in text and "Exit Console" not in text


def test_i18n_module_locks_locale_and_hides_generic_fallback() -> None:
    text = _read("vendor/vr-i18n.js")
    assert 'locale: "en"' in text
    assert 'fallback: "en"' in text
    assert "detectBrowserLanguage: false" in text
    assert not CJK.search(text), "shared module must not contain literal CJK"
    assert "Invalid invite code." in text
    assert "\\u9080\\u8bf7\\u7801\\u65e0\\u6548" in text, "legacy Chinese mapping must be escaped, not removed"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("nonce mismatch", "nonce_mismatch"),
        ("JWT expired", "credential_expired"),
        ("credential was revoked", "credential_revoked"),
        ("audience mismatch", "audience_mismatch"),
        ("signature verification failed", "invalid_signature"),
        ("some path /srv/app/secret.py line 42", "invalid_presentation"),
    ],
)
def test_reason_classifier_returns_stable_codes(message: str, expected: str) -> None:
    assert _reason_from_exception(Exception(message)) == expected


def _drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


class _Req:
    def __init__(self, body: dict) -> None:
        self._body = body

    async def json(self) -> dict:
        return self._body


def test_unexpected_exception_never_leaks_text(monkeypatch) -> None:
    """底层异常文本绝不能出现在响应体里。"""
    import app.api.v1.credential as credential_module

    def boom(*_args, **_kwargs):
        raise RuntimeError("Traceback: /srv/app/crypto/secret.py line 42")

    monkeypatch.setattr(credential_module, "verify_credential", boom)
    # 避免状态列表未初始化时先抛 StatusListError，确保走到 verify_credential。
    monkeypatch.setattr(credential_module, "make_status_resolver", lambda: (lambda _t: None))

    redis = FakeRedis()
    redis.store["vp:challenge:abc"] = (b"abc", None)
    resp = _drive(
        present_verify(
            _Req({"sd_jwt": "a~", "challenge": "abc", "challenge_signature": "b.c.d"}),
            redis=redis,
        )
    )
    body = json.loads(resp.body)
    assert body == {"valid": False, "reason": "verification_error"}
    assert "Traceback" not in resp.body.decode()
    assert "secret" not in resp.body.decode()


def test_demo_gate_blocks_without_force_when_disabled(monkeypatch) -> None:
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    with pytest.raises(HTTPException) as exc:
        _drive(demo_issue_a8(user_id=uuid4(), db=None, force=False))
    assert exc.value.status_code == 404
    assert exc.value.detail == "Not Found"


def test_demo_handler_still_exposes_force_flag() -> None:
    params = inspect.signature(demo_issue_a8).parameters
    assert "force" in params
    assert params["force"].default is False
