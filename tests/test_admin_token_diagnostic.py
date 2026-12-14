"""REGRESSION — admin token 401 排障补丁：确认鉴权判定未变、日志脱敏。

背景：现场 /admin/metrics 返回 401 admin_unauthorized。排查确认代码无 bug，
是配置值不一致。本补丁只加脱敏诊断日志，本测试钉死「判定逻辑一字未改」。
"""

from __future__ import annotations

import asyncio

import pytest

from app.api.v1.admin import AdminAuthError, _token_fingerprint, require_admin
from app.core.config import settings


def drive(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


@pytest.fixture
def restore_admin_token():
    original = settings.ADMIN_TOKEN
    yield
    settings.ADMIN_TOKEN = original


def test_bearer_with_exact_token_still_passes(restore_admin_token):
    """现场给的 token 若真是服务端配置值，带 Bearer 必须通过（证明剥离逻辑正常）。"""
    settings.ADMIN_TOKEN = "test-admin-token-value-123"
    assert drive(require_admin(authorization="Bearer test-admin-token-value-123")) is None


def test_wrong_value_still_401_not_503(restore_admin_token):
    """值不一致 -> 401（非空 token）；这正是现场现象，证明服务端读到了值。"""
    settings.ADMIN_TOKEN = "a-different-43-char-random-token-value-000000"
    with pytest.raises(AdminAuthError) as exc:
        drive(require_admin(authorization="Bearer test-admin-token-value-123"))
    assert exc.value.status_code == 401
    assert exc.value.code == "admin_unauthorized"


def test_no_bearer_still_401(restore_admin_token):
    settings.ADMIN_TOKEN = "test-admin-token-value-123"
    with pytest.raises(AdminAuthError) as exc:
        drive(require_admin(authorization="test-admin-token-value-123"))
    assert exc.value.status_code == 401
    assert exc.value.code == "admin_unauthorized"


def test_unconfigured_still_503(restore_admin_token):
    settings.ADMIN_TOKEN = ""
    with pytest.raises(AdminAuthError) as exc:
        drive(require_admin(authorization="Bearer anything"))
    assert exc.value.status_code == 503
    assert exc.value.code == "admin_not_configured"


def test_fingerprint_is_masked_and_stable():
    """指纹只含前缀标识 + 12 hex，绝不含 token 明文。"""
    token = "test-admin-token-value-123"
    fp = _token_fingerprint(token)
    assert fp.startswith("sha256:")
    assert len(fp) == len("sha256:") + 12
    assert token not in fp
    assert fp == _token_fingerprint(token)
    assert _token_fingerprint(None) == "<unset>"
    assert _token_fingerprint("") == "<unset>"


def test_fingerprint_differs_for_different_values():
    assert _token_fingerprint("test-admin-token-value-123") != _token_fingerprint(
        "a-different-43-char-random-token-value-000000"
    )
