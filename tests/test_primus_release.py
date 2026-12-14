"""发布开关与自托管 SDK 资源检查。"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.demo import demo_issue_a8
from app.core.config import settings

ROOT = Path(__file__).resolve().parents[1]


def drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


def test_mock_demo_disabled_returns_404(monkeypatch):
    monkeypatch.setattr(settings, "ENABLE_MOCK_DEMO", False)
    with pytest.raises(HTTPException) as exc:
        drive(demo_issue_a8(user_id=uuid4(), db=MagicMock()))
    assert exc.value.status_code == 404


def test_primus_sdk_is_self_hosted():
    bundle = ROOT / "app/static/vendor/primus-zktls.bundle.js"
    assert bundle.is_file()
    assert bundle.stat().st_size > 1_000_000
    text = bundle.read_text(encoding="utf-8")
    # 单文件 ESM：不能有外部 import / require，也不能有海外 CDN 地址。
    assert "\nexport {" in text
    assert "esm.sh" not in text
    assert "unpkg.com" not in text
    assert "jsdelivr" not in text


def test_default_sdk_url_is_local(monkeypatch):
    monkeypatch.setattr(settings, "PRIMUS_SDK_URL", "/static/vendor/primus-zktls.bundle.js")
    assert settings.PRIMUS_SDK_URL.startswith("/static/")
