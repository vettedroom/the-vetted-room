"""阶段 5 回调->签发链路测试：验证回调后签发 SD-JWT 并写入 credentials 表。

DB 用 AsyncMock 模拟（无真实 PG）；密码学用真实 openvc（issuer_context 单例）。
本机 asyncio 受限，用 drive() 同步驱动协程。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from cryptography.fernet import Fernet

from app.api.verify_callback import CallbackPayload, verify_callback
from app.core.config import settings


def drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


class _FakeRequest:
    def __init__(self, body):
        self._body = body

    async def json(self):
        return self._body


def _async_return(value):
    """构造一个固定返回值的 async 函数（用于替换持久化取号）。"""

    async def _inner(*args, **kwargs):
        return value

    return _inner


def _make_db(session, user):
    """构造 AsyncMock DB：execute 依次返回 session、user；begin 为空事务。"""
    db = MagicMock()
    r1, r2 = MagicMock(), MagicMock()
    r1.scalar_one_or_none.return_value = session
    r2.scalar_one_or_none.return_value = user
    db.execute = AsyncMock(side_effect=[r1, r2])
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    db.add = MagicMock()
    return db


def test_callback_payload_still_strict():
    """回归：回调请求体仍严格拒绝额外字段（隐私红线）。"""
    from pydantic import ValidationError
    import pytest

    with pytest.raises(ValidationError):
        CallbackPayload.model_validate(
            {"session_id": str(uuid4()), "tier_conclusion": "A8", "evil": "x"}
        )


def test_callback_issues_and_persists_credential(monkeypatch):
    """回调成功：签发 SD-JWT 并 db.add(Credential)，返回 credential_id。"""
    monkeypatch.setattr(settings, "KEK", Fernet.generate_key().decode("ascii"))
    monkeypatch.setattr(settings, "STATUS_LIST_URI", "https://vettedroom.com/status/1")
    monkeypatch.setattr(settings, "CREDENTIAL_EXPIRES_IN_S", 3600)

    from app.auth.webauthn_verify import generate_holder_key
    from app.crypto.issuer_context import get_issuer_context

    get_issuer_context.cache_clear()

    user_id, session_id = uuid4(), uuid4()
    _, enc, jwk = generate_holder_key(user_id)
    holder_public_jwk = json.dumps(jwk)

    # 用 MagicMock 模拟 ORM 行（属性赋值无需真实模型实例）
    session = MagicMock()
    session.user_id = user_id
    session.id = session_id
    session.target_tier = None
    session.result = None
    session.proof_hash = None
    session.concluded_at = None

    user = MagicMock()
    user.holder_public_jwk = holder_public_jwk

    # 取号已改为异步数据库路径；本用例只验证回调契约，固定返回索引 0。
    import app.api.verify_callback as callback_module

    monkeypatch.setattr(
        callback_module, "allocate_status_index_persisted", _async_return(0)
    )

    db = _make_db(session, user)
    request = _FakeRequest(
        {"session_id": str(session_id), "tier_conclusion": "A8"}
    )

    resp = drive(verify_callback(request, db=db))
    body = json.loads(resp.body)
    assert resp.status_code == 200
    assert body["status"] == "success"
    assert "credential_id" in body

    db.add.assert_called_once()
    saved = db.add.call_args[0][0]
    assert saved.tier == "A8"
    assert saved.sd_jwt.count("~") >= 2  # issuer-jwt + disclosure + 末尾~
    assert saved.status == "active"
    assert saved.status_index >= 0
    assert isinstance(saved.expires_at, datetime)
    assert session.result == "passed"
    assert session.target_tier == "A8"
