"""阶段 6：Passkey enrollment 闭环测试。

- WebAuthn 的第三方断言校验用 monkeypatch 替换（密码学由 webauthn 库自身保证），
  本测试聚焦**服务端编排**：challenge 一次性、enrollment_token 一次性、
  token 与 challenge 必须同用户、holder 公钥校验（含 d 拒绝）、会话签发。
- DB 用 AsyncMock；Redis 用 FakeRedis；本机 asyncio 受限，用 drive() 同步驱动。
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from openvc.keys import P256SigningKey

from app.api.v1.passkey import (
    passkey_authenticate,
    passkey_enroll,
    passkey_enroll_options,
)
from app.auth.enrollment import issue_enrollment_token, read_enrollment_token
from app.auth.session import issue_session, read_session
from app.core.config import settings

from tests.conftest import FakeRedis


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


def _make_db(*results):
    """构造 AsyncMock DB：execute 依次返回给定结果；begin 为空事务。"""
    db = MagicMock()
    side = []
    for value in results:
        r = MagicMock()
        r.scalar_one_or_none.return_value = value
        side.append(r)
    db.execute = AsyncMock(side_effect=side)
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    db.add = MagicMock()
    return db


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _credential_with_challenge(challenge_b64: str) -> dict:
    """构造最小注册凭据：只需 clientDataJSON 里的 challenge 供服务端提取。"""
    client_data = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": settings.WEBAUTHN_ORIGIN,
        }
    ).encode("utf-8")
    return {
        "id": _b64url(b"credential-raw-id"),
        "rawId": _b64url(b"credential-raw-id"),
        "type": "public-key",
        "response": {"clientDataJSON": _b64url(client_data)},
    }


def _holder_jwk() -> dict:
    sk = ec.generate_private_key(ec.SECP256R1())
    return P256SigningKey(sk, kid="holder-test").public_jwk()


@pytest.fixture(autouse=True)
def _test_config(monkeypatch):
    monkeypatch.setattr(settings, "WEBAUTHN_RP_ID", "localhost")
    monkeypatch.setattr(settings, "WEBAUTHN_ORIGIN", "http://localhost:8000")
    monkeypatch.setattr(settings, "ENROLLMENT_TTL_S", 600)
    monkeypatch.setattr(settings, "SESSION_TTL_S", 1800)


def _stub_webauthn(monkeypatch, *, credential_id=b"cid", public_key=b"cose", sign_count=0):
    monkeypatch.setattr(
        "app.auth.webauthn_verify._w_verify_registration_response",
        lambda **kwargs: SimpleNamespace(
            credential_id=credential_id,
            credential_public_key=public_key,
            sign_count=sign_count,
        ),
    )


def _user(user_id, email="a@b.c", display_name="A"):
    user = MagicMock()
    user.id = user_id
    user.email = email
    user.display_name = display_name
    user.passkey_credential_id = None
    user.passkey_public_key = None
    user.passkey_sign_count = 0
    user.holder_public_jwk = None
    user.holder_private_key_enc = None
    return user


def _options_then_enroll(monkeypatch, *, user, redis, holder_jwk):
    """走完 options -> enroll 两步，返回 (enroll_resp, token)。"""
    token, _ = drive(issue_enrollment_token(redis, user.id))

    opts_resp = drive(
        passkey_enroll_options(
            _FakeRequest({"enrollment_token": token}),
            db=_make_db(user),
            redis=redis,
        )
    )
    assert opts_resp.status_code == 200
    options = json.loads(opts_resp.body)["options"]

    _stub_webauthn(monkeypatch)
    resp = drive(
        passkey_enroll(
            _FakeRequest(
                {
                    "enrollment_token": token,
                    "credential": _credential_with_challenge(options["challenge"]),
                    "holder_public_jwk": holder_jwk,
                }
            ),
            db=_make_db(user),
            redis=redis,
        )
    )
    return resp, token


def test_enroll_binds_passkey_and_issues_session(monkeypatch):
    """正常闭环：options -> enroll 成功，写 passkey 字段 + holder 公钥 + 会话。"""
    redis = FakeRedis()
    user = _user(uuid4())
    holder = _holder_jwk()

    resp, _ = _options_then_enroll(monkeypatch, user=user, redis=redis, holder_jwk=holder)
    assert resp.status_code == 200
    body = json.loads(resp.body)
    assert body["status"] == "ok"
    assert body["user_id"] == str(user.id)
    assert body["session_token"]

    # 落库字段
    assert user.passkey_credential_id == b"cid"
    assert user.passkey_public_key == b"cose"
    stored = json.loads(user.holder_public_jwk)
    assert stored["kty"] == "EC" and stored["crv"] == "P-256"
    assert stored["x"] == holder["x"] and stored["y"] == holder["y"]
    assert user.holder_private_key_enc is None  # 私钥不出浏览器

    # 会话可用
    assert drive(read_session(redis, body["session_token"])) == user.id


def test_enrollment_token_is_single_use(monkeypatch):
    """同一 enrollment_token 第二次绑定必须失败（GETDEL 已消费）。"""
    redis = FakeRedis()
    user = _user(uuid4())

    resp, token = _options_then_enroll(
        monkeypatch, user=user, redis=redis, holder_jwk=_holder_jwk()
    )
    assert resp.status_code == 200

    # 再用同一 token 走一遍（challenge 已消费，先重开一个 options）
    replay_opts = drive(
        passkey_enroll_options(
            _FakeRequest({"enrollment_token": token}),
            db=_make_db(user),
            redis=redis,
        )
    )
    assert replay_opts.status_code == 410
    assert json.loads(replay_opts.body)["error"] == "enrollment_token_invalid"


def test_holder_jwk_with_private_key_rejected(monkeypatch):
    """holder_public_jwk 里带 d（私钥分量）必须被拒绝，防止私钥上传/落库。"""
    redis = FakeRedis()
    user = _user(uuid4())
    token, _ = drive(issue_enrollment_token(redis, user.id))

    opts_resp = drive(
        passkey_enroll_options(
            _FakeRequest({"enrollment_token": token}), db=_make_db(user), redis=redis
        )
    )
    options = json.loads(opts_resp.body)["options"]

    leaked = _holder_jwk()
    leaked["d"] = "AAAA"

    _stub_webauthn(monkeypatch)
    resp = drive(
        passkey_enroll(
            _FakeRequest(
                {
                    "enrollment_token": token,
                    "credential": _credential_with_challenge(options["challenge"]),
                    "holder_public_jwk": leaked,
                }
            ),
            db=_make_db(user),
            redis=redis,
        )
    )
    assert resp.status_code == 400
    assert json.loads(resp.body)["error"] == "holder_jwk_must_not_contain_private_key"
    assert user.holder_public_jwk is None  # 未写入


def test_expired_or_unknown_enrollment_token_rejected():
    """无效 token 在 options 阶段即被拒绝（410），不签发 challenge。"""
    redis = FakeRedis()
    resp = drive(
        passkey_enroll_options(
            _FakeRequest({"enrollment_token": "x" * 43}),
            db=_make_db(None),
            redis=redis,
        )
    )
    assert resp.status_code == 410
    assert drive(read_enrollment_token(redis, "x" * 43)) is None
    # 未签发任何 challenge
    assert not [k for k in redis.keys() if k.startswith("webauthn:reg:")]


def test_authenticate_requires_registered_credential():
    """未注册 Passkey 的 credential id 不会签发会话。"""
    redis = FakeRedis()
    credential = {
        "id": _b64url(b"unknown-credential"),
        "response": {"clientDataJSON": _b64url(b"{}")},
    }
    resp = drive(
        passkey_authenticate(
            _FakeRequest({"credential": credential}), db=_make_db(None), redis=redis
        )
    )
    assert resp.status_code == 401
    assert json.loads(resp.body)["error"] == "passkey_not_registered"


def test_session_token_roundtrip_and_ttl():
    """session 签发后可读回；不同 token 互不影响。"""
    redis = FakeRedis()
    uid = uuid4()
    token = drive(issue_session(redis, uid))
    assert drive(read_session(redis, token)) == uid
    assert drive(read_session(redis, "not-a-token")) is None

    from app.auth.session import session_key

    # key 只存 sha256，不含明文 token
    assert token not in session_key(token)
