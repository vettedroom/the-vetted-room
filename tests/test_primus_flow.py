"""Primus 挑战 / 服务端签名 / 回调改造的集成级单元验证。

DB 用 MagicMock（不连真实数据库），缓存用 conftest 的 FakeRedis。
"""

from __future__ import annotations

import base64
import json
import time
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from eth_keys import keys
from eth_utils import decode_hex

from app.api import verify_callback as callback_module
from app.api.verify_callback import verify_callback
from app.api.v1.primus import (
    ChallengeRequest,
    SignRequest,
    primus_challenge,
    primus_sign,
    resolve_platform,
)
from app.core.config import settings
from app.crypto.primus_binding import expected_addition, nonce_key
from app.crypto.primus_verifier import encode_attestation

KEY = keys.PrivateKey(decode_hex("0x" + "33" * 32))
ADDRESS = KEY.public_key.to_checksum_address()
USER_ID = uuid4()
SESSION_ID = uuid4()
NONCE = "nonce-test-123456"
APP_ID = "app-test"
APP_SECRET = "0x" + "44" * 32
TEMPLATE_ID = "tpl-test"
USER_ADDRESS = "0x0000000000000000000000000000000000000000"


def drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


def _async_return(value):
    """固定返回值的 async 函数，用于替换持久化取号（本文件不碰数据库）。"""

    async def _inner(*args, **kwargs):
        return value

    return _inner


def configure(monkeypatch):
    values = {
        "PRIMUS_ENABLED": True,
        "PRIMUS_APP_ID": APP_ID,
        "PRIMUS_APP_SECRET": APP_SECRET,
        "PRIMUS_TEMPLATE_ID": TEMPLATE_ID,
        "PRIMUS_USER_ADDRESS": USER_ADDRESS,
        "PRIMUS_ATTESTOR_ADDRESSES": ADDRESS,
        "PRIMUS_REQUIRED_FIELD": "net_worth",
        "PRIMUS_THRESHOLD_OP": ">=",
        "PRIMUS_THRESHOLD_VALUE": "10000000",
        "PRIMUS_PLATFORM": "auto",
        "PRIMUS_NONCE_TTL_S": 600,
        "PRIMUS_ATTESTATION_MAX_AGE_S": 600,
    }
    for name, value in values.items():
        monkeypatch.setattr(settings, name, value)


def fake_db(*results):
    db = MagicMock()
    side = []
    for value in results:
        result = MagicMock()
        result.scalar_one_or_none.return_value = value
        side.append(result)
    db.execute = AsyncMock(side_effect=side)
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    db.flush = AsyncMock(return_value=None)
    db.add = MagicMock()
    return db


def fake_session():
    session = MagicMock()
    session.id = SESSION_ID
    session.user_id = USER_ID
    session.data_source = "zktls_primus"
    session.result = "pending"
    session.target_tier = "A8"
    session.proof_hash = None
    return session


def sign_params_for(session_id, nonce, user_id=USER_ID):
    return json.dumps(
        {
            "appId": APP_ID,
            "attTemplateID": TEMPLATE_ID,
            "userAddress": USER_ADDRESS,
            "timestamp": int(time.time() * 1000),
            "attMode": {"algorithmType": "proxytls", "resultType": "plain"},
            "additionParams": json.dumps(
                expected_addition(UUID(str(session_id)), user_id, nonce),
                separators=(",", ":"),
            ),
        },
        separators=(",", ":"),
    )


def signed_attestation(session_id, nonce, user_id=USER_ID):
    att = {
        "recipient": USER_ADDRESS,
        "request": {"url": "https://bank.example/assets", "header": "{}", "method": "GET", "body": ""},
        "reponseResolve": [
            {"keyName": "balance", "parseType": "string", "parsePath": "$.balance"}
        ],
        "data": '{"net_worth":"1200万"}',
        "attConditions": "[]",
        "timestamp": int(time.time() * 1000),
        "additionParams": json.dumps(
            expected_addition(UUID(str(session_id)), user_id, nonce),
            separators=(",", ":"),
        ),
        "attestors": [],
        "signatures": [],
    }
    digest = encode_attestation(att)
    att["signatures"] = ["0x" + KEY.sign_msg_hash(digest).to_bytes().hex()]
    return att


def test_platform_resolution(monkeypatch):
    configure(monkeypatch)
    assert resolve_platform(None, "Mozilla/5.0 (Linux; Android 14)") == "android"
    assert resolve_platform(None, "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)") == "ios"
    assert resolve_platform(None, "Mozilla/5.0 (Windows NT 10.0)") == "pc"
    assert resolve_platform("ios", "Mozilla/5.0 (Windows NT 10.0)") == "ios"
    monkeypatch.setattr(settings, "PRIMUS_PLATFORM", "android")
    assert resolve_platform("pc", "") == "android"


def test_platform_resolution_harmony_and_ipados(monkeypatch):
    """鸿蒙 UA 不含 android，漏判会被当成 pc 去走浏览器扩展链路。"""
    configure(monkeypatch)
    assert resolve_platform(None, "Mozilla/5.0 (Phone; OpenHarmony 4.0) AppleWebKit/537.36") == "android"
    assert resolve_platform(None, "Mozilla/5.0 (Linux; HarmonyOS 4.2; ALN-AL00)") == "android"
    # iPadOS 13+ 桌面 UA：含 Macintosh，但触点数 > 1，前端归为 ios。
    assert resolve_platform(None, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)") == "pc"


def test_challenge_then_sign_then_rejects_wrong_binding(monkeypatch, fake_redis):
    configure(monkeypatch)
    db = fake_db()

    challenge = drive(
        primus_challenge(body=ChallengeRequest(platform="pc"), user_id=USER_ID,
                         redis=fake_redis, db=db)
    )
    assert challenge.session_id
    assert challenge.nonce
    assert drive(fake_redis.get(nonce_key(challenge.nonce))) is not None

    sign_params = sign_params_for(challenge.session_id, challenge.nonce)
    signed = drive(
        primus_sign(
            body=SignRequest(session_id=UUID(challenge.session_id),
                             nonce=challenge.nonce, sign_params=sign_params),
            user_agent=None,
            user_id=USER_ID,
            redis=fake_redis,
        )
    )
    body = json.loads(signed.signed_request)
    assert body["attRequest"]["appId"] == APP_ID
    assert body["appSignature"].startswith("0x") and len(body["appSignature"]) == 132

    bad_params = sign_params_for(challenge.session_id, challenge.nonce, user_id=uuid4())
    with pytest.raises(Exception):
        drive(
            primus_sign(
                body=SignRequest(session_id=UUID(challenge.session_id),
                                 nonce=challenge.nonce, sign_params=bad_params),
                user_agent=None, user_id=USER_ID, redis=fake_redis,
            )
        )


def test_disabled_mode_fails_closed(monkeypatch, fake_redis):
    configure(monkeypatch)
    monkeypatch.setattr(settings, "PRIMUS_ENABLED", False)
    with pytest.raises(Exception):
        drive(
            primus_challenge(body=ChallengeRequest(platform="pc"), user_id=USER_ID,
                             redis=fake_redis, db=fake_db())
        )


def test_callback_verifies_and_consumes_nonce_once(monkeypatch, fake_redis):
    configure(monkeypatch)
    session = fake_session()
    user = MagicMock()
    user.holder_public_jwk = '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}'

    payload_b64 = base64.urlsafe_b64encode(
        json.dumps({"exp": int(time.time()) + 3600}).encode()
    ).decode().rstrip("=")
    header_b64 = base64.urlsafe_b64encode(b'{"alg":"ES256"}').decode().rstrip("=")
    fake_sd_jwt = header_b64 + "." + payload_b64 + ".signature~"

    monkeypatch.setattr(callback_module, "get_issuer_context", lambda: (object(), "did:test"))
    monkeypatch.setattr(
        callback_module, "allocate_status_index_persisted", _async_return(7)
    )
    monkeypatch.setattr(callback_module, "build_status_reference", lambda index: {"idx": index})
    monkeypatch.setattr(callback_module, "issue_tier_credential", lambda **kwargs: fake_sd_jwt)

    drive(
        fake_redis.set(
            nonce_key(NONCE),
            json.dumps({"user_id": str(USER_ID), "session_id": str(SESSION_ID),
                        "nonce": NONCE, "platform": "pc"}, separators=(",", ":")),
            ex=600,
        )
    )

    attestation = signed_attestation(SESSION_ID, NONCE)
    body = {
        "session_id": str(SESSION_ID),
        "nonce": NONCE,
        "attestation": attestation,
    }

    class _Request:
        async def json(self):
            return body

    db = fake_db(session, user)
    resp = drive(verify_callback(request=_Request(), db=db, redis=fake_redis))
    assert resp.status_code == 200
    parsed = json.loads(resp.body)
    assert parsed["credential_id"]
    assert session.result == "passed"
    assert session.proof_hash.startswith("0x")
    assert db.add.call_count == 1

    # 同一 nonce 换一个 pending 会话再次提交：GETDEL 已消费，必须拒绝。
    db2 = fake_db(fake_session(), user)
    resp2 = drive(verify_callback(request=_Request(), db=db2, redis=fake_redis))
    assert resp2.status_code == 400
    assert json.loads(resp2.body)["error"] == "primus_nonce_invalid"


def test_callback_rejects_tampered_attestation(monkeypatch, fake_redis):
    configure(monkeypatch)
    session = fake_session()
    user = MagicMock()
    user.holder_public_jwk = '{"kty":"EC","crv":"P-256","x":"abc","y":"def"}'
    drive(
        fake_redis.set(
            nonce_key(NONCE),
            json.dumps({"user_id": str(USER_ID), "session_id": str(SESSION_ID),
                        "nonce": NONCE}, separators=(",", ":")),
            ex=600,
        )
    )
    attestation = signed_attestation(SESSION_ID, NONCE)
    attestation["data"] = '{"net_worth":"900万"}'

    class _Request:
        async def json(self):
            return {"session_id": str(SESSION_ID), "nonce": NONCE,
                    "attestation": attestation}

    resp = drive(
        verify_callback(request=_Request(), db=fake_db(session, user), redis=fake_redis)
    )
    assert resp.status_code == 400
    assert json.loads(resp.body)["error"] == "primus_invalid_signature"
