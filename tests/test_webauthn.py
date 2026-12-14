"""阶段 5 WebAuthn / Passkey 测试：challenge TTL、GETDEL 一次性、holder 密钥加解密。"""

from __future__ import annotations

import base64
import json
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet

from app.auth.webauthn_verify import (
    ChallengeInvalid,
    _challenge_key,
    _consume_challenge,
    _save_challenge,
    consume_challenge,
    generate_authentication_options,
    generate_holder_key,
    generate_registration_options,
    load_holder_key,
    save_challenge,
)
from app.core.config import settings
from openvc.keys import P256SigningKey
from webauthn.helpers import parse_client_data_json

from tests.conftest import FakeRedis


def drive(coro):
    """手工驱动仅含同步 await 的协程（FakeRedis 立即返回，不触发事件循环）。"""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


@pytest.fixture(autouse=True)
def _test_config(monkeypatch):
    monkeypatch.setattr(settings, "KEK", Fernet.generate_key().decode("ascii"))
    monkeypatch.setattr(settings, "CHALLENGE_TTL_S", 60)
    monkeypatch.setattr(settings, "WEBAUTHN_RP_ID", "localhost")
    monkeypatch.setattr(settings, "WEBAUTHN_ORIGIN", "http://localhost:8000")


def test_generate_registration_options_shape():
    """注册 options：challenge 是 64 随机字节，且 options 内 challenge 与之匹配。"""
    user_id = uuid4()
    options, challenge = generate_registration_options(
        user_id=user_id, user_name="a@b.com", user_display_name="A"
    )
    assert len(challenge) == 64
    assert base64.urlsafe_b64decode(options["challenge"] + "==") == challenge
    assert options["rp"]["id"] == "localhost"
    assert options["user"]["id"]


def test_generate_authentication_options_shape():
    options, challenge = generate_authentication_options(allow_credentials=[b"raw-id"])
    assert len(challenge) == 64
    assert options["rpId"] == "localhost"
    assert options["userVerification"] == "required"
    assert options["allowCredentials"]


def test_challenge_saved_with_ttl_and_consumed_once():
    """challenge 存 Redis TTL=60，GETDEL 消费一次后第二次抛 ChallengeInvalid。"""
    redis = FakeRedis()
    challenge = b"\x01" * 64
    drive(save_challenge(redis, "registration", challenge, user_id=uuid4()))
    key = _challenge_key("registration", challenge)
    assert key in redis.keys()
    raw = redis.store[key]
    assert raw[1] is not None and 0 < raw[1] - __import__("time").monotonic() <= 60

    first = drive(consume_challenge(redis, "registration", challenge))
    assert first["challenge_b64"] == base64.urlsafe_b64encode(challenge).rstrip(b"=").decode()
    assert key not in redis.keys()

    with pytest.raises(ChallengeInvalid):
        drive(consume_challenge(redis, "registration", challenge))


def test_client_data_challenge_extraction():
    """clientDataJSON 中的 challenge 可被正确还原为 bytes。"""
    challenge = b"\x02" * 64
    client_data = json.dumps(
        {
            "type": "webauthn.create",
            "challenge": base64.urlsafe_b64encode(challenge).rstrip(b"=").decode(),
            "origin": "http://localhost:8000",
        }
    ).encode()
    collected = parse_client_data_json(client_data)
    assert bytes(collected.challenge) == challenge


def test_holder_key_roundtrip():
    """holder 公钥 JWK 可被 openvc 解析；私钥 Fernet 加密后可恢复。"""
    user_id = uuid4()
    jwk_text, enc, jwk = generate_holder_key(user_id)
    assert "d" not in json.loads(jwk_text)  # 公钥 JWK 不含私钥
    loaded = load_holder_key(enc, user_id)
    assert loaded.alg == "ES256"
    assert loaded.public_jwk() == jwk
    # 恢复出的 key 可直接参与签名（openvc create_presentation 需要 SigningKey）
    sig = loaded.sign(b"test")
    assert len(sig) == 64
