"""阶段 5 验签闭环测试：签发 -> KB-JWT 持有者签名 -> 验签成功 -> challenge 重放拒绝。

密码学全部使用 openvc 真实 API（不 mock）；仅 Redis challenge 用 FakeRedis。
本机沙箱无法运行 asyncio 事件循环，故用 drive() 同步驱动仅含立即返回 await 的协程，
逻辑与真实异步运行完全一致（FakeRedis / _FakeRequest 均为同步立即返回）。
"""

from __future__ import annotations

import json
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from openvc.did.did_jwk import DidJwkResolver
from openvc.keys import P256SigningKey
from openvc.proof.sd_jwt import SdJwtVcProofSuite
from openvc.verify import VerificationPolicy, verify_credential

from app.api.v1.credential import present_challenge, present_verify
from app.auth.webauthn_verify import generate_holder_key, load_holder_key
from app.core.config import settings
from app.crypto.credential_issuer import TIER_SCOPE, VCT, build_issuer_did, issue_tier_credential
from app.crypto.status_list import (
    allocate_status_index,
    build_status_reference,
    configure_status_list,
    make_status_resolver,
    reset_status_list,
    revoke_status_index,
)

from tests.conftest import FakeRedis

_AUDIENCE = "http://localhost:8000"
_STATUS_URI = "https://vettedroom.com/status/1"


class _FakeRequest:
    """最小 Request 替身：present_verify 只调用 await request.json()。"""

    def __init__(self, body: dict) -> None:
        self._body = body

    async def json(self) -> dict:
        return self._body


def drive(coro):
    """同步驱动仅含立即返回 await 的协程（FakeRedis/_FakeRequest 不触发事件循环）。"""
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


def _body(resp) -> dict:
    return json.loads(resp.body)


@pytest.fixture(autouse=True)
def _test_config(monkeypatch):
    """注入测试用 Fernet KEK 与 audience，保证 holder 密钥可生成。"""
    monkeypatch.setattr(settings, "KEK", Fernet.generate_key().decode("ascii"))
    monkeypatch.setattr(settings, "WEBAUTHN_AUDIENCE", _AUDIENCE)
    monkeypatch.setattr(settings, "STATUS_LIST_URI", _STATUS_URI)


@pytest.fixture
def issued():
    """配置 issuer + status list，签发一份 A8 SD-JWT，返回密钥与凭证串。"""
    reset_status_list()
    issuer_key = P256SigningKey.generate("0")  # did:jwk 要求 kid="0"
    issuer_did = build_issuer_did(issuer_key)
    configure_status_list(
        signing_key=issuer_key, issuer=issuer_did, uri=_STATUS_URI, size=128
    )
    holder_id = uuid4()
    holder_jwk_text, holder_enc, _ = generate_holder_key(holder_id)
    index = allocate_status_index(str(uuid4()))
    sd_jwt = issue_tier_credential(
        tier="A8",
        holder_jwk=json.loads(holder_jwk_text),
        signing_key=issuer_key,
        status_reference=build_status_reference(index),
        issuer=issuer_did,
        expires_in_s=3600,
    )
    return {
        "issuer_key": issuer_key,
        "issuer_did": issuer_did,
        "holder_id": holder_id,
        "holder_enc": holder_enc,
        "sd_jwt": sd_jwt,
        "index": index,
    }


def _make_presentation(sd_jwt: str, holder_enc: str, holder_id, challenge: str) -> str:
    """用 holder 私钥签 KB-JWT（nonce=challenge），生成完整 presentation。"""
    holder_key = load_holder_key(holder_enc, holder_id)
    return SdJwtVcProofSuite().create_presentation(
        sd_jwt, holder_key=holder_key, audience=_AUDIENCE, nonce=challenge
    )


def _split_kb(presentation: str) -> tuple[str, str]:
    """拆成 (sd_jwt 含末尾~, KB-JWT)。create_presentation 末尾无空串。"""
    parts = presentation.split("~")
    return "~".join(parts[:-1]) + "~", parts[-1]


def _present(redis, sd_jwt, challenge, kb_jwt):
    return drive(
        present_verify(
            _FakeRequest(
                {"sd_jwt": sd_jwt, "challenge": challenge, "challenge_signature": kb_jwt}
            ),
            redis=redis,
        )
    )


def test_public_challenge_endpoint_issues_usable_challenge(issued):
    """验签页面走公开 challenge 接口拿一次性挑战，随后验签成功。"""
    redis = FakeRedis()
    resp = drive(present_challenge(redis=redis))
    assert resp.status_code == 200
    payload = _body(resp)
    challenge = payload["challenge"]
    assert payload["expires_in"] == 60

    sd, kb = _split_kb(
        _make_presentation(
            issued["sd_jwt"], issued["holder_enc"], issued["holder_id"], challenge
        )
    )
    verified = _present(redis, sd, challenge, kb)
    assert _body(verified)["valid"] is True


def test_present_verify_success_with_holder_binding(issued):
    """完整闭环：签发 -> KB-JWT 持有者签名 -> challenge 入 Redis -> 验签成功。"""
    challenge = "challenge-" + uuid4().hex
    redis = FakeRedis()
    drive(redis.set(f"vp:challenge:{challenge}", challenge, ex=60))

    sd, kb = _split_kb(
        _make_presentation(issued["sd_jwt"], issued["holder_enc"], issued["holder_id"], challenge)
    )
    resp = _present(redis, sd, challenge, kb)
    assert resp.status_code == 200
    body = _body(resp)
    assert body["valid"] is True
    assert body["tier"] == "A8"
    assert body["scope"] == TIER_SCOPE
    assert "T" in body["expires_at"]


def test_challenge_replay_rejected(issued):
    """同一 challenge 第二次验签必须被拒绝（GETDEL 已原子消耗）。"""
    challenge = "replay-" + uuid4().hex
    redis = FakeRedis()
    drive(redis.set(f"vp:challenge:{challenge}", challenge, ex=60))
    sd, kb = _split_kb(
        _make_presentation(issued["sd_jwt"], issued["holder_enc"], issued["holder_id"], challenge)
    )

    first = _present(redis, sd, challenge, kb)
    assert _body(first)["valid"] is True

    second = _present(redis, sd, challenge, kb)
    assert second.status_code == 400
    assert _body(second)["reason"] == "invalid_challenge"


def test_nonce_mismatch_rejected(issued):
    """KB-JWT 用 nonceA 签，却提交 challengeB：持有者证明校验必须失败。"""
    challenge_a, challenge_b = "nonce-a-" + uuid4().hex, "nonce-b-" + uuid4().hex
    redis = FakeRedis()
    drive(redis.set(f"vp:challenge:{challenge_b}", challenge_b, ex=60))
    sd, kb = _split_kb(
        _make_presentation(issued["sd_jwt"], issued["holder_enc"], issued["holder_id"], challenge_a)
    )
    resp = _present(redis, sd, challenge_b, kb)
    assert _body(resp)["valid"] is False
    assert "nonce" in _body(resp)["reason"].lower()


def test_revoked_credential_rejected(issued):
    """撤销状态位后，即使持有者签名正确也必须验签失败。"""
    challenge = "revoked-" + uuid4().hex
    redis = FakeRedis()
    drive(redis.set(f"vp:challenge:{challenge}", challenge, ex=60))
    sd, kb = _split_kb(
        _make_presentation(issued["sd_jwt"], issued["holder_enc"], issued["holder_id"], challenge)
    )
    revoke_status_index(issued["index"])

    resp = _present(redis, sd, challenge, kb)
    body = _body(resp)
    assert body["valid"] is False
    assert "revoked" in body["reason"]


def test_expired_credential_rejected(issued):
    """过期凭证（exp 已过）即使持有者签名正确也必须验签失败。"""
    holder_key = load_holder_key(issued["holder_enc"], issued["holder_id"])
    index = allocate_status_index(str(uuid4()))
    expired_sd = issue_tier_credential(
        tier="A9",
        holder_jwk=holder_key.public_jwk(),
        signing_key=issued["issuer_key"],
        status_reference=build_status_reference(index),
        issuer=issued["issuer_did"],
        expires_in_s=-60,  # exp 落在 60 秒前
    )

    challenge = "expired-" + uuid4().hex
    redis = FakeRedis()
    drive(redis.set(f"vp:challenge:{challenge}", challenge, ex=60))
    sd, kb = _split_kb(
        _make_presentation(
            expired_sd, issued["holder_enc"], issued["holder_id"], challenge
        )
    )

    resp = _present(redis, sd, challenge, kb)
    body = _body(resp)
    assert body["valid"] is False
    assert "expired" in body["reason"].lower()


def test_missing_kb_jwt_rejected(issued):
    """静态截图（无 KB-JWT）在 Pydantic 层被拒绝。"""
    challenge = "static-" + uuid4().hex
    redis = FakeRedis()
    drive(redis.set(f"vp:challenge:{challenge}", challenge, ex=60))
    resp = _present(redis, issued["sd_jwt"], challenge, "")
    assert resp.status_code == 400


def test_native_verify_credential_with_key_binding(issued):
    """直接调用 openvc 原生 verify_credential（接口内部同款调用），确认 API 契约。"""
    challenge = "native-" + uuid4().hex
    presentation = _make_presentation(
        issued["sd_jwt"], issued["holder_enc"], issued["holder_id"], challenge
    )
    result = verify_credential(
        presentation,
        resolver=DidJwkResolver(),
        resolve_status_list_token=make_status_resolver(),
        policy=VerificationPolicy(
            expected_vct=VCT,
            audience=_AUDIENCE,
            nonce=challenge,
            require_key_binding=True,
        ),
    )
    assert result.credential["tier"] == "A8"
    assert result.credential["tier_scope"] == TIER_SCOPE
    assert result.key_bound is True
