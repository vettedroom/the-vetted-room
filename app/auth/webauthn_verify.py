"""WebAuthn / Passkey 注册与认证（安全关键文件）。

绝对红线：challenge 必须存 Redis、TTL 60 秒，验证时 GETDEL 原子一次性消耗。
challenge 是 bytes，Redis key/value 一律 base64url 编码；options 返回必须走
options_to_json，禁止直接 json.dumps（bytes 会被编码成 int 数组）。

阶段 5 额外职责：注册成功后生成应用侧 ES256 holder 密钥对，公钥 JWK 绑定凭证 cnf，
私钥用 Fernet(KEK) 加密落库；认证成功后把同一 challenge 写入 vp:challenge:* 供出示验签。
"""

from __future__ import annotations

import base64
import json
from typing import Any
from uuid import UUID

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from openvc.keys import P256SigningKey
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import (
    generate_authentication_options as _w_generate_authentication_options,
    generate_registration_options as _w_generate_registration_options,
    verify_authentication_response as _w_verify_authentication_response,
    verify_registration_response as _w_verify_registration_response,
)
from webauthn.authentication.verify_authentication_response import VerifiedAuthentication
from webauthn.helpers import base64url_to_bytes, options_to_json, parse_client_data_json
from webauthn.helpers.generate_challenge import generate_challenge as _w_generate_challenge
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)
from webauthn.registration.verify_registration_response import VerifiedRegistration

from app.auth.enrollment import consume_enrollment_token
from app.core.config import settings
from app.models.user import User

_CHALLENGE_PREFIX = {
    "registration": "webauthn:reg:",
    "authentication": "webauthn:auth:",
}
_VP_CHALLENGE_PREFIX = "vp:challenge:"


class ChallengeInvalid(Exception):
    """challenge 不存在、已过期或已被消费（防重放）。"""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _fernet() -> Fernet:
    """从 KEK 构造 Fernet；KEK 为空或未配置时 fail-closed。

    Fernet 构造本身会对 urlsafe-base64 key 再解码，所以这里直接传 KEK 文本
    （形如 Fernet.generate_key().decode()），不要预先 base64 解码。
    """
    try:
        return Fernet(settings.KEK.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - 配置错误必须显式失败
        raise RuntimeError("KEK is not a valid base64 Fernet key") from exc


def _options_json(options: Any) -> dict[str, Any]:
    """webauthn options -> 可直接交给 JSONResponse 的 dict。"""
    return json.loads(options_to_json(options))


def _challenge_from_credential(credential: dict[str, Any]) -> bytes:
    """从 credential.response.clientDataJSON 还原 challenge bytes。"""
    try:
        client_data_json = base64url_to_bytes(credential["response"]["clientDataJSON"])
        collected = parse_client_data_json(client_data_json)
        return bytes(collected.challenge)
    except (KeyError, TypeError, ValueError) as exc:
        raise ChallengeInvalid("malformed_client_data") from exc


def _challenge_key(purpose: str, challenge: bytes) -> str:
    return _CHALLENGE_PREFIX[purpose] + _b64url(challenge)


async def _save_challenge(
    redis: Any, purpose: str, challenge: bytes, *, user_id: UUID | None = None
) -> None:
    """存 challenge 到 Redis，TTL = CHALLENGE_TTL_S 秒（默认 60）。"""
    value = json.dumps(
        {"challenge_b64": _b64url(challenge), "user_id": str(user_id) if user_id else None},
        separators=(",", ":"),
    )
    await redis.set(
        _challenge_key(purpose, challenge), value, ex=settings.CHALLENGE_TTL_S
    )


async def _consume_challenge(redis: Any, purpose: str, challenge: bytes) -> dict[str, Any]:
    """原子 GETDEL 一次性消费 challenge；拿不到即视为过期/重放。"""
    raw = await redis.getdel(_challenge_key(purpose, challenge))
    if raw is None:
        raise ChallengeInvalid("challenge_expired_or_replayed")
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    return json.loads(raw)


async def _save_presentation_challenge(
    redis: Any, challenge: bytes, *, user_id: UUID | None = None
) -> None:
    """认证成功后把同一 challenge 写入出示验签用 key（TTL 60s）。"""
    value = json.dumps(
        {"challenge_b64": _b64url(challenge), "user_id": str(user_id) if user_id else None},
        separators=(",", ":"),
    )
    await redis.set(
        _VP_CHALLENGE_PREFIX + _b64url(challenge),
        value,
        ex=settings.CHALLENGE_TTL_S,
    )


# --------------------------------------------------------------------------- #
# holder ES256 密钥对（绑定凭证 cnf）
# --------------------------------------------------------------------------- #

def generate_holder_key(user_id: UUID) -> tuple[str, str, dict[str, Any]]:
    """生成应用侧 P-256 holder 密钥对。

    返回 (holder_public_jwk_text, holder_private_key_enc, jwk_dict)。
    私钥以 PKCS8 PEM 经 Fernet(KEK) 加密；公钥 JWK 由 openvc 公开 API 产出。
    注意 P256SigningKey 没有 to_pem()，故用 cryptography 导出 PEM。
    """
    sk = ec.generate_private_key(ec.SECP256R1())
    holder = P256SigningKey(sk, kid=f"holder-{user_id}")
    pem = sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    enc = _fernet().encrypt(pem).decode("ascii")
    jwk = holder.public_jwk()
    return json.dumps(jwk, separators=(",", ":")), enc, jwk


def load_holder_key(enc: str, user_id: UUID) -> P256SigningKey:
    """从 Fernet 密文恢复 holder 签名密钥。"""
    try:
        pem = _fernet().decrypt(enc.encode("ascii"))
    except InvalidToken as exc:
        raise RuntimeError("holder private key is corrupted or KEK changed") from exc
    return P256SigningKey.from_pem(pem, kid=f"holder-{user_id}")


def validate_holder_jwk(jwk: Any) -> str:
    """校验前端上传的 holder 公钥 JWK，并返回只含公有字段的规范化 JSON 文本。

    红线：
    - 必须是 EC / P-256；
    - 必须带 32 字节的 x、y；
    - **绝不能包含私钥分量 d**（一旦出现直接拒绝，防止私钥被上传或落库）。
    """
    if not isinstance(jwk, dict):
        raise ValueError("holder_jwk_not_object")
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("holder_jwk_must_be_es256")
    if "d" in jwk:
        raise ValueError("holder_jwk_must_not_contain_private_key")
    for name in ("x", "y"):
        value = jwk.get(name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"holder_jwk_missing_{name}")
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
        except Exception as exc:  # noqa: BLE001 - 非法 base64 一律拒绝
            raise ValueError(f"holder_jwk_invalid_{name}") from exc
        if len(raw) != 32:
            raise ValueError(f"holder_jwk_invalid_{name}")
    return json.dumps(
        {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    )


# --------------------------------------------------------------------------- #
# WebAuthn 四函数
# --------------------------------------------------------------------------- #

def generate_registration_options(
    *, user_id: UUID, user_name: str, user_display_name: str
) -> tuple[dict[str, Any], bytes]:
    """生成注册选项。

    返回 (可直接序列化的 options dict, challenge bytes)；调用方负责把 challenge 存 Redis。
    """
    challenge = _w_generate_challenge()
    options = _w_generate_registration_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        rp_name=settings.WEBAUTHN_RP_NAME,
        user_name=user_name,
        user_id=user_id.bytes,
        user_display_name=user_display_name,
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            user_verification=UserVerificationRequirement.REQUIRED
        ),
    )
    return _options_json(options), challenge


async def verify_registration_response(
    *, credential: dict[str, Any], redis: Any, db: AsyncSession, user_id: UUID
) -> VerifiedRegistration:
    """验证注册响应；成功后写 users 的 Passkey 字段与 holder 密钥对。

    challenge 在验证前 GETDEL 一次性消费，成功/失败都删除（fail-closed）。
    """
    challenge = _challenge_from_credential(credential)
    await _consume_challenge(redis, "registration", challenge)

    result = _w_verify_registration_response(
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=settings.WEBAUTHN_RP_ID,
        expected_origin=settings.WEBAUTHN_ORIGIN,
        require_user_verification=True,
    )

    holder_public_jwk, holder_private_key_enc, _ = generate_holder_key(user_id)
    async with db.begin():
        user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        if user is None:
            raise LookupError("user_not_found")
        user.passkey_credential_id = result.credential_id
        user.passkey_public_key = result.credential_public_key
        user.passkey_sign_count = result.sign_count
        user.holder_public_jwk = holder_public_jwk
        user.holder_private_key_enc = holder_private_key_enc
    return result


def generate_authentication_options(
    *, allow_credentials: list[bytes] | None = None
) -> tuple[dict[str, Any], bytes]:
    """生成认证选项；返回 (options dict, challenge bytes)。"""
    challenge = _w_generate_challenge()
    descriptors = (
        [PublicKeyCredentialDescriptor(id=raw_id) for raw_id in allow_credentials]
        if allow_credentials
        else None
    )
    options = _w_generate_authentication_options(
        rp_id=settings.WEBAUTHN_RP_ID,
        challenge=challenge,
        allow_credentials=descriptors,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return _options_json(options), challenge


async def enroll_passkey(
    *,
    credential: dict[str, Any],
    redis: Any,
    db: AsyncSession,
    enrollment_token: str,
    holder_public_jwk: dict[str, Any],
) -> UUID:
    """注册后一次性绑定 Passkey + 前端生成的 holder 公钥。

    顺序刻意如此：
    1. 先验 WebAuthn（challenge 本身一次性，失败不消耗 enrollment_token，允许重试）；
    2. 再 GETDEL enrollment_token（一次性，绑定成功后不可复用）；
    3. 最后单事务写 users。
    holder 私钥由浏览器持有，服务端只存公钥，绝不落私钥。
    """
    challenge = _challenge_from_credential(credential)
    stored = await _consume_challenge(redis, "registration", challenge)

    result = _w_verify_registration_response(
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=settings.WEBAUTHN_RP_ID,
        expected_origin=settings.WEBAUTHN_ORIGIN,
        require_user_verification=True,
    )

    raw = await consume_enrollment_token(redis, enrollment_token)
    if raw is None:
        raise ChallengeInvalid("enrollment_token_invalid")
    token_user_id = raw
    if str(token_user_id) != str(stored.get("user_id")):
        # token 与 challenge 必须指向同一用户，防止拿 A 的 token 绑 B 的 authenticator
        raise ChallengeInvalid("enrollment_token_mismatch")

    holder_jwk_text = validate_holder_jwk(holder_public_jwk)
    user_id = UUID(str(token_user_id))

    async with db.begin():
        user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
        if user is None:
            raise LookupError("user_not_found")
        user.passkey_credential_id = result.credential_id
        user.passkey_public_key = result.credential_public_key
        user.passkey_sign_count = result.sign_count
        user.holder_public_jwk = holder_jwk_text
        # 私钥由浏览器持有；清空服务端历史密文，避免"服务端可代签"的旧语义残留
        user.holder_private_key_enc = None
    return user_id


async def verify_authentication_response(
    *, credential: dict[str, Any], redis: Any, db: AsyncSession, user_id: UUID | None = None
) -> VerifiedAuthentication:
    """验证认证响应；成功后更新 sign_count，并写入 vp:challenge:* 供出示验签。

    user_id 可由调用方显式传入（已知用户时更严格），否则从 challenge 存储值解析；
    两者都提供时必须是同一用户，否则拒绝（防止 challenge 跨用户复用）。
    """
    challenge = _challenge_from_credential(credential)
    stored = await _consume_challenge(redis, "authentication", challenge)

    stored_user_id = stored.get("user_id")
    if user_id is None:
        if not stored_user_id:
            raise ChallengeInvalid("challenge_user_missing")
        user_id = UUID(str(stored_user_id))
    elif stored_user_id and str(stored_user_id) != str(user_id):
        raise ChallengeInvalid("challenge_user_mismatch")

    row = (
        await db.execute(
            select(User).where(User.id == user_id)
        )
    ).scalar_one_or_none()
    if row is None or row.passkey_public_key is None:
        raise LookupError("passkey_not_registered")

    result = _w_verify_authentication_response(
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=settings.WEBAUTHN_RP_ID,
        expected_origin=settings.WEBAUTHN_ORIGIN,
        credential_public_key=bytes(row.passkey_public_key),
        credential_current_sign_count=row.passkey_sign_count,
        require_user_verification=True,
    )

    async with db.begin():
        row.passkey_sign_count = result.new_sign_count
    await _save_presentation_challenge(redis, challenge, user_id=user_id)
    return result


__all__ = [
    "ChallengeInvalid",
    "generate_registration_options",
    "verify_registration_response",
    "enroll_passkey",
    "generate_authentication_options",
    "verify_authentication_response",
    "generate_holder_key",
    "load_holder_key",
    "validate_holder_jwk",
    "save_challenge",
    "consume_challenge",
]

# 供路由调用的公开薄封装（避免调用方依赖下划线私有函数）
async def save_challenge(redis: Any, purpose: str, challenge: bytes, user_id: UUID | None = None) -> None:
    await _save_challenge(redis, purpose, challenge, user_id=user_id)


async def consume_challenge(redis: Any, purpose: str, challenge: bytes) -> dict[str, Any]:
    return await _consume_challenge(redis, purpose, challenge)
