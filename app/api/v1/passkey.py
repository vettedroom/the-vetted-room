"""Passkey 注册（enrollment）与登录（authenticate）HTTP 入口。

安全要点：
- challenge 一律由服务端生成并存 Redis（TTL 60s），验证时 GETDEL 一次性消费；
- enrollment_token 一次性，且必须与 challenge 指向同一用户；
- holder 私钥由浏览器持有，服务端只接收公钥 JWK（含 d 直接拒绝）；
- 登录态是 Redis 里的随机 Bearer token，不手写 JWT。
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn.helpers import base64url_to_bytes

from app.auth.enrollment import read_enrollment_token
from app.auth.session import issue_session
from app.auth.webauthn_verify import (
    ChallengeInvalid,
    enroll_passkey,
    generate_authentication_options,
    generate_registration_options,
    save_challenge,
    verify_authentication_response,
)
from app.core.config import settings
from app.db.redis_client import get_redis
from app.db.session import get_db
from app.models.user import User

router = APIRouter(prefix="/auth/passkey", tags=["passkey"])


class EnrollOptionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    enrollment_token: str = Field(min_length=16, max_length=256)


class EnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enrollment_token: str = Field(min_length=16, max_length=256)
    credential: dict[str, Any]
    holder_public_jwk: dict[str, Any]


class AuthenticateOptionsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    email: str = Field(min_length=3, max_length=255)


class AuthenticateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    credential: dict[str, Any]


def _error(status_code: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": code})


@router.post("/enroll/options")
async def passkey_enroll_options(
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(get_redis),
) -> Response:
    """签发注册 challenge：只读校验 enrollment_token，不消费（真正的消费在 /enroll）。"""
    try:
        payload = EnrollOptionsRequest.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    user_id = await read_enrollment_token(redis, payload.enrollment_token)
    if user_id is None:
        return _error(410, "enrollment_token_invalid")

    user = (
        await db.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    if user is None:
        return _error(410, "enrollment_token_invalid")

    options, challenge = generate_registration_options(
        user_id=user.id,
        user_name=user.email,
        user_display_name=user.display_name or user.email,
    )
    await save_challenge(redis, "registration", challenge, user_id=user.id)
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "options": options,
            "expires_in": settings.CHALLENGE_TTL_S,
        },
    )


@router.post("/enroll")
async def passkey_enroll(
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(get_redis),
) -> Response:
    """校验 WebAuthn 注册响应 + 一次性 token，绑定 Passkey 与 holder 公钥，并直接登录。"""
    try:
        payload = EnrollRequest.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    try:
        user_id = await enroll_passkey(
            credential=payload.credential,
            redis=redis,
            db=db,
            enrollment_token=payload.enrollment_token,
            holder_public_jwk=payload.holder_public_jwk,
        )
    except ChallengeInvalid as exc:
        return _error(400, str(exc))
    except ValueError as exc:
        # holder JWK 不合规（含私钥分量 / 非 ES256 / 坐标非法）
        return _error(400, str(exc))
    except LookupError:
        return _error(410, "enrollment_token_invalid")

    session_token = await issue_session(redis, user_id)
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "user_id": str(user_id),
            "session_token": session_token,
            "expires_in": settings.SESSION_TTL_S,
        },
    )


@router.post("/authenticate/options")
async def passkey_authenticate_options(
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(get_redis),
) -> Response:
    """签发登录 challenge。

    不做用户枚举：邮箱不存在或未注册 Passkey 时同样返回结构合法的空 allow_credentials，
    后续 /authenticate 会以通用错误失败。
    """
    try:
        payload = AuthenticateOptionsRequest.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    user = (
        await db.execute(select(User).where(User.email == payload.email))
    ).scalar_one_or_none()
    allow_credentials = (
        [bytes(user.passkey_credential_id)]
        if user is not None and user.passkey_credential_id is not None
        else None
    )

    options, challenge = generate_authentication_options(
        allow_credentials=allow_credentials
    )
    await save_challenge(
        redis,
        "authentication",
        challenge,
        user_id=user.id if user is not None else None,
    )
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "options": options,
            "expires_in": settings.CHALLENGE_TTL_S,
        },
    )


@router.post("/authenticate")
async def passkey_authenticate(
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(get_redis),
) -> Response:
    """校验 Passkey 断言，成功后签发 Bearer session，并写入 vp:challenge 供出示验签。"""
    try:
        payload = AuthenticateRequest.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    # 用 credential id 反查用户，显式传入以便与 challenge 内 user_id 交叉校验
    try:
        raw_id = base64url_to_bytes(payload.credential["id"])
    except (KeyError, TypeError, ValueError):
        return _error(400, "invalid_payload")

    user_id: UUID | None = (
        await db.execute(
            select(User.id).where(User.passkey_credential_id == raw_id)
        )
    ).scalar_one_or_none()
    if user_id is None:
        return _error(401, "passkey_not_registered")

    try:
        await verify_authentication_response(
            credential=payload.credential, redis=redis, db=db, user_id=user_id
        )
    except ChallengeInvalid:
        return _error(400, "invalid_challenge")
    except LookupError:
        return _error(401, "passkey_not_registered")
    except Exception:  # noqa: BLE001 - 验签失败统一对外，不泄漏内部细节
        return _error(400, "verification_failed")

    session_token = await issue_session(redis, user_id)
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "user_id": str(user_id),
            "session_token": session_token,
            "expires_in": settings.SESSION_TTL_S,
        },
    )


__all__ = ["router"]
