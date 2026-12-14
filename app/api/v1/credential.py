"""第三方验签接口（阶段 5）。

不依赖主应用登录态：只凭 SD-JWT + KB-JWT 持有者签名 + 一次性 challenge 独立验证。
challenge 由 Redis GETDEL 原子消费，防重放。响应绝不回显 sd_jwt / 金额 / 账户。
"""

from __future__ import annotations

import base64
import json
import logging
import secrets
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from openvc.did.did_jwk import DidJwkResolver
from openvc.errors import OpenvcError
from openvc.status import CredentialRevoked
from openvc.verify import VerificationPolicy, verify_credential
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.crypto.credential_issuer import TIER_SCOPE, VCT
from app.crypto.status_list import make_status_resolver
from app.db.redis_client import get_redis
from app.db.session import get_db
from app.models import Credential

_VP_CHALLENGE_PREFIX = "vp:challenge:"

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/credential", tags=["credential"])


class PresentVerifyRequest(BaseModel):
    """验签请求：严格拒绝额外字段，不回显任何凭证内容。"""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    sd_jwt: str = Field(min_length=1, max_length=100_000)
    challenge: str = Field(min_length=1, max_length=256)
    challenge_signature: str = Field(min_length=1, max_length=100_000)  # KB-JWT


def _error(status_code: int, valid: bool, reason: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code, content={"valid": valid, "reason": reason}
    )


def _expires_at(claims: dict[str, Any] | None) -> str | None:
    """从 issuer-jwt claims 的 exp 生成 ISO 时间；exp 不进 disclosure，必在明文 claims。"""
    exp = (claims or {}).get("exp")
    if not isinstance(exp, (int, float)):
        return None
    return datetime.fromtimestamp(exp, tz=timezone.utc).isoformat()


@router.post("/present/challenge")
async def present_challenge(redis: Any = Depends(get_redis)) -> Response:
    """为验签方签发一次性 challenge（TTL 60s），由持证人对其签 KB-JWT。

    不依赖登录态：验签页面直接调用。
    """
    challenge = secrets.token_urlsafe(32)
    await redis.set(
        _VP_CHALLENGE_PREFIX + challenge, challenge, ex=settings.CHALLENGE_TTL_S
    )
    return JSONResponse(
        status_code=200,
        content={"challenge": challenge, "expires_in": settings.CHALLENGE_TTL_S},
    )


def _reason_from_exception(exc: Exception) -> str:
    """把底层异常归类为稳定的机器可读原因码。

    绝不把异常类名或异常文本返回给客户端；前端只按原因码映射为英文提示。
    """
    message = str(exc).lower()
    if "nonce" in message:
        return "nonce_mismatch"
    if "expir" in message:
        return "credential_expired"
    if "revok" in message:
        return "credential_revoked"
    if "audience" in message:
        return "audience_mismatch"
    if "signature" in message or "sign" in message:
        return "invalid_signature"
    return "invalid_presentation"


@router.post("/present/verify")
async def present_verify(
    request: Request, redis: Any = Depends(get_redis)
) -> Response:
    """校验一次性 challenge + openvc 持有者绑定验签，返回层级与口径。"""
    try:
        payload = PresentVerifyRequest.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, False, "invalid_payload")

    # 1) 防重放：原子 GETDEL，第二次必然拿不到
    raw = await redis.getdel(_VP_CHALLENGE_PREFIX + payload.challenge)
    if raw is None:
        return _error(400, False, "invalid_challenge")

    # 2) 拼接 presentation：<issuer-jwt>~<disclosures>~<KB-JWT>
    # issue() 返回末尾恰有一个 ~，KB-JWT 是 JWS（含 . 不含 ~）
    if not payload.sd_jwt.endswith("~") or "~" in payload.challenge_signature:
        return _error(400, False, "malformed_presentation")
    presentation = f"{payload.sd_jwt}{payload.challenge_signature}"

    # 3) openvc 原生验证：nonce 绑定 challenge + 强制 KB-JWT 持有者证明
    try:
        result = verify_credential(
            presentation,
            resolver=DidJwkResolver(),
            resolve_status_list_token=make_status_resolver(),
            policy=VerificationPolicy(
                expected_vct=VCT,
                audience=settings.WEBAUTHN_AUDIENCE,
                nonce=payload.challenge,
                require_key_binding=True,
            ),
        )
    except CredentialRevoked:
        return _error(200, False, "credential_revoked")
    except OpenvcError as exc:
        return _error(200, False, _reason_from_exception(exc))
    except Exception:  # noqa: BLE001 - 对外统一格式，不泄露内部细节
        logger.exception("present/verify failed unexpectedly")
        return _error(200, False, "verification_error")

    # 4) 口径防伪造：scope 一律用硬编码常量，并核对凭证内声明
    claim_scope = result.credential.get("tier_scope")
    if claim_scope is not None and claim_scope != TIER_SCOPE:
        return _error(200, False, "scope_mismatch")

    tier = result.credential.get("tier")
    if tier not in ("A8", "A9"):
        return _error(200, False, "tier_invalid")

    return JSONResponse(
        status_code=200,
        content={
            "valid": True,
            "tier": tier,
            "scope": TIER_SCOPE,
            "expires_at": _expires_at(result.claims),
        },
    )


__all__ = ["PresentVerifyRequest", "present_verify", "router", "public_credential"]


# ---------------------------------------------------------------------------
# 线下验签（Door Pass）：只读的凭证状态查询
# ---------------------------------------------------------------------------
# 场景：会员在会员中心出示二维码，门房/主办方扫码打开验签页，页面据此显示
# “Tier A8 · Active”。二维码里只有随机 UUID（122 bit），不可枚举。
# 隐私纪律：响应只含层级与状态，绝不含邮箱、别名、资产、凭证原文。


def _issuer_jwt_claims(sd_jwt: str) -> dict[str, Any]:
    """读取 issuer-jwt 的明文 claims（元信息，不验签）。

    数据源是本服务自己签发的凭证，仅用于回显 iss/iat/exp；
    SD-JWT 的任何披露值都不会被读出或返回。
    """
    try:
        issuer_jwt = sd_jwt.split("~", 1)[0]
        payload_seg = issuer_jwt.split(".")[1]
        padded = payload_seg + "=" * (-len(payload_seg) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
        return claims if isinstance(claims, dict) else {}
    except Exception:  # noqa: BLE001 - 元信息解析失败不应影响主流程
        return {}


def _public_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
        "Cross-Origin-Resource-Policy": "cross-origin",
    }


@router.api_route(
    "/public/{credential_id}", methods=["GET", "HEAD", "OPTIONS"],
    include_in_schema=False, response_model=None,
)
async def public_credential(
    credential_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Response:
    """按凭证 ID 返回可对外公开的状态（无需登录）。"""
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=_public_headers())

    try:
        parsed = UUID(credential_id)
    except (ValueError, AttributeError, TypeError):
        return JSONResponse(
            status_code=404, content={"error": "credential_not_found"},
            headers=_public_headers(),
        )

    row = (
        await db.execute(select(Credential).where(Credential.id == parsed))
    ).scalar_one_or_none()
    if row is None:
        return JSONResponse(
            status_code=404, content={"error": "credential_not_found"},
            headers=_public_headers(),
        )

    now = datetime.now(timezone.utc)
    expires_at = row.expires_at
    if expires_at.tzinfo is None:  # SQLite 读回是 naive，按 UTC 解释
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    valid = row.status == "active" and expires_at > now
    claims = _issuer_jwt_claims(row.sd_jwt)
    body = {
        "valid": valid,
        "tier": row.tier,
        "status": "expired" if row.status == "active" and not valid else row.status,
        "issuer": claims.get("iss"),
        "issued_at": _expires_at({"exp": claims.get("iat")}),
        "expires_at": expires_at.isoformat(),
        "status_list": {
            "uri": settings.STATUS_LIST_URI,
            "index": row.status_index,
        },
    }
    if request.method == "HEAD":
        return Response(status_code=200, headers=_public_headers())
    return JSONResponse(status_code=200, content=body, headers=_public_headers())
