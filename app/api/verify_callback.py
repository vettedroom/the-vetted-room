"""zkTLS 验证回调（安全关键文件）。

隐私纪律：禁止全量 payload 日志 / 落库 / 回显；
只有 session_id / tier_conclusion / proof_hash 三个字段落库。

两种模式：
- PRIMUS_ENABLED=false（默认）：Mock 离线演示，沿用三字段契约；
- PRIMUS_ENABLED=true：新增 nonce + attestation 两个字段，仅在内存中验签，
  tier 固定由服务端判定 A8，proof_hash 由 keccak256(attestation) 派生。

验证通过后立即用用户的 holder 公钥签发 SD-JWT VC，写入 credentials 表。
签发在同一事务内完成，失败则整体回滚（不产生"已通过但无凭证"的不一致状态）。
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.crypto.credential_issuer import issue_tier_credential
from app.crypto.primus_binding import expected_addition, nonce_key
from app.crypto.issuer_context import get_issuer_context
from app.crypto.primus_verifier import verify_attestation
from app.crypto.status_list import (
    allocate_status_index_persisted,
    build_status_reference,
)
from app.db.redis_client import get_redis
from app.db.session import get_db
from app.models import Credential, User, VerificationSession

router = APIRouter(prefix="/verify")
logger = logging.getLogger("vettedroom.verify")


class CallbackPayload(BaseModel):
    """回调请求体：严格拒绝任何额外字段，从框架层切断注入。

    Mock 模式：session_id + tier_conclusion [+ proof_hash]
    Primus 模式：session_id + nonce + attestation（tier 由服务端判定）
    attestation 只在内存中验签，绝不落库 / 记日志 / 回显。
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    session_id: UUID
    tier_conclusion: Literal["A8", "A9"] | None = None
    proof_hash: str | None = Field(default=None, min_length=1, max_length=256)
    nonce: str | None = Field(default=None, min_length=8, max_length=128)
    attestation: dict[str, Any] | None = None


class _SessionNotFound(Exception):
    pass


class _HolderKeyMissing(Exception):
    pass


class _PrimusRejected(Exception):
    def __init__(self, code: str) -> None:
        self.code = code


def _error(status_code: int, code: str) -> JSONResponse:
    """构造不包含请求体回显的错误响应。"""
    return JSONResponse(status_code=status_code, content={"error": code})


@router.post("/callback")
async def verify_callback(
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Any = Depends(get_redis),
) -> Response:
    """校验三个允许字段，更新验证会话并签发层级凭证；不记录、不回显原始 payload。"""
    try:
        raw_body = await request.json()
        payload = CallbackPayload.model_validate(raw_body)
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    credential_id = uuid4()
    try:
        async with db.begin():
            result = await db.execute(
                select(VerificationSession).where(
                    VerificationSession.id == payload.session_id
                )
            )
            session = result.scalar_one_or_none()
            if session is None:
                raise _SessionNotFound

            user = (
                await db.execute(select(User).where(User.id == session.user_id))
            ).scalar_one_or_none()
            if user is None or not user.holder_public_jwk:
                raise _HolderKeyMissing

            if settings.PRIMUS_ENABLED:
                # 真实链路：先原子消费 nonce，再本地恢复节点签名地址 + 业务阈值判定。
                # attestation 只存在于本次请求内存，不写库、不打印。
                if payload.attestation is None or payload.nonce is None:
                    raise _PrimusRejected("invalid_payload")
                if session.data_source != "zktls_primus":
                    raise _PrimusRejected("primus_session_mismatch")
                if session.result != "pending":
                    raise _PrimusRejected("session_already_processed")

                raw_nonce = await redis.getdel(nonce_key(payload.nonce))
                if raw_nonce is None:
                    raise _PrimusRejected("primus_nonce_invalid")
                if isinstance(raw_nonce, bytes):
                    raw_nonce = raw_nonce.decode("utf-8")
                try:
                    claim = json.loads(raw_nonce)
                except (json.JSONDecodeError, TypeError):
                    raise _PrimusRejected("primus_nonce_invalid")
                if (
                    str(claim.get("user_id")) != str(session.user_id)
                    or str(claim.get("session_id")) != str(session.id)
                ):
                    raise _PrimusRejected("primus_session_mismatch")

                verification = verify_attestation(
                    payload.attestation,
                    expected_addition=expected_addition(
                        session.id, session.user_id, payload.nonce
                    ),
                )
                if not verification.ok:
                    raise _PrimusRejected(verification.reason)
                tier = verification.tier or "A8"
                proof_hash = verification.proof_hash
            else:
                # Mock 模式（离线演示开关）：沿用原三字段契约。
                if payload.tier_conclusion is None:
                    raise _PrimusRejected("invalid_payload")
                tier = payload.tier_conclusion
                proof_hash = payload.proof_hash

            session.target_tier = tier
            session.result = "passed"
            session.concluded_at = func.now()
            if proof_hash is not None:
                session.proof_hash = proof_hash

            # 签发：holder 公钥来自 Passkey 注册时生成的应用侧 ES256 密钥对。
            # 状态索引在 credential_status 表里原子取号（同事务提交），
            # 重启后由 hydrate_status_list 还原，不会重复发放。
            signing_key, issuer_did = get_issuer_context()
            index = await allocate_status_index_persisted(db, str(credential_id))
            sd_jwt = issue_tier_credential(
                tier=tier,
                holder_jwk=json.loads(user.holder_public_jwk),
                signing_key=signing_key,
                status_reference=build_status_reference(index),
                issuer=issuer_did,
                expires_in_s=settings.CREDENTIAL_EXPIRES_IN_S,
            )
            expires_at = datetime.fromtimestamp(
                _exp_from_sd_jwt(sd_jwt), tz=timezone.utc
            )
            db.add(
                Credential(
                    id=credential_id,
                    user_id=session.user_id,
                    session_id=session.id,
                    tier=tier,
                    sd_jwt=sd_jwt,
                    status_index=index,
                    expires_at=expires_at,
                    status="active",
                )
            )
    except _SessionNotFound:
        return _error(404, "session_not_found")
    except _HolderKeyMissing:
        return _error(422, "holder_key_not_configured")
    except _PrimusRejected as exc:
        status_code = 400 if exc.code not in ("primus_session_mismatch",) else 403
        return _error(status_code, exc.code)
    except Exception:  # noqa: BLE001 - 签发失败整体回滚，不回显内部错误
        # 只记录异常栈，绝不记录请求体 / attestation / 资产明细。
        logger.exception("verify callback failed")
        return _error(500, "credential_issuance_failed")

    return JSONResponse(
        status_code=200,
        content={"status": "success", "credential_id": str(credential_id)},
    )


def _exp_from_sd_jwt(sd_jwt: str) -> int:
    """从 SD-JWT 紧凑串的 issuer-jwt payload 读取 exp（不验签，仅取元信息）。"""
    import base64

    issuer_jwt = sd_jwt.split("~", 1)[0]
    payload_seg = issuer_jwt.split(".")[1]
    padded = payload_seg + "=" * (-len(payload_seg) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))
    exp = claims.get("exp")
    if not isinstance(exp, int):
        raise ValueError("sd_jwt missing exp")
    return exp


__all__ = ["CallbackPayload", "router", "verify_callback"]
