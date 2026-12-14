"""演示用 Mock 接口：为当前登录用户直接签发一张 A8 层级凭证。

仅用于手机端体验「验签闭环」的临时测试入口，不模拟 zkTLS 验证过程：
- 仍需 Bearer session（证明是已注册用户）；
- holder 公钥取自 users.holder_public_jwk，与真实回调链路完全一致；
- 每张凭证都走真实的 openvc 签发 + 状态列表分配，写入 credentials 表；
- 不接收、不存储任何资产数据，zkme_account 用固定占位串。

生产环境对外提供服务前应删除本文件并从 v1 路由取消挂载。

诊断版改动（临时）：
- except 块用 traceback.print_exc() + logger.exception() 把真实堆栈写进
  systemd journal（journalctl -u vettedroom），不再吞掉异常；
- 500 响应体带 error_type / detail，方便直接从浏览器/手机看到根因；
- 修复「get_issuer_context 的 lru_cache 已缓存、但进程内状态列表被清空」
  导致 allocate_status_index 抛 StatusListError 的一致性问题。
"""

from __future__ import annotations

import json
import logging
import traceback
from datetime import datetime, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse, Response
from openvc.status import StatusListError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import get_current_user_id
from app.core.config import (
    mock_channel_enabled,
    mock_force_allowed,
    plain_mock_issue_allowed,
    settings,
)
from app.crypto.credential_issuer import issue_tier_credential
from app.crypto.issuer_context import get_issuer_context
from app.crypto.status_list import (
    allocate_status_index_persisted,
    build_status_reference,
)
from app.db.session import get_db
from app.models import Credential, User, VerificationSession

router = APIRouter(prefix="/demo", tags=["demo"])
logger = logging.getLogger("vettedroom.demo")

# 固定占位串：不是任何真实账户，也不含资产信息。
_MOCK_ACCOUNT = "MOCK_DEMO_NO_ASSET_DATA"


def _exp_from_sd_jwt(sd_jwt: str) -> int:
    """从 SD-JWT 的 issuer-jwt payload 读取 exp（仅取元信息，不验签）。"""
    import base64

    issuer_jwt = sd_jwt.split("~", 1)[0]
    payload_seg = issuer_jwt.split(".")[1]
    padded = payload_seg + "=" * (-len(payload_seg) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))
    exp = claims.get("exp")
    if not isinstance(exp, int):
        raise ValueError("sd_jwt missing exp")
    return exp


async def _allocate_with_self_heal(
    db: AsyncSession, credential_id: str
) -> tuple[object, str, int]:
    """取得 (signing_key, issuer_did, status_index)，必要时自愈状态列表。

    get_issuer_context 是 @lru_cache(maxsize=1)：首次调用会 configure_status_list
    初始化状态位图骨架。正常情况下首次调用一定完成初始化。
    但若缓存命中、而 _STATE 已被清空（例如同进程其他路径调用了
    reset_status_list），取号会抛 "status list is not configured"。
    此时清掉 lru_cache 强制重新初始化一次——configure_status_list 现在是非
    破坏性的，不会抹掉已还原的位图与撤销记录。

    取号走 allocate_status_index_persisted：索引写进 credential_status 表，
    与凭证行同事务提交，重启后由 hydrate_status_list 还原，不会重复发放。
    """
    signing_key, issuer_did = get_issuer_context()
    try:
        index = await allocate_status_index_persisted(db, credential_id)
    except StatusListError as exc:
        if "not configured" not in str(exc).lower():
            raise
        logger.warning("status list lost while issuer cache hit; rebuilding: %s", exc)
        get_issuer_context.cache_clear()
        signing_key, issuer_did = get_issuer_context()
        index = await allocate_status_index_persisted(db, credential_id)
    return signing_key, issuer_did, index


def _mock_available() -> bool:
    """Mock 演示通道是否可用（生产环境强制 false）。"""
    return mock_channel_enabled()


@router.get("/status")
async def demo_status() -> Response:
    """公开的能力探测：前端据此显示/隐藏演示按钮。

    不含任何敏感信息，仅暴露两个布尔开关，便于「一键关闭演示通道」后
    前端立即跟着收口（而不是点了按钮才收到 404）。
    """
    return JSONResponse(
        status_code=200,
        content={
            "available": _mock_available(),
            "mock_enabled": plain_mock_issue_allowed(),
            "force_allowed": mock_force_allowed(),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.post("/issue-a8")
async def demo_issue_a8(
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
    force: bool = False,
) -> Response:
    """为当前用户签发一张 A8 SD-JWT，返回给前端自动填入验签表单。

    响应包含 audience（= WEBAUTHN_AUDIENCE），供浏览器端构造 KB-JWT 使用，
    避免前端硬编码域名与后端配置不一致。

    - 所有路径都先过 app.core.config.is_production()：ENVIRONMENT=production
      或支付密钥为 creem_live_ 时，一律 404，无论开关怎么填。
    - 普通请求仍需 ENABLE_MOCK_DEMO=true；force=1 仍需 ALLOW_MOCK=true。
    - 危险：force=1 会跳过全部 zkTLS 资产验证，任何已登录用户都能拿到 A8。
    """
    allowed = mock_force_allowed() if force else plain_mock_issue_allowed()
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Not Found"
        )

    credential_id = uuid4()
    try:
        async with db.begin():
            user = (
                await db.execute(select(User).where(User.id == user_id))
            ).scalar_one_or_none()
            if user is None or not user.holder_public_jwk:
                return JSONResponse(
                    status_code=422, content={"error": "holder_key_not_configured"}
                )

            # 每次演示新建一条验证会话：credentials.session_id 为唯一外键。
            # 关键：必须先把 session 行 flush 进库，再插入 credential，
            # 否则同一事务里两个对象一起 flush 时，credentials 可能先于
            # verification_sessions 插入，触发 FOREIGN KEY constraint failed。
            # （本地真实复现：外键 ON 时 sessions=0、credentials 插入即失败。）
            session_id = uuid4()
            db.add(
                VerificationSession(
                    id=session_id,
                    user_id=user_id,
                    target_tier="A8",
                    data_source="zktls_zkme",
                    zkme_account=_MOCK_ACCOUNT,  # 占位，不含资产信息
                    result="passed",
                    proof_hash="mock-demo-" + uuid4().hex,
                    concluded_at=datetime.now(timezone.utc),
                )
            )
            await db.flush()  # 先持久化 verification_sessions，满足 credentials 外键

            signing_key, issuer_did, index = await _allocate_with_self_heal(
                db, str(credential_id)
            )
            sd_jwt = issue_tier_credential(
                tier="A8",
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
                    user_id=user_id,
                    session_id=session_id,
                    tier="A8",
                    sd_jwt=sd_jwt,
                    status_index=index,
                    expires_at=expires_at,
                    status="active",
                )
            )
    except Exception as exc:  # noqa: BLE001 - 诊断版：完整打印真实堆栈
        logger.exception("demo issue-a8 failed")
        traceback.print_exc()
        return JSONResponse(
            status_code=500,
            content={
                "error": "credential_issuance_failed",
                "error_type": type(exc).__name__,
                "detail": str(exc),
            },
        )

    return JSONResponse(
        status_code=200,
        content={
            "sd_jwt": sd_jwt,
            "credential_id": str(credential_id),
            "tier": "A8",
            "audience": settings.WEBAUTHN_AUDIENCE,
            "expires_at": expires_at.isoformat(),
        },
    )


__all__ = ["router", "demo_issue_a8"]
