"""Admin 运营后台 API。

独立鉴权：只认 .env 中的 ADMIN_TOKEN（Bearer），不复用会员 Session，
也不依赖 User.role —— 当前数据模型没有角色字段，避免引入隐式提权路径。

隐私纪律：
- 会员列表只返回脱敏邮箱、ID、tier、公钥指纹；
- 私信审计默认关闭，需 ADMIN_AUDIT_ENABLED=true；
- 连接拒绝仍写 closed，对外不出现 declined。
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse, Response
from openvc.status.bitstring import StatusListError
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.me import holder_fingerprint
from app.core.config import is_production, mock_channel_enabled, settings
from app.invite_codes import unique_codes
from app.db.redis_client import get_redis_client
from app.db.session import get_db
from app.models.connection import Connection
from app.models.credential import Credential
from app.models.invite_code import InviteCode
from app.models.message import Message
from app.models.payment import PaymentOrder
from app.models.status_list import CredentialStatus
from app.models.user import User
from app.models.verification_session import VerificationSession

router = APIRouter(prefix="/admin", tags=["admin"])

logger = logging.getLogger("vettedroom.admin")

ADMIN_INVITER_ID = uuid.uuid5(uuid.NAMESPACE_URL, "https://thevettedroom.com/admin")


class AdminAuthError(Exception):
    """后台鉴权/配置错误，由 main.py 的异常处理器统一转成 {"error": code}。"""

    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


class GenerateInvitesRequest(BaseModel):
    """生成邀请码。默认一码一人（max_uses=1），与 invite_codes 表默认值一致。"""

    model_config = ConfigDict(extra="forbid")

    count: int = Field(default=10, ge=1, le=100)
    max_uses: int = Field(default=1, ge=1, le=1000)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    # 可选：标记具体邀请人（线下活动 / 种子数据）；缺省为 Admin 自身 ID。
    inviter_id: uuid.UUID | None = Field(default=None)


def _error(status_code: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": code})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _configured_admin_token() -> str | None:
    token = (settings.ADMIN_TOKEN or "").strip()
    return token or None


def _token_fingerprint(value: str | None) -> str:
    """Token 脱敏指纹：只用于排障比对，绝不回显明文。空值返回 "<unset>"。"""
    if not value:
        return "<unset>"
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


async def require_admin(authorization: str | None = Header(default=None)) -> None:
    """后台统一鉴权：常量时间比较，缺失/错误/未配置分别返回不同错误码。"""
    configured = _configured_admin_token()
    if not configured:
        logger.warning("admin auth: ADMIN_TOKEN not configured")
        raise AdminAuthError(503, "admin_not_configured")
    if not authorization:
        raise AdminAuthError(401, "admin_unauthorized")

    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise AdminAuthError(401, "admin_unauthorized")

    presented = parts[1].strip()
    if not presented or not hmac.compare_digest(presented, configured):
        # 脱敏诊断：只记录服务端已配置 token 的指纹/长度与收到 token 的长度，
        # 不写明文。现场可据此判断「服务端读到的值」与「手里的值」是否同一个。
        # 注意：日志信息不影响鉴权判定，401 响应体仍只含 error code。
        logger.warning(
            "admin auth: token mismatch (configured_fp=%s configured_len=%d "
            "presented_len=%d) - check ADMIN_TOKEN source (.env vs systemd override)",
            _token_fingerprint(configured),
            len(configured),
            len(presented),
        )
        raise AdminAuthError(401, "admin_unauthorized")


def _normalize_datetime(value: datetime | None) -> datetime | None:
    """SQLite 可能返回 naive datetime，统一补 UTC 后再比较。"""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _invite_status(invite: InviteCode, now: datetime) -> str:
    """状态优先级：停用 > 过期 > 耗尽 > 可用。"""
    if not invite.is_active:
        return "inactive"
    expires_at = _normalize_datetime(invite.expires_at)
    if expires_at is not None and expires_at <= now:
        return "expired"
    if invite.used_count >= invite.max_uses:
        return "exhausted"
    return "active"


def _serialize_invite(invite: InviteCode, now: datetime) -> dict[str, Any]:
    return {
        "id": str(invite.id),
        "code": invite.code,
        "used_count": invite.used_count,
        "max_uses": invite.max_uses,
        "is_active": bool(invite.is_active),
        "expires_at": _iso(_normalize_datetime(invite.expires_at)),
        "created_at": _iso(_normalize_datetime(invite.created_at)),
        "status": _invite_status(invite, now),
    }


def _invite_stats(items: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(item["status"] for item in items)
    return {
        "total": len(items),
        "active": counts.get("active", 0),
        "exhausted": counts.get("exhausted", 0),
        "expired": counts.get("expired", 0),
        "inactive": counts.get("inactive", 0),
        "total_uses": sum(item["used_count"] for item in items),
        "remaining_uses": sum(
            max(0, item["max_uses"] - item["used_count"])
            for item in items
            if item["status"] == "active"
        ),
    }


def _mask_email(email: str) -> str:
    """只保留本地部分前 1~3 位，域名完全隐藏。"""
    local = email.partition("@")[0]
    prefix = local[:3] if len(local) >= 3 else (local[:1] if local else "*")
    return f"{prefix}***@***"


async def _tiers_for_users(
    db: AsyncSession, user_ids: set[uuid.UUID], now: datetime
) -> dict[str, str | None]:
    """批量取每位用户最新一张未过期且 active 的凭证 tier，避免 N+1。"""
    if not user_ids:
        return {}
    latest = (
        select(
            Credential.user_id.label("uid"),
            func.max(Credential.created_at).label("ts"),
        )
        .where(
            Credential.user_id.in_(user_ids),
            Credential.expires_at > now,
            Credential.status == "active",
        )
        .group_by(Credential.user_id)
        .subquery()
    )
    stmt = select(Credential.user_id, Credential.tier).join(
        latest,
        and_(
            Credential.user_id == latest.c.uid,
            Credential.created_at == latest.c.ts,
        ),
    )
    rows = (await db.execute(stmt)).all()
    return {str(row[0]): row[1] for row in rows}


async def _member_briefs(
    db: AsyncSession, user_ids: set[uuid.UUID], now: datetime
) -> dict[str, dict[str, Any]]:
    if not user_ids:
        return {}
    users = (
        await db.execute(select(User).where(User.id.in_(user_ids)))
    ).scalars().all()
    tiers = await _tiers_for_users(db, set(user_ids), now)
    return {
        str(user.id): {
            "id": str(user.id),
            "email_masked": _mask_email(user.email),
            "tier": tiers.get(str(user.id)),
            "public_key_fingerprint": holder_fingerprint(user.holder_public_jwk),
        }
        for user in users
    }


def _serialize_connection(conn: Connection) -> dict[str, Any]:
    return {
        "id": str(conn.id),
        "requester_id": str(conn.requester_id),
        "target_id": str(conn.target_id),
        "status": conn.status,
        "created_at": _iso(_normalize_datetime(conn.created_at)),
        "resolved_at": _iso(_normalize_datetime(conn.resolved_at)),
    }


class SetGenesisNodeRequest(BaseModel):
    """显式授予/撤销 Genesis Trust Node 标识；不接受任何自提升字段。"""

    model_config = ConfigDict(extra="forbid")

    is_genesis_node: bool


@router.post("/users/{user_id}/genesis-node")
async def set_genesis_node(
    user_id: uuid.UUID,
    payload: SetGenesisNodeRequest,
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """运营侧唯一的节点授予入口。前端传入的 is_genesis_node 一律无效。"""
    user = (
        await db.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    if user is None:
        return _error(404, "user_not_found")
    user.is_genesis_node = bool(payload.is_genesis_node)
    await db.commit()
    return JSONResponse(
        status_code=200,
        content={
            "user_id": str(user_id),
            "is_genesis_node": bool(payload.is_genesis_node),
        },
    )


@router.get("/session")
async def admin_session(_: None = Depends(require_admin)) -> dict[str, Any]:
    return {
        "ok": True,
        "scope": ["invites", "members", "connections", "metrics", "nodes"],
        "audit_enabled": bool(settings.ADMIN_AUDIT_ENABLED),
    }


@router.get("/metrics")
async def admin_metrics(
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Aggregate growth / revenue / tier numbers for the investor-facing console.

    Aggregate counts only: no emails, no fingerprints, no amounts, no per-user
    rows. Tier counts come from the latest active, unexpired credential per
    user -- the same rule as the member directory -- so "A8 / A9" means current
    verified holders, not lifetime issuances.
    """
    now = datetime.now(timezone.utc)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    total_users = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    today_users = (
        await db.execute(
            select(func.count()).select_from(User).where(User.created_at >= day_start)
        )
    ).scalar_one()

    # Paid = distinct users with at least one paid order. Refunded orders are a
    # different status and never count as currently paid.
    paid_users = (
        await db.execute(
            select(func.count(func.distinct(PaymentOrder.user_id))).where(
                PaymentOrder.status == "paid",
                PaymentOrder.user_id.is_not(None),
            )
        )
    ).scalar_one()
    paid_orders = (
        await db.execute(
            select(func.count()).select_from(PaymentOrder).where(PaymentOrder.status == "paid")
        )
    ).scalar_one()

    latest = (
        select(
            Credential.user_id.label("uid"),
            func.max(Credential.created_at).label("ts"),
        )
        .where(
            Credential.expires_at > now,
            Credential.status == "active",
        )
        .group_by(Credential.user_id)
        .subquery()
    )
    tier_rows = (
        await db.execute(
            select(Credential.tier).join(
                latest,
                and_(
                    Credential.user_id == latest.c.uid,
                    Credential.created_at == latest.c.ts,
                ),
            )
        )
    ).scalars().all()
    tier_counts = Counter(str(tier) for tier in tier_rows if tier)

    return {
        "generated_at": _iso(now),
        "registrations": {"total": int(total_users or 0), "today": int(today_users or 0)},
        "paid": {"users": int(paid_users or 0), "orders": int(paid_orders or 0)},
        "tiers": {
            "A8": tier_counts.get("A8", 0),
            "A9": tier_counts.get("A9", 0),
            "verified_total": sum(tier_counts.values()),
        },
    }


@router.get("/invites")
async def list_invites(
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(InviteCode).order_by(InviteCode.created_at.desc(), InviteCode.id)
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    items = [_serialize_invite(row, now) for row in rows]
    return {"items": items, "stats": _invite_stats(items)}


@router.post("/invites/generate")
async def generate_invites(
    request: Request,
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    try:
        payload = GenerateInvitesRequest.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    now = datetime.now(timezone.utc)
    inviter_id = payload.inviter_id or ADMIN_INVITER_ID
    expires_at = (
        now + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )

    # 唯一码生成 + 写入同事务；并发冲突时最多重试 3 次。
    created: list[InviteCode] = []
    for attempt in range(3):
        try:
            async with db.begin():
                codes = await unique_codes(db, payload.count)
                created = [
                    InviteCode(
                        id=uuid.uuid4(),
                        code=code,
                        inviter_id=inviter_id,
                        max_uses=payload.max_uses,
                        used_count=0,
                        is_active=True,
                        expires_at=expires_at,
                        created_at=now,
                    )
                    for code in codes
                ]
                db.add_all(created)
            break
        except IntegrityError:
            if attempt == 2:
                return _error(409, "invite_code_collision")

    items = [_serialize_invite(row, now) for row in created]
    return JSONResponse(
        status_code=201,
        content={
            "created": len(items),
            "codes": [row.code for row in created],
            "items": items,
            "inviter_id": str(inviter_id),
            "defaults": {"max_uses": payload.max_uses, "used_count": 0, "is_active": True},
        },
    )


@router.get("/members")
async def list_members(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    q: str | None = Query(default=None, max_length=100),
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """会员列表：脱敏、无私钥、无凭证原文。q 只匹配邮箱，避免暴露指纹可枚举。"""
    keyword = q.strip() if q else ""
    stmt = select(User)
    count_stmt = select(func.count()).select_from(User)
    if keyword:
        pattern = f"%{keyword}%"
        stmt = stmt.where(User.email.ilike(pattern))
        count_stmt = count_stmt.where(User.email.ilike(pattern))

    total = (await db.execute(count_stmt)).scalar_one()
    rows = (
        await db.execute(
            stmt.order_by(User.created_at.desc(), User.id).limit(limit).offset(offset)
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    tiers = await _tiers_for_users(db, {row.id for row in rows}, now)

    return {
        "total": total,
        "items": [
            {
                "id": str(row.id),
                "email_masked": _mask_email(row.email),
                "tier": tiers.get(str(row.id)),
                "public_key_fingerprint": holder_fingerprint(row.holder_public_jwk),
                "created_at": _iso(_normalize_datetime(row.created_at)),
            }
            for row in rows
        ],
    }


@router.get("/members/{user_id}/messages")
async def audit_member_messages(
    user_id: uuid.UUID,
    limit: int = Query(default=200, ge=1, le=500),
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """私信审计：默认关闭；开启后按连接维度读取该会员收发的所有消息。"""
    if not settings.ADMIN_AUDIT_ENABLED:
        return _error(403, "audit_disabled")

    exists = (
        await db.execute(select(User.id).where(User.id == user_id))
    ).scalar_one_or_none()
    if exists is None:
        return _error(404, "member_not_found")

    rows = (
        await db.execute(
            select(Message, Connection)
            .join(Connection, Connection.id == Message.connection_id)
            .where(
                or_(
                    Connection.requester_id == user_id,
                    Connection.target_id == user_id,
                )
            )
            .order_by(Message.created_at.desc())
            .limit(limit)
        )
    ).all()

    now = datetime.now(timezone.utc)
    sender_ids = {message.sender_id for message, _ in rows}
    tiers = await _tiers_for_users(db, sender_ids, now)
    items = []
    for message, conn in rows:
        outgoing = message.sender_id == user_id
        counterparty_id = (
            conn.target_id if message.sender_id == conn.requester_id else conn.requester_id
        )
        items.append(
            {
                "id": str(message.id),
                "connection_id": str(conn.id),
                "counterparty_id": str(counterparty_id),
                "direction": "out" if outgoing else "in",
                "content": message.content,
                "created_at": _iso(_normalize_datetime(message.created_at)),
                "tier": tiers.get(str(message.sender_id)),
            }
        )
    return JSONResponse(status_code=200, content={"items": items, "total": len(items)})


@router.get("/connections/pending")
async def list_pending_connections(
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(Connection)
            .where(Connection.status == "pending")
            .order_by(Connection.created_at.desc())
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    user_ids = {row.requester_id for row in rows} | {row.target_id for row in rows}
    briefs = await _member_briefs(db, user_ids, now)

    return {
        "total": len(rows),
        "items": [
            {
                "id": str(row.id),
                "status": row.status,
                "created_at": _iso(_normalize_datetime(row.created_at)),
                "requester": briefs.get(str(row.requester_id)),
                "target": briefs.get(str(row.target_id)),
            }
            for row in rows
        ],
    }


async def _resolve_connection(
    db: AsyncSession, connection_id: uuid.UUID, new_status: str
) -> Response:
    """管理员代 target 处理 pending；条件 UPDATE 兼容 SQLite / PostgreSQL。"""
    resolved_at = datetime.now(timezone.utc)
    async with db.begin():
        result = await db.execute(
            update(Connection)
            .where(Connection.id == connection_id, Connection.status == "pending")
            .values(status=new_status, resolved_at=resolved_at)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 0:
            exists = (
                await db.execute(
                    select(Connection.id).where(Connection.id == connection_id)
                )
            ).scalar_one_or_none()
            if exists is None:
                return _error(404, "connection_not_found")
            return _error(409, "connection_not_pending")

        conn = (
            await db.execute(select(Connection).where(Connection.id == connection_id))
        ).scalar_one()
    return JSONResponse(status_code=200, content=_serialize_connection(conn))


@router.post("/connections/{connection_id}/approve")
async def approve_connection(
    connection_id: uuid.UUID,
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    return await _resolve_connection(db, connection_id, "approved")


@router.post("/connections/{connection_id}/decline")
async def decline_connection(
    connection_id: uuid.UUID,
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """拒绝仍写 closed（红线），前端只把 closed 显示为「已拒绝」。"""
    return await _resolve_connection(db, connection_id, "closed")


# ---------------------------------------------------------------------------
# 凭证撤销
# ---------------------------------------------------------------------------
# 撤销是一次写两处：credential_status.state=1（状态列表那一位，第三方验签器据此
# 判定失效）与 credentials.status='revoked'（线下 Door Pass 的公开查询据此显示）。
# 两处同事务提交，避免出现「状态列表已失效但官网显示 Active」的分裂。


class RevokeRequest(BaseModel):
    """撤销请求体：reason 可选，只写日志，不落库（避免隐私与审计负担）。"""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str | None = Field(default=None, max_length=200)


@router.post("/credentials/{credential_id}/revoke")
async def revoke_credential_endpoint(
    credential_id: uuid.UUID,
    payload: RevokeRequest | None = None,
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """撤销一张凭证：状态列表置位 + 凭证行标记 revoked，立即对外生效。"""
    from app.crypto.status_list import revoke_credential

    try:
        async with db.begin():
            index = await revoke_credential(db, str(credential_id))
    except StatusListError:
        return _error(404, "credential_not_found")
    except Exception:  # noqa: BLE001 - 不向调用方暴露内部细节
        logger.exception("revoke credential failed")
        return _error(500, "revoke_failed")

    if payload is not None and payload.reason:
        # 只记「谁撤了/为什么」，不记凭证内容与会员身份。
        logger.info("credential revoked by admin | index=%s reason=%s", index, payload.reason)
    return JSONResponse(
        status_code=200,
        content={"status": "revoked", "status_index": index},
    )


# ---------------------------------------------------------------------------
# 运营自检：只暴露「有没有配置好」的布尔值，绝不回显密钥或连接串
# ---------------------------------------------------------------------------


@router.get("/health")
async def admin_health(_: None = Depends(require_admin)) -> dict[str, Any]:
    """给法务/运维核对商业基建是否就位。"""
    from app.payments.creem_client import (  # legacy
        is_creem_configured,
        webhook_secret_configured as creem_webhook_configured,
    )
    from app.payments.paddle_client import (
        is_paddle_configured,
        is_sandbox,
        webhook_secret as paddle_webhook_secret,
        webhook_secret_configured as paddle_webhook_configured,
        webhook_secret_source as paddle_webhook_secret_source,
    )
    from app.payments.stripe_client import is_stripe_configured

    # Only the last four characters are exposed (admin token required) so an
    # operator can compare the .env value with the masked secret shown in the
    # Paddle notification-destination screen. Never expose the full secret.
    configured_secret = paddle_webhook_secret()
    secret_suffix = "****" + configured_secret[-4:] if configured_secret else ""

    return {
        "ok": True,
        "paddle_configured": is_paddle_configured(),
        "paddle_webhook_configured": paddle_webhook_configured(),
        "paddle_webhook_secret_suffix": secret_suffix,
        # settings | dotenv | none: tells an operator why a secret that is
        # visible in .env may not have been picked up at process start.
        "paddle_webhook_secret_source": paddle_webhook_secret_source(),
        "paddle_environment": settings.PADDLE_ENVIRONMENT or "sandbox",
        "paddle_sandbox": is_sandbox(),
        "creem_configured": is_creem_configured(),  # legacy
        "creem_webhook_configured": creem_webhook_configured(),  # legacy
        "stripe_configured": is_stripe_configured(),  # legacy

        "environment": settings.ENVIRONMENT or "auto",
        "production_mode": is_production(),
        "mock_channel_enabled": mock_channel_enabled(),
        "mock_flags_set_in_production": bool(
            is_production()
            and (settings.ENABLE_MOCK_DEMO or settings.ALLOW_MOCK)
        ),
        "creem_grant_tier_enabled": bool(
            (settings.CREEM_GRANT_TIER_ON_PAYMENT or "").strip()
        ),
        "rate_limit_enabled": bool(settings.RATE_LIMIT_ENABLED),
        "alert_webhook_configured": bool((settings.ALERT_WEBHOOK_URL or "").strip()),
        "alert_email_configured": bool(
            (settings.ALERT_SMTP_HOST or "").strip()
            and (settings.ALERT_EMAIL_TO or "").strip()
        ),
        "data_erasure_enabled": bool(settings.DATA_ERASURE_ENABLED),
        "cookie_consent_version": settings.COOKIE_CONSENT_VERSION,
        "scope": ["invites", "members", "connections", "erasure", "billing"],
    }


# ---------------------------------------------------------------------------
# 用户数据彻底删除（GDPR Art.17 被遗忘权 / CCPA 删除权）
# ---------------------------------------------------------------------------
#
# 关键安全约束：**不能物理删除 credential_status 行**。
# 状态列表的位图是「按 status_index 取值」的，删掉那一行会让 hydrate 时
# 该位回落到 0（VALID）—— 一个已注销、已删除的用户，他手里的 SD-JWT VC
# 会重新变成有效，第三方验签器照样放行。所以做法是：
#   1. 先把对应位永久置成 INVALID（1），并同步内存位图 / 重签 token；
#   2. 再把 credential_id 换成不可关联的 erased:<uuid>（物理脱敏）；
#   3. 只删凭证原文与个人数据行，状态位本身留着当「墓碑」。
#
# 财务记录例外：支付流水有法定保存期（税务 / 反洗钱），默认不物理删除，
# 只把 user_id 置 NULL 断开与个人的关联。需要真删时把
# STRIPE_KEEP_FINANCIAL_RECORDS=false 打开（请先过法务）。


class EraseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    confirm: str = Field(default="", max_length=16)
    # reason 只进日志，不落库，避免把删除原因变成新的个人信息。
    reason: str | None = Field(default=None, max_length=200)


async def _purge_sessions(user_id: uuid.UUID) -> int:
    """尽力吊销该用户仍在有效期内的 Bearer session；失败不阻塞删除。"""
    removed = 0
    try:
        client = get_redis_client()
        if hasattr(client, "keys"):  # MemoryCache（本地/测试）
            keys = [k for k in client.keys() if k.startswith("sess:")]
        else:  # redis.asyncio
            keys = [k async for k in client.scan_iter(match="sess:*", count=500)]
        needle = str(user_id).encode("utf-8")
        for key in keys:
            raw = await client.get(key)
            if raw and needle in bytes(raw):
                removed += await client.delete(key)
    except Exception:  # noqa: BLE001 - 缓存抖动不能让「已删用户仍在线」
        logger.exception("session purge failed during erasure")
    return removed


@router.post("/users/{user_id}/erase")
async def erase_user(
    user_id: uuid.UUID,
    payload: EraseRequest | None = None,
    _: None = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """彻底删除用户个人数据；返回脱敏后的删除计数，不含邮箱/姓名。"""
    if not settings.DATA_ERASURE_ENABLED:
        return _error(403, "erasure_disabled")
    if settings.DATA_ERASURE_REQUIRE_CONFIRM and (
        payload is None or payload.confirm != "ERASE"
    ):
        return _error(400, "erasure_confirmation_required")

    try:
        async with db.begin():
            exists = (
                await db.execute(select(User.id).where(User.id == user_id))
            ).scalar_one_or_none()
            if exists is None:
                return _error(404, "member_not_found")

            credential_rows = (
                await db.execute(
                    select(Credential.id, Credential.status_index).where(
                        Credential.user_id == user_id
                    )
                )
            ).all()
            indices = [int(row[1]) for row in credential_rows]

            # 1) 永久作废状态位（内存位图 + 数据库 + token 重签一起做）
            invalidated = 0
            for index in indices:
                try:
                    from app.crypto.status_list import revoke_status_index_persisted

                    await revoke_status_index_persisted(db, index)
                    invalidated += 1
                except Exception:  # noqa: BLE001 - 降级：至少把库里的位钉死
                    logger.exception(
                        "in-memory revocation failed during erasure; writing DB tombstone"
                    )
                    await db.execute(
                        update(CredentialStatus)
                        .where(CredentialStatus.status_index == index)
                        .values(state=1)
                        .execution_options(synchronize_session=False)
                    )
                    invalidated += 1

            # 2) 墓碑脱敏：位保留、ID 不再关联任何自然人。
            # 必须逐行给不同的随机值——credential_id 有唯一约束，批量设同一个值会撞键。
            for index in indices:
                await db.execute(
                    update(CredentialStatus)
                    .where(CredentialStatus.status_index == index)
                    .values(
                        credential_id=f"erased:{uuid.uuid4()}"[:64],
                        state=1,
                    )
                    .execution_options(synchronize_session=False)
                )

            # 3) 按外键序删除：先子表后父表
            connection_ids = (
                await db.execute(
                    select(Connection.id).where(
                        or_(
                            Connection.requester_id == user_id,
                            Connection.target_id == user_id,
                        )
                    )
                )
            ).scalars().all()

            removed: dict[str, int] = {}
            if connection_ids:
                removed["messages"] = (
                    await db.execute(
                        delete(Message).where(
                            or_(
                                Message.sender_id == user_id,
                                Message.connection_id.in_(connection_ids),
                            )
                        )
                    )
                ).rowcount or 0
            else:
                removed["messages"] = (
                    await db.execute(
                        delete(Message).where(Message.sender_id == user_id)
                    )
                ).rowcount or 0

            removed["connections"] = (
                await db.execute(
                    delete(Connection).where(
                        or_(
                            Connection.requester_id == user_id,
                            Connection.target_id == user_id,
                        )
                    )
                )
            ).rowcount or 0
            removed["credentials"] = (
                await db.execute(delete(Credential).where(Credential.user_id == user_id))
            ).rowcount or 0
            removed["verification_sessions"] = (
                await db.execute(
                    delete(VerificationSession).where(
                        VerificationSession.user_id == user_id
                    )
                )
            ).rowcount or 0

            # 4) 财务记录：默认脱敏保留，不物理删除
            if settings.STRIPE_KEEP_FINANCIAL_RECORDS:
                retained = (
                    await db.execute(
                        update(PaymentOrder)
                        .where(PaymentOrder.user_id == user_id)
                        .values(user_id=None)
                        .execution_options(synchronize_session=False)
                    )
                ).rowcount or 0
            else:
                retained = 0
                await db.execute(
                    delete(PaymentOrder).where(PaymentOrder.user_id == user_id)
                )

            removed["users"] = (
                await db.execute(delete(User).where(User.id == user_id))
            ).rowcount or 0
    except Exception:  # noqa: BLE001 - 不向调用方暴露内部细节
        logger.exception("user erasure failed")
        return _error(500, "erasure_failed")

    session_count = await _purge_sessions(user_id)
    if payload is not None and payload.reason:
        logger.info("user erased by admin | reason=%s", payload.reason[:200])
    logger.info(
        "user erased | removed=%s invalidated=%s sessions=%s financial_retained=%s",
        removed, invalidated, session_count, retained,
    )
    return JSONResponse(
        status_code=200,
        content={
            "status": "erased",
            "user_id": str(user_id),
            "removed": removed,
            "status_indices_invalidated": invalidated,
            "sessions_revoked": session_count,
            "financial_records_retained": retained,
        },
    )


__all__ = [
    "router",
    "AdminAuthError",
    "require_admin",
    "holder_fingerprint",
    "erase_user",
]
