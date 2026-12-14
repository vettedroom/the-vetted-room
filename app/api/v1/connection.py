"""会员连接：请求-批准制，无公开消息入口。

红线（数据层强制）：status 只有 pending / approved / closed。
decline 直接写 closed，对外永远返回 closed，绝不出现 declined。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.session import get_current_user_id
from app.db.session import get_db
from app.models.connection import Connection
from app.models.credential import Credential
from app.models.message import Message
from app.models.user import User

router = APIRouter(prefix="/connection", tags=["connection"])


class ConnectionRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: UUID


class MessageCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=2000)


def _error(status_code: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": code})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _serialize(conn: Connection) -> dict[str, Any]:
    """对外序列化：status 原样输出（closed 就是 closed），不泄漏拒绝语义。"""
    return {
        "id": str(conn.id),
        "requester_id": str(conn.requester_id),
        "target_id": str(conn.target_id),
        "status": conn.status,
        "created_at": _iso(conn.created_at),
        "resolved_at": _iso(conn.resolved_at),
    }


def _serialize_message(msg: Message, tier: str | None = None) -> dict[str, Any]:
    return {
        "id": str(msg.id),
        "connection_id": str(msg.connection_id),
        "sender_id": str(msg.sender_id),
        "content": msg.content,
        "created_at": _iso(msg.created_at),
        # 发送者的展示层级，供私信头像挂盾徽。只给 tier，不含任何资产/邮箱字段。
        "tier": tier,
    }


async def _tiers_for_senders(
    db: AsyncSession, sender_ids: set[UUID]
) -> dict[str, str | None]:
    """批量取每位发送者「最新一张未过期凭证」的 tier，避免逐条 N+1。

    与 members.py / me.py 完全同一口径：tier 实时取凭证，不冗余到 users。
    """
    if not sender_ids:
        return {}
    latest = (
        select(
            Credential.user_id.label("uid"),
            func.max(Credential.created_at).label("ts"),
        )
        .where(
            Credential.user_id.in_(sender_ids),
            Credential.expires_at > datetime.now(timezone.utc),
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


async def _participant_connection(
    db: AsyncSession, connection_id: UUID, user_id: UUID
) -> Connection | None:
    """连接存在且当前用户是当事方时返回连接，否则 None（统一 404，不泄漏存在性）。"""
    conn = (
        await db.execute(select(Connection).where(Connection.id == connection_id))
    ).scalar_one_or_none()
    if conn is None or user_id not in (conn.requester_id, conn.target_id):
        return None
    return conn


@router.post("/request")
async def create_connection_request(
    request: Request,
    db: AsyncSession = Depends(get_db),
    requester_id: UUID = Depends(get_current_user_id),
) -> Response:
    """发起连接请求；同一对用户不允许并存多个 pending。"""
    try:
        payload = ConnectionRequestCreate.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    if payload.target_id == requester_id:
        return _error(400, "cannot_request_self")

    # 关键：SELECT 必须和写入放在同一个 db.begin() 内。
    # 否则前置查询会开启隐式事务，随后的 db.begin() 抛
    # "A transaction is already begun on this Session"（真实 HTTP 路径可复现）。
    async with db.begin():
        target_exists = (
            await db.execute(select(User.id).where(User.id == payload.target_id))
        ).scalar_one_or_none()
        if target_exists is None:
            return _error(404, "member_not_found")

        pending_id = (
            await db.execute(
                select(Connection.id).where(
                    Connection.requester_id == requester_id,
                    Connection.target_id == payload.target_id,
                    Connection.status == "pending",
                )
            )
        ).scalar_one_or_none()
        if pending_id is not None:
            return _error(409, "request_already_pending")

        conn = Connection(
            id=uuid4(),
            requester_id=requester_id,
            target_id=payload.target_id,
            status="pending",
            created_at=datetime.now(timezone.utc),
        )
        db.add(conn)

    return JSONResponse(status_code=201, content=_serialize(conn))


@router.get("/requests")
async def list_connection_requests(
    direction: Literal["incoming", "outgoing", "active"] = "incoming",
    db: AsyncSession = Depends(get_db),
    user_id: UUID = Depends(get_current_user_id),
) -> dict[str, Any]:
    """待处理（incoming）/ 我发起的（outgoing，含 closed）/ 已建立的（active）。"""
    stmt = select(Connection)
    if direction == "incoming":
        stmt = stmt.where(
            Connection.target_id == user_id, Connection.status == "pending"
        )
    elif direction == "outgoing":
        stmt = stmt.where(Connection.requester_id == user_id)
    else:
        # active：双方任意一方，且状态 approved（私信入口）
        stmt = stmt.where(
            or_(
                Connection.requester_id == user_id,
                Connection.target_id == user_id,
            ),
            Connection.status == "approved",
        )
    stmt = stmt.order_by(Connection.created_at.desc())

    rows = (await db.execute(stmt)).scalars().all()
    return {"requests": [_serialize(row) for row in rows]}


@router.get("/requests/{request_id}")
async def get_connection_request(
    request_id: UUID,
    db: AsyncSession = Depends(get_db),
    user_id: UUID = Depends(get_current_user_id),
) -> Response:
    """查询单条请求状态；仅当事双方可见，非当事方一律 404（不暴露存在性）。"""
    conn = (
        await db.execute(select(Connection).where(Connection.id == request_id))
    ).scalar_one_or_none()
    if conn is None or user_id not in (conn.requester_id, conn.target_id):
        return _error(404, "request_not_found")
    return JSONResponse(status_code=200, content=_serialize(conn))


async def _resolve(
    db: AsyncSession, request_id: UUID, actor_id: UUID, new_status: str
) -> Response:
    """approve / decline 共用：只有 target 能处理，且只能处理 pending。"""
    # 与 create_connection_request 同理：查询必须进入同一事务，
    # 避免前置 SELECT 的隐式事务与 db.begin() 冲突。
    async with db.begin():
        conn = (
            await db.execute(select(Connection).where(Connection.id == request_id))
        ).scalar_one_or_none()
        if conn is None or conn.target_id != actor_id:
            return _error(404, "request_not_found")
        if conn.status != "pending":
            return _error(409, "request_not_pending")

        conn.status = new_status
        # 用 Python 时间而非 SQL 函数：无需 refresh 即可安全序列化
        conn.resolved_at = datetime.now(timezone.utc)

    return JSONResponse(status_code=200, content=_serialize(conn))


@router.post("/requests/{request_id}/approve")
async def approve_connection_request(
    request_id: UUID,
    db: AsyncSession = Depends(get_db),
    user_id: UUID = Depends(get_current_user_id),
) -> Response:
    return await _resolve(db, request_id, user_id, "approved")


@router.post("/requests/{request_id}/decline")
async def decline_connection_request(
    request_id: UUID,
    db: AsyncSession = Depends(get_db),
    user_id: UUID = Depends(get_current_user_id),
) -> Response:
    """拒绝：库内写 closed，响应也只返回 closed（红线）。"""
    return await _resolve(db, request_id, user_id, "closed")


@router.post("/{connection_id}/messages")
async def post_message(
    connection_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user_id: UUID = Depends(get_current_user_id),
) -> Response:
    """在已建立的连接内发送私信；非参与方或未建立连接一律 404。"""
    try:
        payload = MessageCreate.model_validate(await request.json())
    except (ValidationError, ValueError, UnicodeDecodeError):
        return _error(400, "invalid_payload")

    content = payload.content.strip()
    if not content:
        return _error(400, "invalid_payload")

    async with db.begin():
        conn = await _participant_connection(db, connection_id, user_id)
        if conn is None or conn.status != "approved":
            return _error(404, "connection_not_open")
        msg = Message(
            id=uuid4(),
            connection_id=connection_id,
            sender_id=user_id,
            content=content,
            created_at=datetime.now(timezone.utc),
        )
        db.add(msg)
        # 发出响应前在事务内取本人当前有效 tier（与私信列表口径一致）
        me_latest = (
            await db.execute(
                select(Credential.tier)
                .where(
                    Credential.user_id == user_id,
                    Credential.expires_at > datetime.now(timezone.utc),
                )
                .order_by(Credential.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

    return JSONResponse(status_code=201, content=_serialize_message(msg, me_latest))


@router.get("/{connection_id}/messages")
async def list_messages(
    connection_id: UUID,
    limit: int = Query(default=200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user_id: UUID = Depends(get_current_user_id),
) -> dict[str, Any]:
    """拉取私信（按时间正序，最多 limit 条）。

    仅当事方可读；approved 可收发，closed 保留历史只读；pending 与
    非参与方一律 404（不泄漏连接存在性）。
    """
    conn = await _participant_connection(db, connection_id, user_id)
    if conn is None or conn.status == "pending":
        return _error(404, "connection_not_open")
    rows = (
        await db.execute(
            select(Message)
            .where(Message.connection_id == connection_id)
            .order_by(Message.created_at.asc())
            .limit(limit)
        )
    ).scalars().all()
    sender_ids = {row.sender_id for row in rows}
    tiers = await _tiers_for_senders(db, sender_ids)
    return {
        "messages": [
            _serialize_message(row, tiers.get(str(row.sender_id))) for row in rows
        ]
    }


__all__ = ["router"]
