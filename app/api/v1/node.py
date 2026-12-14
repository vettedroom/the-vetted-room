"""Genesis Trust Node Portal API.

A Node is a member explicitly promoted by an operator
(``users.is_genesis_node = true``). The flag is NEVER accepted from a
registration or self-service payload. Nodes receive three privileged
capabilities:

1. generate their own invite codes (inviter_id is always the node itself);
2. list the invite codes they issued;
3. resolve ANY pending connection request ("privileged approval").

Red line: a declined request is written as ``closed`` and the API never
returns the word ``declined``. Payment still never grants a tier and this
module never imports a credential issuer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.connection import _serialize
from app.auth.session import get_current_user_id
from app.db.session import get_db
from app.invite_codes import unique_codes
from app.models.connection import Connection
from app.models.invite_code import InviteCode
from app.models.user import User

router = APIRouter(prefix="/node", tags=["node"])


class NodeAuthError(Exception):
    def __init__(self, status_code: int, code: str) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(code)


class GenerateNodeInvitesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    count: int = Field(default=5, ge=1, le=20)
    max_uses: int = Field(default=1, ge=1, le=100)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


def _error(status_code: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={"error": code})


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _invite_status(invite: InviteCode, now: datetime) -> str:
    if not invite.is_active:
        return "inactive"
    if invite.expires_at is not None and invite.expires_at <= now:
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
        "expires_at": _iso(invite.expires_at),
        "created_at": _iso(invite.created_at),
        "status": _invite_status(invite, now),
    }


async def require_genesis_node(
    user_id: UUID = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Server-side node gate. A forged client flag cannot satisfy this."""
    user = (
        await db.execute(select(User).where(User.id == user_id))
    ).scalar_one_or_none()
    if user is None:
        raise NodeAuthError(404, "user_not_found")
    if not bool(user.is_genesis_node):
        raise NodeAuthError(403, "genesis_node_required")
    return user


@router.get("/me")
async def node_me(node: User = Depends(require_genesis_node)) -> dict[str, Any]:
    return {
        "is_genesis_node": True,
        "user_id": str(node.id),
        "capabilities": ["invite:generate", "invite:list", "connection:resolve"],
    }


@router.post("/invites/generate")
async def generate_node_invites(
    body: dict[str, Any],
    node: User = Depends(require_genesis_node),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    try:
        payload = GenerateNodeInvitesRequest.model_validate(body)
    except (ValidationError, ValueError, TypeError):
        return _error(400, "invalid_payload")

    now = datetime.now(timezone.utc)
    expires_at = (
        now + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )
    created: list[InviteCode] = []
    for attempt in range(3):
        try:
            # require_genesis_node already opened an implicit transaction with
            # its user lookup. Calling db.begin() here would raise
            # "A transaction is already begun on this Session".
            codes = await unique_codes(db, payload.count)
            created = [
                InviteCode(
                    id=uuid4(),
                    code=code,
                    inviter_id=node.id,
                    max_uses=payload.max_uses,
                    used_count=0,
                    is_active=True,
                    expires_at=expires_at,
                    created_at=now,
                )
                for code in codes
            ]
            db.add_all(created)
            await db.commit()
            break
        except IntegrityError:
            await db.rollback()
            if attempt == 2:
                return _error(409, "invite_code_collision")
    return JSONResponse(
        status_code=201,
        content={
            "created": len(created),
            "codes": [row.code for row in created],
            "inviter_id": str(node.id),
        },
    )


@router.get("/invites")
async def list_node_invites(
    node: User = Depends(require_genesis_node),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rows = (
        await db.execute(
            select(InviteCode)
            .where(InviteCode.inviter_id == node.id)
            .order_by(InviteCode.created_at.desc(), InviteCode.id)
        )
    ).scalars().all()
    now = datetime.now(timezone.utc)
    return {"items": [_serialize_invite(row, now) for row in rows]}


@router.get("/connections/pending")
async def node_pending_connections(
    node: User = Depends(require_genesis_node),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Privileged queue: nodes may curate introductions beyond their own inbox."""
    rows = (
        await db.execute(
            select(Connection)
            .where(Connection.status == "pending")
            .order_by(Connection.created_at, Connection.id)
        )
    ).scalars().all()
    return {"items": [_serialize(row) for row in rows]}


async def _privileged_resolve(
    db: AsyncSession, connection_id: UUID, new_status: str
) -> JSONResponse:
    conn = (
        await db.execute(select(Connection).where(Connection.id == connection_id))
    ).scalar_one_or_none()
    if conn is None:
        return _error(404, "request_not_found")
    if conn.status != "pending":
        return _error(409, "request_not_pending")
    conn.status = new_status
    conn.resolved_at = datetime.now(timezone.utc)
    await db.commit()
    return JSONResponse(status_code=200, content=_serialize(conn))


@router.post("/connections/{request_id}/approve")
async def node_approve_connection(
    request_id: UUID,
    node: User = Depends(require_genesis_node),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    return await _privileged_resolve(db, request_id, "approved")


@router.post("/connections/{request_id}/close")
async def node_close_connection(
    request_id: UUID,
    node: User = Depends(require_genesis_node),
    db: AsyncSession = Depends(get_db),
) -> JSONResponse:
    """Close a pending request. The response field stays ``closed`` (red line)."""
    return await _privileged_resolve(db, request_id, "closed")


__all__ = ["router", "require_genesis_node", "NodeAuthError"]
