"""Genesis Trust Node Portal: server-side grant and privileged capabilities.

Invariants:
* the node flag can only be set through the admin endpoint;
* /node/* refuses ordinary members even if they send is_genesis_node=true;
* node invite codes always carry the node's own inviter_id;
* node approval works beyond the node's own inbox, and a closed request
  never leaks the word 'declined'.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401
from app.api.v1.admin import SetGenesisNodeRequest, set_genesis_node
from app.api.v1.node import (
    NodeAuthError,
    generate_node_invites,
    list_node_invites,
    node_approve_connection,
    node_close_connection,
    node_me,
    node_pending_connections,
    require_genesis_node,
)
from app.db.base import Base
from app.models.connection import Connection
from app.models.invite_code import InviteCode
from app.models.user import User

ROOT = Path(__file__).resolve().parents[1]


@pytest_asyncio.fixture
async def maker():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


def _user(email: str, *, node: bool = False) -> User:
    return User(
        id=uuid.uuid4(),
        email=email,
        password_placeholder="unused",
        invite_code_id=uuid.uuid4(),
        is_genesis_node=node,
    )


@pytest.mark.asyncio
async def test_node_flag_can_only_be_set_by_admin(maker) -> None:
    member = _user("member@example.com")
    async with maker() as db:
        db.add(member)
        await db.commit()
        with pytest.raises(NodeAuthError) as exc:
            await require_genesis_node(user_id=member.id, db=db)
        assert exc.value.code == "genesis_node_required"

        result = await set_genesis_node(
            user_id=member.id,
            payload=SetGenesisNodeRequest(is_genesis_node=True),
            _=None,
            db=db,
        )
        assert json.loads(result.body)["is_genesis_node"] is True
        granted = await require_genesis_node(user_id=member.id, db=db)
        assert granted.id == member.id

        await set_genesis_node(
            user_id=member.id,
            payload=SetGenesisNodeRequest(is_genesis_node=False),
            _=None,
            db=db,
        )
        with pytest.raises(NodeAuthError):
            await require_genesis_node(user_id=member.id, db=db)


@pytest.mark.asyncio
async def test_node_invites_use_node_as_inviter_and_list_is_scoped(maker) -> None:
    node = _user("node@example.com", node=True)
    other = _user("other@example.com", node=True)
    async with maker() as db:
        db.add_all([node, other])
        await db.commit()

        resp = await generate_node_invites(
            body={"count": 2, "max_uses": 1}, node=node, db=db
        )
        assert resp.status_code == 201
        payload = json.loads(resp.body)
        assert payload["created"] == 2
        assert payload["inviter_id"] == str(node.id)

        await generate_node_invites(
            body={"count": 1, "max_uses": 1}, node=other, db=db
        )
        mine = await list_node_invites(node=node, db=db)
        theirs = await list_node_invites(node=other, db=db)
        assert len(mine["items"]) == 2
        assert len(theirs["items"]) == 1
        assert all(item["status"] == "active" for item in mine["items"])


@pytest.mark.asyncio
async def test_node_invites_reject_invalid_and_extra_payload(maker) -> None:
    node = _user("node2@example.com", node=True)
    async with maker() as db:
        db.add(node)
        await db.commit()
        bad = await generate_node_invites(body={"count": 999}, node=node, db=db)
        assert bad.status_code == 400
        extra = await generate_node_invites(
            body={"count": 1, "inviter_id": str(uuid.uuid4())}, node=node, db=db
        )
        assert extra.status_code == 400


@pytest.mark.asyncio
async def test_node_can_resolve_any_pending_request_and_never_says_declined(maker) -> None:
    node = _user("curator@example.com", node=True)
    requester = _user("req@example.com")
    target = _user("target@example.com")
    first = Connection(
        id=uuid.uuid4(), requester_id=requester.id, target_id=target.id, status="pending"
    )
    second = Connection(
        id=uuid.uuid4(), requester_id=node.id, target_id=target.id, status="pending"
    )
    async with maker() as db:
        db.add_all([node, requester, target, first, second])
        await db.commit()

        queue = await node_pending_connections(node=node, db=db)
        assert len(queue["items"]) == 2

        approved = await node_approve_connection(
            request_id=first.id, node=node, db=db
        )
        body = json.loads(approved.body)
        assert body["status"] == "approved"

        closed = await node_close_connection(request_id=second.id, node=node, db=db)
        assert json.loads(closed.body)["status"] == "closed"
        assert "declined" not in closed.body.decode("utf-8")

        conflict = await node_approve_connection(
            request_id=second.id, node=node, db=db
        )
        assert conflict.status_code == 409
        assert json.loads(conflict.body)["error"] == "request_not_pending"


@pytest.mark.asyncio
async def test_node_me_reports_capabilities(maker) -> None:
    node = _user("cap@example.com", node=True)
    async with maker() as db:
        db.add(node)
        await db.commit()
        body = await node_me(node=node)
        assert body["is_genesis_node"] is True
        assert "connection:resolve" in body["capabilities"]


def test_node_flag_is_never_a_registration_input() -> None:
    user_api = (ROOT / "app/api/v1/user.py").read_text(encoding="utf-8")
    assert "is_genesis_node" not in user_api
    register_html = (ROOT / "app/static/register.html").read_text(encoding="utf-8")
    assert "is_genesis_node" not in register_html


def test_model_and_migration_carry_reserved_assets() -> None:
    model = (ROOT / "app/models/user.py").read_text(encoding="utf-8")
    for column in ("is_genesis_node", "avatar_frame", "family_crest"):
        assert column in model
    migration = (
        ROOT / "alembic/versions/0009_add_genesis_node_and_avatar_assets.py"
    ).read_text(encoding="utf-8")
    for column in ("is_genesis_node", "avatar_frame", "family_crest"):
        assert column in migration
