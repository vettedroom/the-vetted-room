"""阶段 6：会员连接与目录测试。

重点覆盖红线：decline 后库内与对外状态都只能是 closed，不存在 declined。
DB 用 AsyncMock（无真实 PG），asyncio 受限故用 drive() 同步驱动。
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from app.api.v1.connection import (
    approve_connection_request,
    create_connection_request,
    decline_connection_request,
    get_connection_request,
    list_connection_requests,
)
from app.api.v1.members import list_members


def drive(coro):
    try:
        coro.send(None)
    except StopIteration as exc:
        return exc.value
    raise RuntimeError("coroutine requires a real event loop")


class _FakeRequest:
    def __init__(self, body):
        self._body = body

    async def json(self):
        return self._body


def _make_db(*results):
    db = MagicMock()
    side = []
    for value in results:
        r = MagicMock()
        r.scalar_one_or_none.return_value = value
        side.append(r)
    db.execute = AsyncMock(side_effect=side)
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    db.add = MagicMock()
    return db


def _conn(requester_id, target_id, status="pending"):
    conn = MagicMock()
    conn.id = uuid4()
    conn.requester_id = requester_id
    conn.target_id = target_id
    conn.status = status
    conn.created_at = datetime.now(timezone.utc)
    conn.resolved_at = None
    return conn


def test_decline_writes_closed_and_never_declined():
    """红线：decline 后库内 status=closed，响应也只返回 closed。"""
    requester, target = uuid4(), uuid4()
    conn = _conn(requester, target)
    db = _make_db(conn)

    resp = drive(
        decline_connection_request(conn.id, db=db, user_id=target)
    )
    body = json.loads(resp.body)

    assert resp.status_code == 200
    assert conn.status == "closed"
    assert body["status"] == "closed"
    assert "declined" not in json.dumps(body)
    assert conn.resolved_at is not None


def test_requester_sees_closed_after_decline():
    """请求方按 outgoing 查询，拿到的最终状态是 closed（不是 declined / 不是 pending）。"""
    requester, target = uuid4(), uuid4()
    conn = _conn(requester, target, status="closed")
    db = _make_db()

    result = MagicMock()
    result.scalars.return_value.all.return_value = [conn]
    db.execute = AsyncMock(return_value=result)

    body = drive(
        list_connection_requests(direction="outgoing", db=db, user_id=requester)
    )
    assert body["requests"][0]["status"] == "closed"


def test_single_request_status_visible_only_to_participants():
    requester, target, outsider = uuid4(), uuid4(), uuid4()
    conn = _conn(requester, target, status="closed")

    ok = drive(get_connection_request(conn.id, db=_make_db(conn), user_id=requester))
    assert ok.status_code == 200
    assert json.loads(ok.body)["status"] == "closed"

    denied = drive(
        get_connection_request(conn.id, db=_make_db(conn), user_id=outsider)
    )
    assert denied.status_code == 404


def test_only_target_can_approve_or_decline():
    requester, target, outsider = uuid4(), uuid4(), uuid4()
    conn = _conn(requester, target)

    resp = drive(approve_connection_request(conn.id, db=_make_db(conn), user_id=outsider))
    assert resp.status_code == 404
    assert conn.status == "pending"  # 未被修改


def test_resolved_request_cannot_be_processed_again():
    """已 closed 的请求不能再次 approve（也意味着不能被"翻案"）。"""
    requester, target = uuid4(), uuid4()
    conn = _conn(requester, target, status="closed")

    resp = drive(approve_connection_request(conn.id, db=_make_db(conn), user_id=target))
    assert resp.status_code == 409
    assert json.loads(resp.body)["error"] == "request_not_pending"


def test_cannot_request_self():
    me = uuid4()
    resp = drive(
        create_connection_request(
            _FakeRequest({"target_id": str(me)}), db=_make_db(), requester_id=me
        )
    )
    assert resp.status_code == 400
    assert json.loads(resp.body)["error"] == "cannot_request_self"


def test_duplicate_pending_request_rejected():
    requester, target = uuid4(), uuid4()
    db = _make_db(target, uuid4())  # target 存在，且已有 pending
    resp = drive(
        create_connection_request(
            _FakeRequest({"target_id": str(target)}), db=db, requester_id=requester
        )
    )
    assert resp.status_code == 409
    assert json.loads(resp.body)["error"] == "request_already_pending"


def test_members_directory_exposes_only_whitelisted_fields():
    """目录只允许基础资料 + 两枚非资产荣誉标识（隐私红线）。"""
    rows = [
        (uuid4(), "A8", "只聊行业", False),
        (uuid4(), "A9", None, True),
    ]
    db = MagicMock()
    gate = MagicMock()
    gate.one.return_value = (1, 0)
    member_rows = MagicMock()
    member_rows.all.return_value = rows
    founding = MagicMock()
    founding.scalars.return_value.all.return_value = []
    db.execute = AsyncMock(side_effect=[gate, member_rows, founding])

    body = drive(list_members(db=db, viewer_id=uuid4()))
    assert len(body["members"]) == 2
    assert set(body["members"][0].keys()) == {
        "id", "tier", "short_bio", "founding_member", "is_genesis_node"
    }
    assert body["members"][0]["tier"] == "A8"
    assert body["members"][1]["is_genesis_node"] is True
