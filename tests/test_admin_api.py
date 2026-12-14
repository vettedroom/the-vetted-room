"""Admin 运营后台测试。

沿用 test_connections.py 的同步 drive + AsyncMock 模式，避免 Windows 事件循环限制。
覆盖：鉴权、Invite 状态/生成、会员脱敏、审计开关、连接审批状态红线。
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.api.v1.admin import (
    AdminAuthError,
    _invite_status,
    admin_session,
    approve_connection,
    audit_member_messages,
    decline_connection,
    generate_invites,
    list_invites,
    list_members,
    list_pending_connections,
    require_admin,
)
from app.core.config import settings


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


def _result(*, scalar_one_or_none=None, scalar_one=None, scalars=None, rows=None, rowcount=None):
    r = MagicMock()
    if scalar_one_or_none is not None:
        r.scalar_one_or_none.return_value = scalar_one_or_none
    if scalar_one is not None:
        r.scalar_one.return_value = scalar_one
    if scalars is not None:
        r.scalars.return_value.all.return_value = scalars
    if rows is not None:
        r.all.return_value = rows
    if rowcount is not None:
        r.rowcount = rowcount
    return r


def _db(*results):
    db = MagicMock()
    db.execute = AsyncMock(side_effect=list(results))
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    db.add_all = MagicMock()
    db.add = MagicMock()
    return db


def _invite(*, used=0, maximum=10, active=True, expires_at=None):
    inv = MagicMock()
    inv.id = uuid4()
    inv.code = "INVITE-TEST-0001"
    inv.used_count = used
    inv.max_uses = maximum
    inv.is_active = active
    inv.expires_at = expires_at
    inv.created_at = datetime.now(timezone.utc)
    return inv


def _user(*, email="member@example.com", jwk=None):
    user = MagicMock()
    user.id = uuid4()
    user.email = email
    user.holder_public_jwk = jwk
    user.created_at = datetime.now(timezone.utc)
    return user


def _conn(*, status="pending", requester_id=None, target_id=None):
    conn = MagicMock()
    conn.id = uuid4()
    conn.requester_id = requester_id or uuid4()
    conn.target_id = target_id or uuid4()
    conn.status = status
    conn.created_at = datetime.now(timezone.utc)
    conn.resolved_at = None
    return conn


def test_require_admin_token_rules(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_TOKEN", "  secret-token  ")

    assert drive(require_admin(authorization="Bearer secret-token")) is None
    assert drive(require_admin(authorization="bearer secret-token")) is None

    with pytest.raises(AdminAuthError) as missing:
        drive(require_admin(authorization=None))
    assert missing.value.code == "admin_unauthorized"
    assert missing.value.status_code == 401

    with pytest.raises(AdminAuthError) as wrong:
        drive(require_admin(authorization="Bearer wrong"))
    assert wrong.value.code == "admin_unauthorized"


def test_require_admin_fail_closed_when_not_configured(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_TOKEN", "")
    with pytest.raises(AdminAuthError) as exc:
        drive(require_admin(authorization="Bearer anything"))
    assert exc.value.status_code == 503
    assert exc.value.code == "admin_not_configured"


def test_admin_session_exposes_audit_flag(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_AUDIT_ENABLED", True)
    body = drive(admin_session())
    assert body["ok"] is True
    assert body["audit_enabled"] is True


def test_invite_status_priority():
    now = datetime.now(timezone.utc)
    assert _invite_status(_invite(), now) == "active"
    assert _invite_status(_invite(used=10), now) == "exhausted"
    assert _invite_status(
        _invite(expires_at=now - timedelta(days=1)), now
    ) == "expired"
    assert _invite_status(
        _invite(active=False, used=10, expires_at=now - timedelta(days=1)), now
    ) == "inactive"


def test_list_invites_returns_items_and_stats():
    rows = [
        _invite(used=3, maximum=10),
        _invite(used=10, maximum=10),
        _invite(active=False),
        _invite(expires_at=datetime.now(timezone.utc) - timedelta(days=1)),
    ]
    db = _db(_result(scalars=rows))
    body = drive(list_invites(db=db))

    assert body["stats"]["total"] == 4
    assert body["stats"]["active"] == 1
    assert body["stats"]["exhausted"] == 1
    assert body["stats"]["inactive"] == 1
    assert body["stats"]["expired"] == 1
    assert body["stats"]["total_uses"] == 13
    assert {item["status"] for item in body["items"]} == {
        "active", "exhausted", "inactive", "expired"
    }


def test_generate_invites_rejects_invalid_payload():
    db = _db()
    resp = drive(generate_invites(request=_FakeRequest({"count": 0}), db=db))
    assert resp.status_code == 400
    assert json.loads(resp.body) == {"error": "invalid_payload"}


def test_generate_invites_creates_unique_codes():
    db = _db(_result(scalars=["INVITE-OLD-CODE"]))
    payload = {"count": 3, "max_uses": 5, "expires_in_days": 7}
    resp = drive(generate_invites(request=_FakeRequest(payload), db=db))
    body = json.loads(resp.body)

    assert resp.status_code == 201
    assert body["created"] == 3
    assert len(set(body["codes"])) == 3
    assert all(code.startswith("INVITE-") for code in body["codes"])
    assert db.add_all.call_count == 1
    batch = db.add_all.call_args.args[0]
    assert all(row.max_uses == 5 and row.is_active is True for row in batch)
    assert batch[0].expires_at is not None


def test_list_members_masks_email_and_hides_private_fields():
    user = _user(email="alice@example.com")
    db = _db(
        _result(scalar_one=1),          # count
        _result(scalars=[user]),        # rows
        _result(rows=[]),               # tier mapping
    )
    body = drive(list_members(limit=100, offset=0, q=None, db=db))

    assert body["total"] == 1
    item = body["items"][0]
    assert item["email_masked"] == "ali***@***"
    assert item["tier"] is None
    assert item["public_key_fingerprint"] is None
    dumped = json.dumps(body)
    for forbidden in ("password_placeholder", "holder_private_key_enc", "sd_jwt", "alice@example.com"):
        assert forbidden not in dumped


def test_audit_disabled_by_default(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_AUDIT_ENABLED", False)
    resp = drive(audit_member_messages(user_id=uuid4(), db=_db()))
    assert resp.status_code == 403
    assert json.loads(resp.body) == {"error": "audit_disabled"}


def test_audit_returns_direction_and_masked_counterparty(monkeypatch):
    monkeypatch.setattr(settings, "ADMIN_AUDIT_ENABLED", True)
    member_id = uuid4()
    conn = _conn(requester_id=member_id)
    message = MagicMock()
    message.id = uuid4()
    message.connection_id = conn.id
    message.sender_id = member_id
    message.content = "你好"
    message.created_at = datetime.now(timezone.utc)

    db = _db(
        _result(scalar_one_or_none=member_id),
        _result(rows=[(message, conn)]),
        _result(rows=[]),
    )
    resp = drive(audit_member_messages(user_id=member_id, limit=200, db=db))
    body = json.loads(resp.body)

    assert resp.status_code == 200
    assert body["total"] == 1
    assert body["items"][0]["direction"] == "out"
    assert body["items"][0]["content"] == "你好"
    assert body["items"][0]["tier"] is None


def test_pending_connections_uses_masked_briefs():
    conn = _conn()
    requester = _user(email="requester@example.com")
    requester.id = conn.requester_id
    target = _user(email="target@example.com")
    target.id = conn.target_id
    db = _db(
        _result(scalars=[conn]),
        _result(scalars=[requester, target]),
        _result(rows=[]),
    )
    body = drive(list_pending_connections(db=db))

    assert body["total"] == 1
    item = body["items"][0]
    assert item["status"] == "pending"
    assert item["requester"]["email_masked"] == "req***@***"
    assert item["target"]["email_masked"] == "tar***@***"
    assert "requester@example.com" not in json.dumps(body)


def test_approve_and_decline_keep_status_redline():
    approved = _conn(status="approved")
    db_ok = _db(
        _result(rowcount=1),
        _result(scalar_one=approved),
    )
    resp = drive(approve_connection(connection_id=approved.id, db=db_ok))
    body = json.loads(resp.body)
    assert resp.status_code == 200
    assert body["status"] == "approved"

    closed = _conn(status="closed")
    db_no = _db(
        _result(rowcount=1),
        _result(scalar_one=closed),
    )
    resp = drive(decline_connection(connection_id=closed.id, db=db_no))
    body = json.loads(resp.body)
    assert resp.status_code == 200
    assert body["status"] == "closed"
    assert "declined" not in json.dumps(body)


def test_resolve_rejects_non_pending_connection():
    conn = _conn(status="approved")
    db = _db(
        _result(rowcount=0),
        _result(scalar_one_or_none=conn.id),
    )
    resp = drive(approve_connection(connection_id=conn.id, db=db))
    assert resp.status_code == 409
    assert json.loads(resp.body) == {"error": "connection_not_pending"}
