"""invite_codes 默认值与 Admin 生成接口回归测试。

覆盖：模型 server_default、SQLite create_all 产出的真实 DDL、接口默认
一码一人、可选 inviter_id，以及老 SQLite 库补齐默认值的脚本（含备份、
数据保留、外键完整性）。全程离线。
"""

from __future__ import annotations

import json
import sqlite3
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from sqlalchemy import create_engine, inspect, text

from app.api.v1.admin import GenerateInvitesRequest, generate_invites
from app.models.invite_code import InviteCode
from scripts import ensure_invite_defaults as script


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


def _db(existing_codes=None):
    db = MagicMock()
    r = MagicMock()
    r.scalars.return_value.all.return_value = existing_codes or []
    db.execute = AsyncMock(return_value=r)
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    db.add_all = MagicMock()
    return db


# --- model / DDL ----------------------------------------------------------

def test_model_declares_server_defaults():
    for col in ("max_uses", "used_count", "is_active"):
        assert InviteCode.__table__.c[col].server_default is not None, col


def test_create_all_emits_real_db_defaults_on_sqlite(tmp_path):
    engine = create_engine(f"sqlite:///{ (tmp_path / 'fresh.db').as_posix() }")
    try:
        InviteCode.__table__.create(engine)
        with engine.connect() as conn:
            rows = conn.execute(text("PRAGMA table_info(invite_codes)")).fetchall()
        defaults = {r[1]: r[4] for r in rows}
        assert defaults["max_uses"] not in (None, "")
        assert defaults["used_count"] not in (None, "")
        assert defaults["is_active"] not in (None, "")
    finally:
        engine.dispose()


# --- Admin API ------------------------------------------------------------

def test_generate_request_defaults_to_one_use():
    req = GenerateInvitesRequest()
    assert req.max_uses == 1
    assert req.inviter_id is None


def test_generate_uses_defaults_when_payload_is_minimal():
    db = _db()
    resp = drive(generate_invites(request=_FakeRequest({"count": 2}), db=db))
    assert resp.status_code == 201
    body = json.loads(resp.body)
    assert body["defaults"] == {"max_uses": 1, "used_count": 0, "is_active": True}

    batch = db.add_all.call_args.args[0]
    assert len(batch) == 2
    assert all(
        row.max_uses == 1 and row.used_count == 0 and row.is_active is True
        for row in batch
    )
    assert all(row.expires_at is None for row in batch)


def test_generate_accepts_custom_inviter_id():
    uid = str(uuid4())
    db = _db()
    resp = drive(
        generate_invites(
            request=_FakeRequest({"count": 1, "inviter_id": uid}), db=db
        )
    )
    assert resp.status_code == 201
    body = json.loads(resp.body)
    assert body["inviter_id"] == uid
    batch = db.add_all.call_args.args[0]
    assert str(batch[0].inviter_id) == uid


def test_generate_rejects_malformed_inviter_id():
    resp = drive(
        generate_invites(
            request=_FakeRequest({"inviter_id": "not-a-uuid"}), db=_db()
        )
    )
    assert resp.status_code == 400
    assert json.loads(resp.body) == {"error": "invalid_payload"}


# --- ensure_invite_defaults.py --------------------------------------------

def _legacy_db(path) -> None:
    """Simulate an old SQLite table created before server_default existed."""
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE invite_codes (
             id CHAR(32) NOT NULL PRIMARY KEY,
             code VARCHAR(64) NOT NULL,
             inviter_id CHAR(32) NOT NULL,
             max_uses INTEGER NOT NULL,
             used_count INTEGER NOT NULL,
             is_active BOOLEAN NOT NULL,
             expires_at DATETIME,
             created_at DATETIME NOT NULL
           )"""
    )
    conn.execute("CREATE UNIQUE INDEX ix_invite_codes_code ON invite_codes (code)")
    conn.execute(
        "CREATE TABLE users (id CHAR(32) PRIMARY KEY, "
        "invite_code_id CHAR(32) REFERENCES invite_codes(id))"
    )
    conn.execute(
        "INSERT INTO invite_codes VALUES ('c1','INVITE-OLD-0001','i1',1,0,1,NULL,'2026-01-01')"
    )
    conn.execute(
        "INSERT INTO invite_codes VALUES ('c2','INVITE-OLD-0002','i1',5,2,0,NULL,'2026-01-02')"
    )
    conn.execute("INSERT INTO users VALUES ('u1','c1')")
    conn.commit()
    conn.close()


def _url(path) -> str:
    return f"sqlite:///{path.as_posix()}"


def test_dry_run_reports_missing_without_touching_the_db(tmp_path, capsys):
    path = tmp_path / "legacy.db"
    _legacy_db(path)
    before = path.read_bytes()

    assert script.main(["--database-url", _url(path)]) == 0
    out = capsys.readouterr().out
    assert "MISSING" in out and "[dry-run]" in out
    assert path.read_bytes() == before
    assert list(tmp_path.glob("*.bak-*")) == []


def test_apply_adds_defaults_and_preserves_data(tmp_path, capsys):
    path = tmp_path / "legacy.db"
    _legacy_db(path)

    assert script.main(["--database-url", _url(path), "--apply"]) == 0
    assert "applied" in capsys.readouterr().out
    assert list(tmp_path.glob("legacy.db.bak-*")), "a backup must be written"

    conn = sqlite3.connect(path)
    try:
        defaults = {
            r[1]: r[4] for r in conn.execute("PRAGMA table_info(invite_codes)")
        }
        for col in ("max_uses", "used_count", "is_active"):
            assert defaults[col] not in (None, ""), col
        assert conn.execute("SELECT COUNT(*) FROM invite_codes").fetchone()[0] == 2
        assert conn.execute(
            "SELECT code, max_uses, used_count, is_active FROM invite_codes ORDER BY code"
        ).fetchall() == [
            ("INVITE-OLD-0001", 1, 0, 1),
            ("INVITE-OLD-0002", 5, 2, 0),
        ]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        indexes = [r[1] for r in conn.execute("PRAGMA index_list(invite_codes)")]
        assert "ix_invite_codes_code" in indexes

        # The DEFAULT must actually work for an INSERT that omits the columns.
        conn.execute(
            "INSERT INTO invite_codes (id, code, inviter_id, created_at) "
            "VALUES ('c3','INVITE-NEW-0003','i1','2026-01-03')"
        )
        conn.commit()
        assert conn.execute(
            "SELECT max_uses, used_count, is_active FROM invite_codes WHERE id='c3'"
        ).fetchone() == (1, 0, 1)
    finally:
        conn.close()


def test_apply_is_idempotent(tmp_path):
    path = tmp_path / "fresh.db"
    engine = create_engine(_url(path))
    try:
        InviteCode.__table__.create(engine)
    finally:
        engine.dispose()
    assert script.main(["--database-url", _url(path), "--apply"]) == 0
