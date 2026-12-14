"""Safety tests for scripts/reset_test_data.py.

The script deletes production data, so these tests lock down the guardrails:
dry-run by default, automatic backup, protected tables never touched,
invite codes referenced by a user preserved, and dangerous flags refused.
"""

from __future__ import annotations

import sqlite3

import pytest

from scripts import reset_test_data as r

ADMIN_HEX = r.ADMIN_INVITER_UUID.hex
OTHER_HEX = "f" * 32

SCHEMA = """
CREATE TABLE payment_orders (
  id TEXT PRIMARY KEY, status TEXT, price_id TEXT, created_at TEXT,
  stripe_session_id TEXT, amount_total INTEGER, currency TEXT, user_id TEXT
);
CREATE TABLE payment_events (
  event_id TEXT PRIMARY KEY, event_type TEXT, stripe_session_id TEXT, created_at TEXT
);
CREATE TABLE invite_codes (
  id TEXT PRIMARY KEY, code TEXT, inviter_id TEXT, used_count INTEGER,
  is_active INTEGER, max_uses INTEGER, expires_at TEXT, created_at TEXT
);
CREATE TABLE users (id TEXT PRIMARY KEY, invite_code_id TEXT);
CREATE TABLE credentials (id TEXT PRIMARY KEY);
CREATE TABLE credential_status (status_index INTEGER PRIMARY KEY, credential_id TEXT, state INTEGER);
CREATE TABLE verification_sessions (id TEXT PRIMARY KEY);
CREATE TABLE status_list_state (id INTEGER PRIMARY KEY, next_index INTEGER);
CREATE TABLE connections (id TEXT PRIMARY KEY);
CREATE TABLE messages (id TEXT PRIMARY KEY);
"""


def _db(tmp_path):
    path = tmp_path / "t.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.executemany(
        "INSERT INTO payment_orders VALUES (?,?,?,?,?,?,?,?)",
        [
            ("o1", "pending", "pri_demo", "2026-12-09 12:00:00", "ch_test_1", None, None, "u1"),
            ("o2", "paid", "pri_demo", "2026-12-10 09:00:00", "ch_test_2", 29900, "USD", "u1"),
        ],
    )
    conn.executemany(
        "INSERT INTO payment_events VALUES (?,?,?,?)",
        [
            ("evt_1", "checkout.completed", "ch_test_1", "2026-12-09 12:00:01"),
            ("evt_2", "checkout.completed", "ch_test_2", "2026-12-10 09:00:01"),
        ],
    )
    conn.executemany(
        "INSERT INTO invite_codes VALUES (?,?,?,?,?,?,?,?)",
        [
            ("inv_unused", "CODE-A", ADMIN_HEX, 0, 1, 1, None, "2026-12-09 12:00:00"),
            ("inv_referenced", "CODE-B", ADMIN_HEX, 0, 1, 1, None, "2026-12-09 12:00:00"),
            ("inv_used", "CODE-C", ADMIN_HEX, 1, 1, 1, None, "2026-12-09 12:00:00"),
            ("inv_other", "CODE-D", OTHER_HEX, 0, 1, 1, None, "2026-12-09 12:00:00"),
        ],
    )
    conn.execute("INSERT INTO users VALUES ('user_1', 'inv_referenced')")
    conn.execute("INSERT INTO credentials VALUES ('cred_1')")
    # A revoked status bit MUST survive the reset (deleting it would make the
    # corresponding VC valid again on the next hydrate).
    conn.execute("INSERT INTO credential_status VALUES (3, 'erased:abc', 1)")
    conn.execute("INSERT INTO status_list_state VALUES (1, 8)")
    conn.commit()
    conn.close()
    return path


def _url(path):
    return "sqlite:///" + path.as_posix()


def _counts(path):
    conn = sqlite3.connect(path)
    out = {
        name: conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
        for name in (
            "payment_orders", "payment_events", "invite_codes", "users",
            "credentials", "credential_status", "status_list_state",
        )
    }
    out["revoked_bit"] = conn.execute(
        "SELECT state FROM credential_status WHERE status_index = 3"
    ).fetchone()
    conn.close()
    return out


def test_dry_run_deletes_nothing_and_creates_no_backup(tmp_path, capsys):
    path = _db(tmp_path)
    before = _counts(path)
    assert r.main(["--database-url", _url(path)]) == 0
    assert _counts(path) == before
    assert list(tmp_path.glob("*.backup.*")) == []
    assert "DRY-RUN" in capsys.readouterr().out


def test_apply_deletes_only_test_rows_and_keeps_protected_data(tmp_path, capsys):
    path = _db(tmp_path)
    assert r.main(["--database-url", _url(path), "--apply"]) == 0
    after = _counts(path)
    assert after["payment_orders"] == 0
    assert after["payment_events"] == 0
    assert after["users"] == 1
    assert after["credentials"] == 1
    assert after["credential_status"] == 1
    assert after["revoked_bit"] == (1,)
    assert after["status_list_state"] == 1
    backups = list(tmp_path.glob("*.backup.*"))
    assert len(backups) == 1 and backups[0].stat().st_size > 0
    out = capsys.readouterr().out
    assert "protected tables: unchanged (verified)" in out

    conn = sqlite3.connect(path)
    remaining = {row[0] for row in conn.execute("SELECT id FROM invite_codes")}
    conn.close()
    assert remaining == {"inv_referenced", "inv_used", "inv_other"}


def test_include_used_invites_removes_used_codes_but_not_referenced_ones(tmp_path):
    path = _db(tmp_path)
    assert r.main([
        "--database-url", _url(path), "--apply", "--include-used-invites"
    ]) == 0
    conn = sqlite3.connect(path)
    remaining = {row[0] for row in conn.execute("SELECT id FROM invite_codes")}
    conn.close()
    assert remaining == {"inv_referenced", "inv_other"}


def test_include_credentials_is_refused(tmp_path, capsys):
    path = _db(tmp_path)
    assert r.main([
        "--database-url", _url(path), "--apply", "--include-credentials"
    ]) == 2
    assert _counts(path)["credential_status"] == 1
    assert "revoke" in capsys.readouterr().err


def test_non_sqlite_database_is_refused(tmp_path, capsys):
    assert r.main([
        "--database-url", "postgresql+asyncpg://user:pw@db/vettedroom", "--apply"
    ]) == 2
    assert "only SQLite is supported" in capsys.readouterr().err


def test_before_filter_only_removes_older_rows(tmp_path):
    path = _db(tmp_path)
    assert r.main([
        "--database-url", _url(path), "--apply", "--before", "2026-12-10"
    ]) == 0
    after = _counts(path)
    assert after["payment_orders"] == 1
    assert after["payment_events"] == 1
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT id FROM payment_orders").fetchone() == ("o2",)
    conn.close()


def test_only_status_filter(tmp_path):
    path = _db(tmp_path)
    assert r.main([
        "--database-url", _url(path), "--apply", "--only-status", "paid"
    ]) == 0
    conn = sqlite3.connect(path)
    assert conn.execute("SELECT id FROM payment_orders").fetchone() == ("o1",)
    conn.close()


def test_no_payments_and_no_invites_flags(tmp_path):
    path = _db(tmp_path)
    before = _counts(path)
    assert r.main([
        "--database-url", _url(path), "--apply", "--no-payments", "--no-invites"
    ]) == 0
    assert _counts(path) == before


def test_custom_inviter_id_is_honoured(tmp_path):
    path = _db(tmp_path)
    assert r.main([
        "--database-url", _url(path), "--apply", "--inviter-id", OTHER_HEX
    ]) == 0
    conn = sqlite3.connect(path)
    remaining = {row[0] for row in conn.execute("SELECT id FROM invite_codes")}
    conn.close()
    assert "inv_other" not in remaining
    assert "inv_unused" in remaining


def test_invalid_before_date_is_refused(tmp_path):
    path = _db(tmp_path)
    assert r.main([
        "--database-url", _url(path), "--before", "not-a-date"
    ]) == 2
