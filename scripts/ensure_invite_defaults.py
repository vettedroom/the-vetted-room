#!/usr/bin/env python3
"""Ensure invite_codes has DB-level defaults (max_uses=1, used_count=0, is_active=true).

New installs get these from the ORM model (server_default) and alembic 0001.
Existing SQLite databases created before that change do NOT: SQLite cannot
ALTER a column default, and create_all() never rewrites an existing table.
The ORM always supplies the values explicitly, so this is a defensive gap,
not a live outage -- but a direct SQL INSERT without those columns would fail.

This script is READ-ONLY by default. ``--apply`` performs:

* PostgreSQL: three idempotent ``ALTER COLUMN ... SET DEFAULT`` statements.
* SQLite: a guarded table rebuild inside one transaction, using the exact
  DDL generated from the current model. A timestamped backup is written
  first, row count is verified before/after, and foreign keys are disabled
  for the rebuild (users.invite_code_id references invite_codes).

Usage::

    python scripts/ensure_invite_defaults.py
    python scripts/ensure_invite_defaults.py --apply
    python scripts/ensure_invite_defaults.py --database-url sqlite:///./check.db
"""

from __future__ import annotations

import argparse
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.dialects import sqlite as sqlite_dialect  # noqa: E402
from sqlalchemy.schema import CreateTable  # noqa: E402

from app.core.config import is_postgres, settings, sync_database_url  # noqa: E402
from app.models.invite_code import InviteCode  # noqa: E402

CHECKED_COLUMNS = ("max_uses", "used_count", "is_active")
COPY_COLUMNS = (
    "id", "code", "inviter_id", "max_uses", "used_count",
    "is_active", "expires_at", "created_at",
)


def inspect_defaults(engine, postgres: bool) -> dict[str, str | None]:
    with engine.connect() as conn:
        if postgres:
            rows = conn.execute(
                text(
                    "SELECT column_name, column_default "
                    "FROM information_schema.columns "
                    "WHERE table_name = 'invite_codes'"
                )
            ).fetchall()
            return {r[0]: r[1] for r in rows}
        rows = conn.execute(text("PRAGMA table_info(invite_codes)")).fetchall()
        return {r[1]: r[4] for r in rows}


def missing_defaults(defaults: dict[str, str | None]) -> list[str]:
    return [
        col
        for col in CHECKED_COLUMNS
        if defaults.get(col) is None or str(defaults.get(col)).strip() == ""
    ]


def _apply_postgres(engine) -> None:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE invite_codes ALTER COLUMN max_uses SET DEFAULT 1"))
        conn.execute(text("ALTER TABLE invite_codes ALTER COLUMN used_count SET DEFAULT 0"))
        conn.execute(text("ALTER TABLE invite_codes ALTER COLUMN is_active SET DEFAULT true"))


def _apply_sqlite(db_path: Path) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = db_path.with_name(f"{db_path.name}.bak-{stamp}")
    shutil.copy2(db_path, backup)

    # autocommit mode: PRAGMA foreign_keys is a no-op inside a transaction,
    # so it must be issued outside BEGIN/COMMIT.
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        before = conn.execute("SELECT COUNT(*) FROM invite_codes").fetchone()[0]

        ddl = str(
            CreateTable(InviteCode.__table__).compile(
                dialect=sqlite_dialect.dialect()
            )
        )
        if "CREATE TABLE invite_codes" not in ddl:
            raise RuntimeError("unexpected DDL generated from InviteCode model")
        ddl_new = ddl.replace(
            "CREATE TABLE invite_codes", "CREATE TABLE invite_codes__new", 1
        )
        cols = ", ".join(COPY_COLUMNS)

        conn.execute("BEGIN")
        try:
            conn.execute(ddl_new)
            conn.execute(
                f"INSERT INTO invite_codes__new ({cols}) "
                f"SELECT {cols} FROM invite_codes"
            )
            after = conn.execute(
                "SELECT COUNT(*) FROM invite_codes__new"
            ).fetchone()[0]
            if after != before:
                raise RuntimeError(f"row count changed during rebuild: {before} -> {after}")
            conn.execute("DROP TABLE invite_codes")
            conn.execute("ALTER TABLE invite_codes__new RENAME TO invite_codes")
            conn.execute(
                "CREATE UNIQUE INDEX ix_invite_codes_code ON invite_codes (code)"
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        conn.execute("PRAGMA foreign_keys=ON")

        verify = conn.execute("SELECT COUNT(*) FROM invite_codes").fetchone()[0]
        if verify != before:
            raise RuntimeError(f"row count mismatch after rebuild: {before} -> {verify}")
    finally:
        conn.close()
    return str(backup)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check/fix invite_codes DB-level defaults (read-only by default)"
    )
    parser.add_argument("--apply", action="store_true", help="actually fix missing defaults")
    parser.add_argument("--database-url", default="", help="override DATABASE_URL")
    args = parser.parse_args(argv)

    url = sync_database_url(args.database_url or settings.DATABASE_URL)
    postgres = is_postgres(url)
    engine = create_engine(url, pool_pre_ping=True)
    try:
        defaults = inspect_defaults(engine, postgres)
        print(f"backend  : {'PostgreSQL' if postgres else 'SQLite'}")
        for col in CHECKED_COLUMNS:
            print(f"  {col:12s} default = {defaults.get(col)!r}")

        missing = missing_defaults(defaults)
        if not missing:
            print("OK: all three DB-level defaults are present.")
            return 0

        print(f"MISSING  : {', '.join(missing)}")
        if not args.apply:
            print("[dry-run] nothing changed. Re-run with --apply to fix (a backup is taken first).")
            return 0

        if postgres:
            _apply_postgres(engine)
            print("applied  : ALTER COLUMN ... SET DEFAULT")
        else:
            db_path = Path(engine.url.database or "")
            if not db_path.is_file():
                print("ERROR: cannot locate the SQLite file for backup.", file=sys.stderr)
                return 1
            backup = _apply_sqlite(db_path)
            print(f"applied  : table rebuilt (backup: {backup})")

        after = inspect_defaults(engine, postgres)
        remaining = missing_defaults(after)
        if remaining:
            print(f"ERROR: still missing {', '.join(remaining)}", file=sys.stderr)
            return 1
        print("OK: defaults applied and verified.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
