#!/usr/bin/env python3
"""Idempotently add the Genesis Node / reserved avatar columns to users.

Why this exists
---------------
Alembic 0009 handles PostgreSQL. Existing SQLite databases created by
``metadata.create_all`` never receive columns added later, so this script
provides the same migration for SQLite with a timestamped backup first.
It is read-only unless ``--apply`` is passed.

Usage::

    python scripts/ensure_genesis_columns.py
    python scripts/ensure_genesis_columns.py --apply
    python scripts/ensure_genesis_columns.py --database-url sqlite:///./check.db --apply
"""

from __future__ import annotations

import argparse
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import create_engine, text  # noqa: E402

from app.core.config import is_postgres, settings, sync_database_url  # noqa: E402

COLUMNS = {
    "is_genesis_node": "BOOLEAN NOT NULL DEFAULT 0",
    "avatar_frame": "VARCHAR(64)",
    "family_crest": "VARCHAR(64)",
}


def _existing(engine, postgres: bool) -> set[str]:
    with engine.connect() as conn:
        if postgres:
            rows = conn.execute(
                text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name = 'users'"
                )
            ).fetchall()
        else:
            rows = conn.execute(text("PRAGMA table_info(users)")).fetchall()
        return {str(row[0]) for row in rows}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ensure users has Genesis/avatar columns")
    parser.add_argument("--apply", action="store_true", help="actually add missing columns")
    parser.add_argument("--database-url", default="", help="override DATABASE_URL")
    args = parser.parse_args(argv)

    url = sync_database_url(args.database_url or settings.DATABASE_URL)
    postgres = is_postgres(url)
    engine = create_engine(url, pool_pre_ping=True)
    try:
        present = _existing(engine, postgres)
        missing = [name for name in COLUMNS if name not in present]
        print(f"backend  : {'PostgreSQL' if postgres else 'SQLite'}")
        print(f"present  : {', '.join(sorted(present & set(COLUMNS))) or 'none'}")
        print(f"missing  : {', '.join(missing) or 'none'}")
        if not missing:
            print("OK: users table already has all Genesis/avatar columns.")
            return 0
        if not args.apply:
            print("[dry-run] nothing changed. Re-run with --apply (SQLite is backed up first).")
            return 0

        if not postgres:
            db_path = Path(engine.url.database or "")
            if not db_path.is_file():
                print("ERROR: cannot locate the SQLite file for backup.", file=sys.stderr)
                return 1
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
            backup = db_path.with_name(f"{db_path.name}.bak-{stamp}")
            shutil.copy2(db_path, backup)
            print(f"backup   : {backup}")

        with engine.begin() as conn:
            for name in missing:
                conn.execute(text(f"ALTER TABLE users ADD COLUMN {name} {COLUMNS[name]}"))
                print(f"added    : {name}")

        after = _existing(engine, postgres)
        remaining = [name for name in COLUMNS if name not in after]
        if remaining:
            print(f"ERROR: still missing {', '.join(remaining)}", file=sys.stderr)
            return 1
        print("OK: Genesis/avatar columns applied and verified.")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
