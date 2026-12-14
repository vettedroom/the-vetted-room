"""同步建表脚本：从 .env 读取 DATABASE_URL，SQLite / PostgreSQL 双底座通用。

- 读 settings.DATABASE_URL（异步驱动），用 sync_database_url 转同步驱动：
    sqlite+aiosqlite -> sqlite          （内置 sqlite3）
    postgresql+asyncpg -> postgresql+psycopg2
- 幂等：Base.metadata.create_all(checkfirst)，重复执行安全。
- 建表前确保数据库可达；SQLite 相对路径固定到项目根目录。
"""

import sys
from pathlib import Path

from sqlalchemy import create_engine, inspect, text

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from app.core.config import is_postgres, settings, sync_database_url  # noqa: E402
from app.db.base import Base  # noqa: E402
import app.models  # noqa: E402,F401  确保所有模型注册到 Base.metadata

DATABASE_URL = sync_database_url(settings.DATABASE_URL)
POSTGRES = is_postgres(DATABASE_URL)


def main() -> int:
    print("异步连接串：", settings.DATABASE_URL, flush=True)
    print("同步连接串：", DATABASE_URL, flush=True)
    print("底座：", "PostgreSQL" if POSTGRES else "SQLite", flush=True)

    engine = create_engine(DATABASE_URL, pool_pre_ping=True)
    try:
        with engine.begin() as connection:
            if POSTGRES:
                version = connection.execute(text("SELECT version()")).scalar_one()
                print(f"PostgreSQL 版本：{version.split(',')[0]}")
            else:
                # SQLite 默认关闭外键约束，显式打开（DDL 不会自动加）。
                connection.execute(text("PRAGMA foreign_keys=ON"))
                version = connection.execute(text("SELECT sqlite_version()")).scalar_one()
                print(f"SQLite 版本：{version}")

            Base.metadata.create_all(bind=connection)

            if not POSTGRES:
                # create_all() 只建新表，不会给已有表补列默认值；SQLite 也不支持
                # ALTER COLUMN SET DEFAULT。老库若缺这三个默认值，这里只提示，
                # 修复交给 ensure_invite_defaults.py（先备份，再事务内重建表）。
                cols = connection.execute(
                    text("PRAGMA table_info(invite_codes)")
                ).fetchall()
                defaults = {r[1]: r[4] for r in cols}
                missing = [
                    c for c in ("max_uses", "used_count", "is_active")
                    if defaults.get(c) is None or str(defaults.get(c)).strip() == ""
                ]
                if missing:
                    print(
                        "WARNING: invite_codes missing DB defaults: " + ", ".join(missing),
                        flush=True,
                    )
                    print(
                        "  fix: python scripts/ensure_invite_defaults.py --apply",
                        flush=True,
                    )

            tables = sorted(inspect(connection).get_table_names())
            print("建表完成。当前数据表：")
            for table in tables:
                print(f"  - {table}")

        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"建表失败：{exc}", file=sys.stderr)
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
