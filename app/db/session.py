"""SQLAlchemy 异步引擎与会话管理：SQLite（本地）与 PostgreSQL（云端）双底座。

按 settings.DATABASE_URL 的前缀自动分派，业务代码与依赖注入接口不变：
- sqlite+aiosqlite://   -> 相对路径固定到项目根 + PRAGMA foreign_keys=ON + timeout
- postgresql+asyncpg:// -> 连接池（pool_size / max_overflow / pool_recycle），无 SQLite PRAGMA
"""

from pathlib import Path

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import is_postgres, settings

ROOT = Path(__file__).resolve().parents[2]
_SQLITE_ASYNC_PREFIX = "sqlite+aiosqlite:///"


def _resolve_database_url(url_text: str) -> str:
    """把 SQLite 相对路径固定到项目根目录，避免依赖终端当前工作目录。"""
    if url_text.startswith(_SQLITE_ASYNC_PREFIX):
        raw = url_text[len(_SQLITE_ASYNC_PREFIX) :]
        if raw and not Path(raw).is_absolute():
            absolute = (ROOT / raw).resolve()
            return f"{_SQLITE_ASYNC_PREFIX}{absolute.as_posix()}"
    return url_text


DATABASE_URL = _resolve_database_url(settings.DATABASE_URL)
POSTGRES = is_postgres(DATABASE_URL)

if POSTGRES:
    # PostgreSQL：真正的服务端连接池。pool_pre_ping 防连接被 Pg/Nginx 回收后的坏连接。
    engine = create_async_engine(
        DATABASE_URL,
        echo=False,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        pool_recycle=1800,
    )
else:
    engine = create_async_engine(
        DATABASE_URL,
        echo=False,
        pool_pre_ping=True,
        # sqlite3.connect(timeout=...)：写锁等待上限，避免并发请求长期悬挂。
        connect_args={"timeout": 10},
    )

    @event.listens_for(engine.sync_engine, "connect")
    def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:  # noqa: ANN001, ARG001
        """SQLite 默认关闭外键约束，每次建立连接时显式打开。"""
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()


AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db():
    """FastAPI 依赖注入：每个请求一个异步会话。"""
    async with AsyncSessionLocal() as session:
        yield session
