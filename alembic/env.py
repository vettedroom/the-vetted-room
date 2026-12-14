"""Alembic 环境配置（异步模式，匹配 asyncpg 驱动）。

Windows 兼容说明：
Python 3.12 的 ProactorEventLoop 在创建时会调用 socket.socketpair()。
部分 Windows/安全软件环境会让该调用无限阻塞在 socket.accept()，
导致 alembic upgrade head 没有任何输出。Alembic 是单线程命令行程序，
这里在 Windows 上使用一个仅用于迁移的 Proactor 兼容事件循环：保留
IOCP 网络 I/O，但用 os.pipe() 替代有问题的 self-socket。
"""

import asyncio
import os
import sys
from logging.config import fileConfig
from pathlib import Path

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

# 让 alembic 命令在项目根目录执行时能导入 app 包
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.models import (  # noqa: E402,F401  确保模型注册到 metadata
    Connection as ConnectionModel,
    Credential,
    InviteCode,
    User,
    VerificationSession,
)

config = context.config

# 从应用配置注入数据库连接串（单一事实来源：app.core.config）
config.set_main_option("sqlalchemy.url", settings.DATABASE_URL)

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


class _AlembicPipeSocket:
    """os.pipe() 文件描述符的最小 socket 接口，仅用于事件循环 self-pipe。"""

    def __init__(self, fd: int, writable: bool = False) -> None:
        self._fd: int | None = fd
        self._writable = writable

    def setblocking(self, blocking: bool) -> None:  # noqa: ARG002
        # os.pipe() 由事件循环以非阻塞方式使用；Windows 上无需额外设置。
        return None

    def fileno(self) -> int:
        if self._fd is None:
            raise OSError("pipe descriptor is closed")
        return self._fd

    def send(self, data: bytes) -> int:
        if not self._writable or self._fd is None:
            raise OSError("pipe descriptor is not writable")
        return os.write(self._fd, data)

    def recv(self, size: int) -> bytes:
        if self._writable or self._fd is None:
            raise OSError("pipe descriptor is not readable")
        return os.read(self._fd, size)

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None


class _AlembicWindowsEventLoop(asyncio.ProactorEventLoop):
    """避开有问题的 Windows socketpair，但仍使用 Proactor/IOCP。"""

    def _make_self_pipe(self) -> None:
        read_fd, write_fd = os.pipe()
        self._ssock = _AlembicPipeSocket(read_fd)
        self._csock = _AlembicPipeSocket(write_fd, writable=True)
        self._internal_fds += 1

    def _loop_self_reading(self, f=None) -> None:  # noqa: ANN001
        # Alembic 迁移是单线程流程，不需要 self-pipe 的 IOCP recv 唤醒任务。
        return None

    def _write_to_self(self) -> None:
        # 单线程 Alembic 不依赖 call_soon_threadsafe 的 self-pipe 唤醒。
        return None


def do_run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        # 防止 PostgreSQL 未启动或网络异常时 Alembic 无限等待。
        connect_args={"timeout": 10},
    )
    try:
        async with connectable.connect() as connection:
            await connection.run_sync(do_run_migrations)
    finally:
        await connectable.dispose()


def run_migrations_online() -> None:
    if sys.platform == "win32":
        loop = _AlembicWindowsEventLoop()
        try:
            loop.run_until_complete(run_async_migrations())
        finally:
            loop.close()
    else:
        asyncio.run(run_async_migrations())


if context.is_offline_mode():
    # 离线模式：按官方模板输出 SQL，不建立连接
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()
else:
    run_migrations_online()
