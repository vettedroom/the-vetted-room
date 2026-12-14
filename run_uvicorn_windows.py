"""Windows 下绕过 socketpair 卡死的 Uvicorn 启动器。

用法：
    python run_uvicorn_windows.py              # 默认监听 8001
    set UVICORN_PORT=8002 && python run_uvicorn_windows.py

默认端口为 8001，用于避开被 Docker 端口转发残留（svchost.exe）占用的 8000。
如需换端口，设置 UVICORN_PORT，并同步修改 .env 的
WEBAUTHN_ORIGIN / WEBAUTHN_AUDIENCE，三者必须完全一致。

该启动器仅用于本地 Windows 开发环境。它保留 asyncio Proactor/IOCP，
但用 os.pipe() 替代本机可能无限阻塞的 Windows self-socket。
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


class _PipeSocket:
    def __init__(self, fd: int, writable: bool = False) -> None:
        self._fd: int | None = fd
        self._writable = writable

    def setblocking(self, blocking: bool) -> None:  # noqa: ARG002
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


class _WindowsSafeProactorEventLoop(asyncio.ProactorEventLoop):
    """保留 IOCP，绕过 Windows socketpair()。"""

    def __init__(self) -> None:
        super().__init__()
        # 本循环禁用了 self-pipe 唤醒，而 aiosqlite 在独立线程执行 SQL，
        # 通过 call_soon_threadsafe 把结果投递回事件循环。若底层 IOCP 以
        # INFINITE 等待，线程回调永远不会被处理（请求表现为静默挂起）。
        # 因此把空闲轮询钳制为 25ms，保证 _ready 队列被及时消费。
        # 仅影响本地开发启动器；25ms 空转开销可忽略。
        proactor = self._proactor
        original_select = proactor.select

        def _bounded_select(timeout=None):  # noqa: ANN001
            if timeout is None or timeout > 0.025:
                timeout = 0.025
            return original_select(timeout)

        proactor.select = _bounded_select

    def _make_self_pipe(self) -> None:
        read_fd, write_fd = os.pipe()
        self._ssock = _PipeSocket(read_fd)
        self._csock = _PipeSocket(write_fd, writable=True)
        self._internal_fds += 1

    def _loop_self_reading(self, f=None) -> None:  # noqa: ANN001
        return None

    def _write_to_self(self) -> None:
        return None


class _WindowsSafeServer(uvicorn.Server):
    def run(self, sockets=None) -> None:
        loop = _WindowsSafeProactorEventLoop()
        try:
            loop.run_until_complete(self.serve(sockets=sockets))
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(
                    asyncio.gather(*pending, return_exceptions=True)
                )
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()


def _mask_password(url: str) -> str:
    """打印连接串时隐藏密码，便于启动日志排障。"""
    return re.sub(r"://[^/@]*@", "://***@", url)


def main() -> None:
    # 固定工作目录到项目根，保证 .env / vettedroom.db 的相对路径一致。
    os.chdir(ROOT)

    # 启动前打印实际生效的配置，避免 .env 改了却连到旧地址而不自知。
    from app.core.config import settings

    print(f"[config] DATABASE_URL  -> {_mask_password(settings.DATABASE_URL)}", flush=True)
    print(f"[config] CACHE_BACKEND -> {settings.CACHE_BACKEND} (进程内存，不连 Redis)", flush=True)
    print(f"[config] 数据库文件    -> {ROOT / 'vettedroom.db'}", flush=True)

    port = int(os.environ.get("UVICORN_PORT", "8001"))
    print(f"[config] 监听 http://127.0.0.1:{port}", flush=True)

    config = uvicorn.Config(
        "app.main:app",
        host="127.0.0.1",
        port=port,
        log_level="info",
        loop="asyncio",
        lifespan="on",
    )
    _WindowsSafeServer(config).run()


if __name__ == "__main__":
    main()
