"""测试公共 fixtures。

- FakeRedis：内存版异步缓存模拟，无需真实 Redis / 不装 fakeredis。
- event_loop_policy（仅 Windows）：网络栈异常时标准 Proactor 循环会卡在
  socketpair()，这里复用 run_uvicorn_windows.py 里的兼容循环，
  让 pytest-asyncio 也能正常创建事件循环。
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

from app.core.config import settings

# 业务测试会在同一个进程里连打注册/验签接口，会被真实的频次限流挡成 429。
# 默认关闭；需要验证限流行为的用例自己 monkeypatch 回 True。
@pytest.fixture(autouse=True)
def _rate_limit_off_by_default(monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)


# Mock 演示后门只在非生产环境生效；测试默认显式声明为 test 环境。
# 需要验证「生产强制关闭」的用例自己 monkeypatch 回 production。
@pytest.fixture(autouse=True)
def _test_environment_by_default(monkeypatch):
    monkeypatch.setattr(settings, "ENVIRONMENT", "test")


if sys.platform == "win32":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from run_uvicorn_windows import _WindowsSafeProactorEventLoop

    class _CompatEventLoopPolicy(asyncio.DefaultEventLoopPolicy):
        def new_event_loop(self):
            return _WindowsSafeProactorEventLoop()

    # pytest-asyncio 在 teardown 的 _restore_policy 里会调用
    # asyncio.get_event_loop()；若全局策略仍是标准 WindowsProactor，
    # 这里会新建一个卡在 socketpair() 的循环。因此全局一并替换。
    asyncio.set_event_loop_policy(_CompatEventLoopPolicy())

    @pytest.fixture(scope="session")
    def event_loop_policy():
        return _CompatEventLoopPolicy()


class FakeRedis:
    """最小异步 Redis 模拟：set / get / getdel / delete + 惰性 TTL 过期。"""

    def __init__(self) -> None:
        self.store: dict[str, tuple[bytes, float | None]] = {}

    def _alive(self, key: str) -> bool:
        entry = self.store.get(key)
        if entry is None:
            return False
        _, expires = entry
        if expires is not None and expires <= time.monotonic():
            self.store.pop(key, None)
            return False
        return True

    async def set(self, key: str, value, ex: int | None = None) -> None:
        if isinstance(value, str):
            value = value.encode("utf-8")
        expires = time.monotonic() + ex if ex is not None else None
        self.store[key] = (bytes(value), expires)

    async def get(self, key: str):
        if not self._alive(key):
            return None
        return self.store[key][0]

    async def getdel(self, key: str):
        if not self._alive(key):
            return None
        return self.store.pop(key)[0]

    async def delete(self, key: str) -> int:
        existed = self._alive(key)
        self.store.pop(key, None)
        return 1 if existed else 0

    def keys(self):
        return [k for k in list(self.store) if self._alive(k)]


@pytest.fixture
def fake_redis():
    return FakeRedis()
