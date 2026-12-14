"""健康检查：存活探针 + 就绪探针。

- ``/health``（main.py 已有）：极轻，只证明进程活着，永远不查外部依赖。
  Kubernetes liveness / 负载均衡器用这个，避免「DB 慢 -> 探针超时 -> 重启 ->
  更多连接」的故障放大。
- ``/health/ready``：真正检查依赖（数据库、缓存、状态列表），UptimeRobot 用这个。
  任一组件异常返回 503 + {"status":"degraded"}，让监控立刻报警。

安全：只返回组件名与 ok/degraded 布尔，**不返回连接串、版本号、密钥、
主机名、行数**——这个接口是公开的，不能成为信息泄露面。
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.redis_client import get_redis_client
from app.db.session import get_db

router = APIRouter()
logger = logging.getLogger("vettedroom.health")


async def _check_database(db: AsyncSession) -> str:
    try:
        await db.execute(text("SELECT 1"))
        return "ok"
    except Exception:  # noqa: BLE001 - 探针不抛异常，只报状态
        logger.exception("readiness check: database unreachable")
        return "error"


async def _check_cache() -> str:
    try:
        client = get_redis_client()
        await client.set("health:probe", b"1", ex=5)
        return "ok"
    except Exception:  # noqa: BLE001
        logger.exception("readiness check: cache unreachable")
        return "error"


def _check_status_list() -> str:
    try:
        from app.crypto.status_list import status_list_info

        info = status_list_info()
        # durable=False 说明启动时 hydrate 失败，撤销状态重启即丢，必须报警。
        return "ok" if info.get("durable") else "degraded"
    except Exception:  # noqa: BLE001
        logger.exception("readiness check: status list unavailable")
        return "error"


@router.api_route("/health/ready", methods=["GET", "HEAD"], include_in_schema=False)
async def readiness(db: AsyncSession = Depends(get_db)) -> JSONResponse:
    """供 UptimeRobot / 负载均衡器使用的就绪探针。"""
    checks: dict[str, Any] = {
        "database": await _check_database(db),
        "cache": await _check_cache(),
        "status_list": _check_status_list(),
    }
    healthy = all(value == "ok" for value in checks.values())
    return JSONResponse(
        status_code=200 if healthy else 503,
        content={"status": "ok" if healthy else "degraded", "checks": checks},
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


__all__ = ["router"]
