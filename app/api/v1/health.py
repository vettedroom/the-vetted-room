"""健康检查路由实现（业务监控用途）。"""

from fastapi import APIRouter

router = APIRouter()


@router.get("/health")
async def health() -> dict[str, str]:
    """业务监控探针。"""
    return {"status": "ok"}
