"""API v1 路由汇总。"""

from fastapi import APIRouter

from app.api.v1.admin import router as admin_router
from app.api.v1.billing import router as billing_router
from app.api.v1.connection import router as connection_router
from app.api.v1.credential import router as credential_router
from app.api.v1.demo import router as demo_router  # 临时演示接口，上线前移除
from app.api.v1.dodo_billing import router as dodo_router  # 独立测试通道，不动 Paddle
from app.api.v1.health import router as health_router
from app.api.v1.invite import router as invite_router
from app.api.v1.me import router as me_router
from app.api.v1.members import router as members_router
from app.api.v1.node import router as node_router
from app.api.v1.passkey import router as passkey_router
from app.api.v1.pricing import router as pricing_router
from app.api.v1.primus import router as primus_router
from app.api.v1.user import router as user_router
from app.api.verify_callback import router as verify_callback_router

router = APIRouter(prefix="/api/v1")
router.include_router(health_router)
router.include_router(invite_router)
router.include_router(user_router)
router.include_router(passkey_router)
router.include_router(pricing_router)
router.include_router(primus_router)
router.include_router(verify_callback_router)
router.include_router(credential_router)
router.include_router(demo_router)  # 临时演示接口，上线前移除
router.include_router(me_router)
router.include_router(members_router)
router.include_router(node_router)
router.include_router(connection_router)
router.include_router(admin_router)
router.include_router(billing_router)
router.include_router(dodo_router)

__all__ = ["router"]
