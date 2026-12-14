"""公开的状态列表发布端点（供第三方验签器抓取）。

GET /status/1 返回 IETF Token Status List（draft-ietf-oauth-status-list）：
一个已签名的 JWT，Content-Type 为 application/statuslist+jwt，
payload.status_list.lst 是 zlib 压缩 + base64url 编码的位图。

默认全 0（STATUS_VALID = 0），表示所有已签发凭证均有效；调用
revoke_status_index() 后对应位翻转为 1 并立即重签 token，第三方抓取即可感知。

隐私：该端点只发布位图与发行人 did:jwk，不含任何会员身份、资产或凭证内容。
可被不同源页面 fetch，因此显式带上 CORS / CORP 头。
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from app.crypto.issuer_context import get_issuer_context
from app.crypto.status_list import status_list_info, status_list_token

logger = logging.getLogger(__name__)

router = APIRouter(tags=["status"])

_STATUS_MEDIA_TYPE = "application/statuslist+jwt"


def _headers() -> dict[str, str]:
    return {
        # 状态列表会随撤销实时变化，禁止 CDN / 浏览器缓存旧结果。
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        # 外部验签器可能从不同源（甚至是 COEP 隔离页面）抓取。
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Cross-Origin-Resource-Policy": "cross-origin",
        "X-Content-Type-Options": "nosniff",
    }


@router.api_route(
    "/status/1", methods=["GET", "HEAD", "OPTIONS"], include_in_schema=False, response_model=None
)
async def public_status_list(request: Request) -> Response:
    """发布当前状态列表 token；进程重启后首次访问会惰性初始化。"""
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=_headers())
    try:
        get_issuer_context()  # lru_cache：仅首次调用时 configure_status_list
        token = status_list_token()
    except Exception:  # noqa: BLE001 - 不向外部暴露内部异常
        logger.exception("status list unavailable")
        return JSONResponse(
            status_code=503,
            content={"error": "status_list_unavailable"},
            headers={"Cache-Control": "no-store", "Retry-After": "30"},
        )

    if not token:
        return JSONResponse(
            status_code=503,
            content={"error": "status_list_unavailable"},
            headers={"Cache-Control": "no-store"},
        )

    if request.method == "HEAD":
        return Response(status_code=200, media_type=_STATUS_MEDIA_TYPE, headers=_headers())
    return Response(content=token, media_type=_STATUS_MEDIA_TYPE, headers=_headers())


@router.get("/status/1/meta", include_in_schema=False)
async def public_status_list_meta() -> Response:
    """便于运维自检的公开元信息（不含密钥、不含会员数据）。"""
    try:
        get_issuer_context()
        info = status_list_info()
    except Exception:  # noqa: BLE001
        logger.exception("status list metadata unavailable")
        return JSONResponse(
            status_code=503,
            content={"error": "status_list_unavailable"},
            headers={"Cache-Control": "no-store"},
        )
    return JSONResponse(status_code=200, content=info, headers=_headers())


__all__ = ["router", "public_status_list"]
