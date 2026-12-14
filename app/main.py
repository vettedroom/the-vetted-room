"""Vetted Room FastAPI 应用入口。

仅负责应用初始化与路由挂载，不包含任何业务逻辑。
"""

from contextlib import asynccontextmanager
from pathlib import Path
import logging
import mimetypes

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.health import router as readiness_router
from app.api.v1 import router as v1_router
from app.api.v1.admin import AdminAuthError
from app.api.v1.node import NodeAuthError
from app.api.status import router as status_router
from app.core.config import is_production, settings
from app.core.logging import configure_logging
from app.core.rate_limit import RateLimitMiddleware
from app.crypto.issuer_context import get_issuer_context
from app.crypto.status_list import hydrate_status_list
from app.db.redis_client import close_redis
from app.payments.paddle_client import webhook_secret_configured
from app.db.session import AsyncSessionLocal

# 必须在任何 logger 落地之前执行：uvicorn 不会配置 root logger，
# 我们的 vettedroom.* INFO 日志默认会被静默丢弃（详见 app/core/logging.py）。
configure_logging()

# 显式登记关键 MIME：部分精简版 Linux 镜像的 /etc/mime.types 缺少 .wasm / .mjs，
# 会被 StaticFiles 当成 application/octet-stream。
# - .wasm 类型错误会让 instantiateStreaming 直接失败；
# - .js 类型错误会让 new Worker(url) 被浏览器拒绝（且报错不透出）。
# 两者在手机上都会表现为「一直加载」，所以在进程启动时就钉死。
mimetypes.add_type("application/wasm", ".wasm")
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/javascript", ".mjs")

logger = logging.getLogger("vettedroom.app")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期：启动时还原状态列表，退出时释放 Redis 连接池。"""
    _warn_about_release_flags()
    await _bootstrap_status_list()
    yield
    await close_redis()


def _warn_about_release_flags() -> None:
    """把「演示期配置」显式写进启动日志，避免带着后门切换 Live。

    生产环境仍开着 Mock 开关记 ERROR（会触发告警通道）；付费发 A8 开关
    非空一律记 WARNING，提醒切 Live 前清空。日志不含任何密钥。
    """
    prod = is_production()
    mock_flags = [
        name
        for name, on in (
            ("ENABLE_MOCK_DEMO", settings.ENABLE_MOCK_DEMO),
            ("ALLOW_MOCK", settings.ALLOW_MOCK),
        )
        if on
    ]
    if prod and mock_flags:
        logger.error(
            "MOCK BACKDOOR FLAGS ARE SET IN PRODUCTION | flags=%s | "
            "the demo channel is force-disabled; clear these flags before go-live",
            ",".join(mock_flags),
        )
    elif mock_flags:
        logger.warning(
            "mock/demo channel enabled | environment=%s flags=%s",
            settings.ENVIRONMENT or "auto(test-key)",
            ",".join(mock_flags),
        )

    # Defensive check for the retired Creem demo switch. It was physically
    # removed from .env before the Paddle migration; if it ever comes back
    # (old backup restored, template copied), fail loudly at boot.
    legacy_grant = (settings.CREEM_GRANT_TIER_ON_PAYMENT or "").strip()
    if legacy_grant:
        logger.error(
            "LEGACY PAYMENT-TO-TIER SWITCH IS SET | value=%s | payment must "
            "never issue A8/A9 credentials; clear it immediately",
            legacy_grant,
        )

    if is_production() and not (settings.PADDLE_API_KEY or "").strip():
        logger.warning(
            "production mode but PADDLE_API_KEY is empty | billing is disabled; "
            "check .env after switching payment providers"
        )

    # A missing webhook secret is silent at runtime (Paddle just gets 400s),
    # so make it loud at boot. The resolver covers empty env overrides and
    # duplicate .env keys; if it still reports empty, no event can be accepted.
    if is_production() and not webhook_secret_configured():
        logger.error(
            "PADDLE WEBHOOK SECRET MISSING IN PRODUCTION | every signed event "
            "will be rejected as invalid_signature; check .env for duplicate "
            "PADDLE_WEBHOOK_SECRET lines or an empty systemd environment override"
        )


async def _bootstrap_status_list() -> None:
    """把状态列表位图与索引分配从数据库还原到内存缓存。

    必须在接受请求之前完成：否则进程重启后内存位图是空的，
    已撤销的凭证会重新被判为有效，新签发的凭证也会从 0 开始撞号。

    失败时**不阻塞启动**（保持内存模式降级），但会打 ERROR 日志——
    此时 /status/1 仍可访问，只是撤销状态不完整，需立刻排查数据库连接。
    """
    try:
        get_issuer_context()  # 先装好签名密钥与位图骨架
        async with AsyncSessionLocal() as db:
            info = await hydrate_status_list(db)
            await db.commit()
        logger.info(
            "status list hydrated | durable=%s allocated=%s credentials=%s "
            "backfilled=%s size=%s skipped=%s",
            info.get("durable"),
            info.get("allocated"),
            info.get("credentials"),
            info.get("backfilled"),
            info.get("size"),
            info.get("skipped_out_of_range"),
        )
    except Exception:  # noqa: BLE001 - 降级启动：宁可服务可用，不可启动失败
        logger.exception(
            "status list hydration failed; falling back to in-memory bitmap "
            "(revocations will NOT survive a restart until this is fixed)"
        )


app = FastAPI(title="Vetted Room", version="0.1.0", lifespan=lifespan)

# 限流必须在最外层：注册/验签接口的恶意流量要在路由解析、请求体读取之前
# 就被掐掉。这里先于 @app.middleware 注册，保证它在中间件栈的最外层。
app.add_middleware(RateLimitMiddleware)

# 需要跨源隔离的页面：会员中心及其干净 URL 别名。
# Page Core 的 wasm 使用 SharedArrayBuffer，缺少 COOP/COEP 会直接初始化失败。
_ISOLATED_PATHS = {
    "/static/dashboard.html",
    "/dashboard",
    "/members",
    "/directory",
    "/connections",
    "/profile",
    # 设备自检页必须与会员中心同处一个跨源隔离环境，否则测不出真实结果。
    "/static/diag.html",
    "/diag",
    "/diagnostics",
}

# Page Core 的四件套：体积大、内容不变，允许长缓存；同时允许跨源嵌入，
# 避免任何 COEP 页面（含未来第三方验签器）引用时被判为不可嵌入资源。
_PAGE_CORE_PREFIX = "/static/vendor/page-core/"

# 入口脚本：决定 wasm 与 pthread worker 的加载基址（见 primus_zk.js）。
# 历史上正是这几个文件被旧副本顶住，导致手机端一直跑到错误路径上，
# 所以它们不进长缓存，每次回源校验（304 成本可忽略）。
_PAGE_CORE_ENTRY_FILES = frozenset(
    {"client_plugin.js", "client_plugin.worker.js", "primus_zk.js"}
)

# 注意不能只判断 .js：".json" 不匹配，但 ".mjs" 需要单独列出。
_SCRIPT_SUFFIXES = (".js", ".mjs")


@app.middleware("http")
async def page_core_isolation_headers(request: Request, call_next):
    """移动端 Page Core SDK 的 wasm 使用 SharedArrayBuffer。

    只有会员中心页需要跨源隔离；只给该页注入 COOP/COEP，避免影响注册/验签页
    加载第三方字体等资源。页面内所有脚本与字体均已本地化或以 CORS 方式引入。
    """
    response = await call_next(request)
    path = request.url.path.rstrip("/") or "/"
    leaf = path.rsplit("/", 1)[-1]

    if path in _ISOLATED_PATHS:
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"

    # MIME 兜底：StaticFiles 依赖系统 mime 库，精简镜像/容器里 .js 可能被认成
    # text/plain，.wasm 被认成 application/octet-stream。两种错误的后果不同：
    #   - wasm 类型错 -> instantiateStreaming 直接失败；
    #   - js 类型错   -> new Worker(url) 被浏览器拒绝，且手机上不吐任何错误信息，
    #                    只表现为「Worker script rejected」。
    # 所以在响应出口处再钉一次，不依赖 /etc/mime.types 或上游代理。
    if response.status_code < 400:
        if leaf.endswith(_SCRIPT_SUFFIXES):
            response.headers["Content-Type"] = "text/javascript; charset=utf-8"
        elif leaf.endswith(".wasm"):
            response.headers["Content-Type"] = "application/wasm"

    if path.startswith(_PAGE_CORE_PREFIX):
        # Worker 会创建一个**新的 realm**。按 HTML spec 的
        # "check a global object's embedder policy"，worker 不能把父文档的
        # COEP: require-corp "降级"成 unsafe-none —— 所以 worker 脚本响应
        # 自己必须带同样的 COOP/COEP，否则 new Worker(url) 直接被拒，
        # 且 iOS Safari / 鸿蒙浏览器不会吐出任何错误信息。
        # 参考：https://html.spec.whatwg.org/multipage/origin.html#check-a-global-object's-embedder-policy
        #       https://bugs.webkit.org/show_bug.cgi?id=261734
        # 只给 HTML 文档加这两个头是不够的 —— 这正是两台手机同时踩中的坑。
        # 注意：必须一次赋值，重复 add_header 会拼成 "require-corp, require-corp"，
        # structured header 解析失败后会被当成 unsafe-none，反而更糟。
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        if leaf in _PAGE_CORE_ENTRY_FILES:
            response.headers["Cache-Control"] = "no-cache, must-revalidate"
        else:
            response.headers.setdefault(
                "Cache-Control", "public, max-age=86400, stale-while-revalidate=604800"
            )
    return response


@app.exception_handler(AdminAuthError)
async def admin_auth_error_handler(_: Request, exc: AdminAuthError) -> JSONResponse:
    """后台鉴权错误与业务接口保持同一格式：{"error": code}。"""
    return JSONResponse(status_code=exc.status_code, content={"error": exc.code})


@app.exception_handler(NodeAuthError)
async def node_auth_error_handler(_: Request, exc: NodeAuthError) -> JSONResponse:
    """Node Portal 鉴权错误沿用同一错误格式，不泄漏节点名单。"""
    return JSONResponse(status_code=exc.status_code, content={"error": exc.code})


# 挂载 /api/v1 业务路由
app.include_router(v1_router)
# 公开状态列表（/status/1）：必须挂在 SPA 兜底之前，否则会被 /status 前缀的
# JSON 404 规则抢先命中。第三方验签器据此检查凭证是否被撤销。
app.include_router(status_router)
# 就绪探针（/health/ready）：同样必须在 SPA 兜底之前注册，否则 /health 前缀
# 会被兜底规则当成 JSON 404，UptimeRobot 会一直收到 404。
app.include_router(readiness_router)

# 阶段 6：验签页面（纯静态，不依赖登录态）
_STATIC_DIR = Path(__file__).resolve().parent / "static"
if _STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=_STATIC_DIR, html=True), name="static")


@app.api_route("/health", methods=["GET", "HEAD"])
async def health() -> dict[str, str]:
    """根级存活探针（Kubernetes liveness probe）。"""
    return {"status": "ok"}


@app.api_route("/health/", methods=["GET", "HEAD"], include_in_schema=False)
async def health_with_slash() -> dict[str, str]:
    """兼容带尾斜杠的探针地址，避免被 SPA 兜底吞掉。"""
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# Pricing page (Paddle merchant review)
# ---------------------------------------------------------------------------
# Paddle's review form asks for a dedicated "Pricing page" URL and rejects the
# homepage. Register a real route here, ahead of the SPA fallback below, so a
# crawler gets a static HTML document with the price in plain text. No session,
# cookie, or JavaScript is needed to read it.
@app.api_route("/pricing", methods=["GET", "HEAD"], response_model=None)
@app.api_route("/pricing/", methods=["GET", "HEAD"], include_in_schema=False, response_model=None)
async def pricing_page() -> FileResponse:
    """Public, unauthenticated pricing page for checkout and merchant review."""
    return FileResponse(
        _STATIC_DIR / "pricing.html",
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store, must-revalidate"},
    )


# ---------------------------------------------------------------------------
# SPA / History fallback
# ---------------------------------------------------------------------------
# 页面本身是静态 HTML，但对外使用干净 URL（/directory、/dashboard …）。
# 规则：
#   1. 已知路径 -> 对应页面；
#   2. 其他无扩展名的非 API 路径 -> index.html，交给前端接管；
#   3. /api、/static、/status 以及带扩展名的资源始终返回 JSON 404，绝不返回 HTML。
_PAGE_BY_PATH = {
    "": "index.html",
    "index.html": "index.html",
    "register": "register.html",
    "enroll": "register.html",
    "dashboard": "dashboard.html",
    "members": "dashboard.html",
    "directory": "dashboard.html",
    "connections": "dashboard.html",
    "profile": "dashboard.html",
    "verify": "verify.html",
    "admin": "admin.html",
    "billing": "billing.html",
    "diag": "diag.html",
    "diagnostics": "diag.html",
    # Paddle merchant review requires live, publicly reachable policy pages.
    # Register them explicitly: the fallback below would otherwise serve
    # index.html for these URLs and the reviewer would see the landing page.
    "privacy": "privacy.html",
    "terms": "terms.html",
    "refund": "refund.html",
    # Public trust page: an unauthenticated, English-only overview of the
    # mission and the zkTLS technology. Reviewers and investors open /about
    # directly, so it must not fall through to the SPA landing page.
    "about": "about.html",
    # The explicit /pricing route above wins; keep the fallback mapping in sync
    # so a future route-order change cannot silently serve the landing page.
    "pricing": "pricing.html",
    # Dodo Payments sandbox test channel. Registered explicitly so a direct
    # visit to /dodo never falls through to the landing page (same reason as
    # the compliance / pricing pages above).
    "dodo": "dodo.html",
}

def _not_found() -> JSONResponse:
    return JSONResponse({"detail": "Not Found"}, status_code=404)


@app.api_route("/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False, response_model=None)
async def spa_fallback(full_path: str):
    """把非 API 请求交给前端，避免刷新子页面时返回 {"detail": "Not Found"}。"""
    path = full_path.strip("/")

    if path.split("/", 1)[0] in {"api", "static", "status", "health"}:
        return _not_found()

    last_segment = path.rsplit("/", 1)[-1] if path else ""
    if "." in last_segment and not last_segment.endswith(".html"):
        return _not_found()

    page = _PAGE_BY_PATH.get(path)
    if page is None and last_segment.endswith(".html"):
        page = _PAGE_BY_PATH.get(last_segment)
    if page is None:
        page = "index.html"
    target = (_STATIC_DIR / page).resolve()
    try:
        target.relative_to(_STATIC_DIR.resolve())
    except ValueError:
        return _not_found()
    if not target.is_file():
        return _not_found()

    return FileResponse(
        target,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store, must-revalidate"},
    )
