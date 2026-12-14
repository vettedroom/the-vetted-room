"""静态资源响应头测试（移动端 Worker 拒绝的真实成因）。

背景：手机上报 ``Worker script rejected`` 时，浏览器不会告诉你原因。
只有三种可能——MIME 错、CSP 拦、跨源。这里用断言把前两种钉死：
``client_plugin.worker.js`` 必须以 ``text/javascript`` 返回，且入口脚本不吃长缓存。
"""

import logging

import httpx
import pytest

from app.core.logging import configure_logging
from app.main import app

PAGE_CORE = "/static/vendor/page-core/"


async def _request(method: str, path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name",
    ["client_plugin.worker.js", "client_plugin.js", "primus_zk.js"],
)
async def test_worker_script_is_served_as_javascript(name: str):
    """浏览器只在 text/javascript（或 application/javascript）下接受 classic worker。"""
    response = await _request("GET", PAGE_CORE + name)
    assert response.status_code == 200
    content_type = response.headers["content-type"].lower()
    assert content_type.startswith("text/javascript"), content_type
    # 必须是脚本本体，不能是被 SPA 兜底吞成 HTML
    assert response.text.lstrip()[:1] != "<"


@pytest.mark.asyncio
async def test_worker_script_head_matches_get():
    """手机端 /diag 用 HEAD 探测，HEAD 与 GET 必须给出同一个 MIME。"""
    response = await _request("HEAD", PAGE_CORE + "client_plugin.worker.js")
    assert response.status_code == 200
    assert response.headers["content-type"].lower().startswith("text/javascript")


@pytest.mark.asyncio
async def test_wasm_is_served_as_application_wasm():
    response = await _request("HEAD", PAGE_CORE + "client_plugin.wasm")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/wasm"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name", ["client_plugin.worker.js", "client_plugin.js", "primus_zk.js"]
)
async def test_entry_scripts_are_not_long_cached(name: str):
    """入口脚本决定 wasm/worker 基址，被旧副本顶住会让手机端一直跑错路径。"""
    response = await _request("GET", PAGE_CORE + name)
    assert "no-cache" in response.headers.get("cache-control", "")


@pytest.mark.asyncio
async def test_wasm_still_long_cached():
    """4.8MB 的 wasm 内容稳定，仍然长缓存——别为了排障把带宽打爆。"""
    response = await _request("GET", PAGE_CORE + "client_plugin.wasm")
    assert "max-age=86400" in response.headers.get("cache-control", "")


@pytest.mark.asyncio
async def test_diag_page_is_cross_origin_isolated():
    """诊断页必须与会员中心同处隔离环境，否则测不出真实结果。"""
    for path in ("/diag", "/static/diag.html"):
        response = await _request("GET", path)
        assert response.status_code == 200
        assert response.headers["cross-origin-opener-policy"] == "same-origin"
        assert response.headers["cross-origin-embedder-policy"] == "require-corp"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name",
    ["client_plugin.worker.js", "client_plugin.js", "primus_zk.js", "client_plugin.wasm"],
)
async def test_page_core_assets_carry_coep_coop(name: str):
    """Worker 会新建 realm，不能把父文档的 COEP 降级成 unsafe-none。

    按 HTML spec（check a global object's embedder policy），worker 脚本响应
    必须自带与文档相同的 COOP/COEP。只在 HTML 上加这两个头是不够的——
    iOS Safari 与鸿蒙浏览器都会因此直接拒绝 new Worker(url)，且不报原因。
    """
    response = await _request("GET", PAGE_CORE + name)
    assert response.status_code == 200
    coep = response.headers["cross-origin-embedder-policy"]
    coop = response.headers["cross-origin-opener-policy"]
    assert coep == "require-corp"
    assert coop == "same-origin"
    # COEP 是 structured header：重复设置会拼成 "require-corp, require-corp"，
    # 解析失败后被当成 unsafe-none，反而把 worker 又挡回去。
    assert "," not in coep, coep
    assert "," not in coop, coop


@pytest.mark.asyncio
async def test_missing_script_keeps_json_content_type():
    """404 不能被钉成 text/javascript，否则排障时看到的是「脚本内容非法」。"""
    response = await _request("GET", "/static/definitely-missing.js")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")


def test_configure_logging_lets_info_through_to_root():
    """uvicorn 不管 root logger，INFO 会被 lastResort 丢掉——这正是
    ``journalctl | grep hydrated`` 一片空白的根因。"""
    configure_logging()
    root = logging.getLogger()
    assert root.handlers, "root logger 没有任何 handler，INFO 日志会凭空消失"
    assert root.level <= logging.INFO
    assert logging.getLogger("vettedroom").isEnabledFor(logging.INFO)
