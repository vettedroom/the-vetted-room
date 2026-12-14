"""移动端 zkTLS 引擎加载链路测试。

这组用例锁死一条纪律：Page Core 的四件套只能同源相对路径引用。
一旦有人把域名写回代码，worker 会静默失败（importScripts 的 NetworkError
不冒泡到页面），手机端就退回「一直加载」的死锁。
"""

import re
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from app.main import app

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "app" / "static"
PAGE_CORE = STATIC / "vendor" / "page-core"


async def _get(path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/diag", "/diagnostics", "/static/diag.html"])
async def test_diag_page_is_served_and_isolated(path: str):
    response = await _get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Device Diagnostics" in response.text
    # 自检页必须与会员中心同处跨源隔离环境，否则 SharedArrayBuffer 检查没有意义。
    assert response.headers["cross-origin-opener-policy"] == "same-origin"
    assert response.headers["cross-origin-embedder-policy"] == "require-corp"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("primus_zk.js", "javascript"),
        ("client_plugin.js", "javascript"),
        ("client_plugin.worker.js", "javascript"),
        ("client_plugin.wasm", "application/wasm"),
    ],
)
async def test_page_core_assets_are_served_with_correct_type(name: str, expected: str):
    response = await _get(f"/static/vendor/page-core/{name}")
    assert response.status_code == 200
    assert expected in response.headers["content-type"]
    # COEP 页面引用时需要明确的可嵌入声明。
    assert response.headers.get("cross-origin-resource-policy") == "cross-origin"
    cache = response.headers.get("cache-control", "")
    if name == "client_plugin.wasm":
        # 4.8 MB 且内容稳定，长缓存（手机弱网二次加载）。
        assert "max-age" in cache
    else:
        # 入口脚本决定 wasm/worker 基址，必须每次回源校验：被旧副本顶住时
        # 手机端会一直跑到错误的 worker 路径上，且错误信息不透出。
        assert "no-cache" in cache


@pytest.mark.asyncio
async def test_wasm_body_starts_with_wasm_magic():
    """代理返回 200 + HTML 错误页是最阴的一类失败：magic 检查能立刻抓到。"""
    response = await _get("/static/vendor/page-core/client_plugin.wasm")
    assert response.content[:4] == b"\x00asm"


def test_no_hardcoded_host_in_client_assets():
    for name in ("dashboard.html", "diag.html"):
        text = (STATIC / name).read_text(encoding="utf-8")
        assert "thevettedroom.com" not in text, f"{name} 里仍有写死域名"
    for name in ("primus_zk.js", "client_plugin.js", "client_plugin.worker.js"):
        text = (PAGE_CORE / name).read_text(encoding="utf-8", errors="replace")
        assert "thevettedroom.com" not in text, f"{name} 里仍有写死域名"


def test_dashboard_loader_contract():
    html = (STATIC / "dashboard.html").read_text(encoding="utf-8")
    # 同源相对基址
    assert 'var PRIMUS_BASE = "/static/vendor/page-core/"' in html
    # 预取 + magic 校验 + worker 探针，缺一不可
    for marker in ("prefetchWasm", "assertWasmBinary", "probeWorker", "watchPthreadWorkers", "primusSnapshot"):
        assert marker in html, f"dashboard.html 缺少 {marker}"
    # 引擎启动期间绝不能弹模态框：alert 会阻塞主线程，把 wasm 实例化饿死。
    assert "window.alert(" not in html


def test_no_page_depends_on_tailwind_cdn():
    for path in STATIC.glob("*.html"):
        text = path.read_text(encoding="utf-8")
        assert "cdn.tailwindcss.com" not in text, f"{path.name} 仍从 CDN 取 Tailwind"
        if "tailwind" in text:
            assert "/static/vendor/tailwind.3.4.17.js" in text, f"{path.name} 未指向本地 Tailwind"


def test_backup_script_detects_both_engines():
    script = (Path(__file__).resolve().parent.parent / "scripts" / "backup.sh").read_text(encoding="utf-8")
    assert "pg_dump" in script and "--format=custom" in script
    assert ".backup" in script and "integrity_check" in script
    assert "pg_restore --list" in script
    # KEK 在 .env 里，单独归档否则 dump 无法恢复凭证
    assert "KEK" in script


@pytest.mark.asyncio
async def test_page_core_assets_answer_head():
    """加载器用 HEAD 做预检：HEAD 必须 200，否则手机端会在预检阶段就失败。"""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for name in ("primus_zk.js", "client_plugin.js", "client_plugin.worker.js", "client_plugin.wasm"):
            response = await client.head(f"/static/vendor/page-core/{name}")
            assert response.status_code == 200, name


def test_loader_selftest_harness_passes():
    """真实加载器逻辑的 Node 仿真：同源改写、magic 校验、worker 探针、超时快照。"""
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    script = ROOT / "scripts" / "loader_selftest.mjs"
    proc = subprocess.run(
        [node, str(script)], capture_output=True, text=True, cwd=str(ROOT), timeout=120
    )
    assert proc.returncode == 0, (proc.stdout[-2000:] + proc.stderr[-2000:])
    assert "ALL LOADER CHECKS PASSED" in proc.stdout
