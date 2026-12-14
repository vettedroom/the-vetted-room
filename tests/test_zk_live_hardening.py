"""真实 zkTLS 上线加固回归：force 后门隔离 + 移动端 worker 兼容不被覆盖。

这三条约束直接对应两类真机事故：
1. 生产开着 PRIMUS_ENABLED=true 时，任何 force=1 / mock 快捷入口都必须对
   用户不可见、对代码不可达 —— 真实链路不得依赖演示后门。
2. 移动端把 pthread worker 换成 blob URL 后，Emscripten 胶水（primus_zk.js）
   重装 locateFile 时必须保留这个 blob URL；一旦冲掉，真机就静默死锁
   （calledRun 永不翻转，页面一直显示「正在加载」）。
3. diag.html 必须真正实例化 wasm 引擎（而不只是 compile），否则自检页在
   死锁设备上会误报 "prerequisites satisfied"，拿不到有效日志。
"""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "app" / "static"
PAGE_CORE = STATIC / "vendor" / "page-core"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_live_mode_hides_and_blocks_mock_bypass() -> None:
    html = _read(STATIC / "dashboard.html")
    # The bypass button must be hidden whenever live verification is enabled,
    # even if a stale mock_enabled=true survives in configuration.
    assert "if (primusCfg.enabled || !primusCfg.mock_enabled) {" in html
    # runMockIssue must hard-fail in live mode (defense in depth; server also gates).
    assert "if (primusCfg.enabled) {" in html
    assert 'throw new Error("mock_disabled_in_live_mode");' in html
    # The real verification path must never touch the force backdoor.
    real_path = html.split("async function runPrimusVerification", 1)[1].split(
        "document.getElementById(\"btnIssue\")", 1
    )[0]
    assert "force=1" not in real_path
    assert "issue-a8" not in real_path


def test_primus_zk_locate_file_preserves_blob_compat() -> None:
    js = _read(PAGE_CORE / "primus_zk.js")
    assert "__primusWorkerCompatUrl" in js, (
        "primus_zk.js must honour the host page's blob-worker compat URL"
    )
    assert 'if (path === "client_plugin.worker.js" && Module.__primusWorkerCompatUrl)' in js
    # No absolute host: a hardcoded origin breaks worker importScripts silently.
    assert "http://" not in js and "https://" not in js


def test_dashboard_mirrors_compat_url_onto_module() -> None:
    html = _read(STATIC / "dashboard.html")
    assert "M.__primusWorkerCompatUrl = primusWorkerCompatUrl;" in html
    assert "compatUrlMounted=" in html


def test_diag_actually_boots_engine_not_just_compiles() -> None:
    """The decisive fix: diag must instantiate the engine so deadlocks surface."""
    diag = _read(STATIC / "diag.html")
    markers = (
        "Engine bootstrap",          # a dedicated row in the report
        "calledRun",                 # the signal that never flips on a deadlock
        "primusZktlsInit",           # SDK readiness
        "instantiate",               # not just WebAssembly.compile
    )
    for m in markers:
        assert m in diag, f"diag.html missing live-engine marker: {m}"


def test_page_core_entry_files_not_long_cached() -> None:
    """Stale entry scripts were the root of multiple mobile deadlocks."""
    main = _read(ROOT / "app" / "main.py")
    assert "_PAGE_CORE_ENTRY_FILES" in main
    for name in ("client_plugin.js", "client_plugin.worker.js", "primus_zk.js"):
        assert f'"{name}"' in main
    assert "no-cache, must-revalidate" in main


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
