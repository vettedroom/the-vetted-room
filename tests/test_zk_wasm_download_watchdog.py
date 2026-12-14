"""Regression guards for the mobile "Preparing the local proving engine (99%)" stall.

The stall happens BEFORE WebAssembly.instantiate: the wasm stream's read()
never settles, progress is clamped at 99%, and no error/cancellation occurs.
These checks keep the download watchdog, the cancellation path and the
compressed-length progress fix in place.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "app" / "static" / "dashboard.html"
SELFTEST = ROOT / "scripts" / "loader_selftest.mjs"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_wasm_stream_has_both_stall_and_total_watchdogs() -> None:
    html = _read(DASHBOARD)
    assert "var PRIMUS_WASM_STALL_MS = 30000;" in html
    assert "var PRIMUS_WASM_TOTAL_MS = 120000;" in html
    assert "armStall();" in html
    assert "Promise.race([pump, watchdog])" in html


def test_stalled_stream_is_cancelled_and_reported() -> None:
    html = _read(DASHBOARD)
    assert "try { reader.cancel(new Error(kind)); } catch (_) {}" in html
    assert 'watchdogReject(primusFatal("primus_wasm_download_" + kind, detail));' in html
    # The user-facing card must name the precise failure code, not just 99%.
    assert '"Failure " + code + ". Open /diag on this device' in html


def test_compressed_length_does_not_present_a_false_percentage() -> None:
    html = _read(DASHBOARD)
    assert 'String(resp.headers.get("content-encoding") || "").toLowerCase()' in html
    assert "var reportableTotal = !encoding && total > 0 ? total : 0;" in html
    assert "onProgress(received, reportableTotal);" in html


def test_snapshot_exposes_download_accounting() -> None:
    html = _read(DASHBOARD)
    for marker in ("wasmReceived=", "wasmTotal=", "wasmEncoding="):
        assert marker in html, f"missing diagnostic marker: {marker}"


def test_diag_wasm_download_cannot_hang_forever() -> None:
    diag = _read(ROOT / "app" / "static" / "diag.html")
    assert "function withDiagTimeout(promise, ms, label)" in diag
    assert 'withDiagTimeout(\n        fetch(BASE + "client_plugin.wasm"' in diag
    assert 'withDiagTimeout(resp.arrayBuffer(), 120000' in diag


def test_engine_abort_is_fatal_without_waiting_for_the_full_budget() -> None:
    html = _read(DASHBOARD)
    assert 'primusEngine.abortReason = String(what || "abort");' in html
    assert 'throw primusFatal("primus_engine_aborted",' in html
    assert "if (primusEngine.abortReason) {" in html
    assert '"abort=" + primusEngine.abortReason.slice(0, 160)' in html


def test_streaming_compilation_is_the_default_boot_path() -> None:
    html = _read(DASHBOARD)
    assert 'typeof WebAssembly.instantiateStreaming === "function"' in html
    assert 'primusEngine.compileMode = "streaming";' in html
    # A prefetched binary must never be attached on the streaming path: it
    # disables Emscripten's own instantiateStreaming and forces a second
    # full-size JS buffer (the low-end mobile OOM path).
    assert "if (wasmBinary) M.wasmBinary = wasmBinary;" in html
    assert 'delete M.wasmBinary' in html
    assert "if (canStream) {" in html
    assert "} else {" in html


def test_bundle_import_is_inside_the_diagnosed_guard() -> None:
    html = _read(DASHBOARD)
    loader = html.split("async function loadPageCoreSdk()", 1)[1].split(
        "async function runPageCoreProof", 1
    )[0]
    assert "return await loadPrimusSdk(" in loader
    assert "rememberPrimusDiag(code, e);" in loader
    for code in (
        "primus_sdk_bundle_syntax",
        "primus_sdk_bundle_network",
        "primus_sdk_bundle_mime",
        "primus_sdk_export_missing",
        "primus_engine_oom",
        "primus_wasm_compile_failed",
    ):
        assert code in html, f"missing precise error code: {code}"


def test_diag_reports_streaming_bundle_and_browser_errors() -> None:
    diag = _read(ROOT / "app" / "static" / "diag.html")
    for marker in (
        "Streaming compilation (instantiateStreaming)",
        "SDK bundle import + exported constructor",
        'window.addEventListener("unhandledrejection"',
        "browser-level errors",
        "lines.push(\"  stack    \"",
        "navigator.deviceMemory",
        "performance.memory.usedJSHeapSize",
    ):
        assert marker in diag, f"diag.html missing: {marker}"


def test_extreme_simulation_covers_all_failure_domains() -> None:
    js = _read(ROOT / "scripts" / "extreme_mobile_sim.mjs")
    for scenario in (
        "low_ram_oom",
        "slow3g_connection_drop",
        "slow3g_stalled_last_chunk",
        "mime_html_error_page",
        "cors_fetch_blocked",
        "wasm_compile_failure",
        "sdk_bundle_syntax_error",
        "sdk_bundle_network_error",
    ):
        assert f'"{scenario}"' in js, f"missing extreme scenario: {scenario}"
    assert "ALL EXTREME SCENARIOS REPORTED PRECISE CODES" in js


def test_loader_selftest_exercises_the_deadlock() -> None:
    js = _read(SELFTEST)
    assert "stalled wasm stream fails instead of hanging at 99%" in js
    assert "stalled wasm stream is cancelled" in js
    assert "compressed wasm does not report a false percentage" in js
    assert "engine abort fails fast" in js
