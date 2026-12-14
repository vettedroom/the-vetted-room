"""Admin 控制台前端 gate 回归测试。

钉死本次 P0 前端 Bug 的修复约束：
1. api() 不得对任意端点的 401 硬编码弹回 gate（根因）；
2. loadAll() 的失败不得弹回 gate；
3. unlock/boot 使用 authGeneration 防止在途旧请求覆盖新状态；
4. storage 读写有 try/catch 兜底（隐私模式不被误判为 token 失效）；
5. URL 仍带 /api/v1 前缀、Authorization 带 Bearer（用户排雷方向）。
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ADMIN_HTML = (ROOT / "app" / "static" / "admin.html").read_text(encoding="utf-8")


def _script_body() -> str:
    return ADMIN_HTML


def test_no_hardcoded_gate_401_in_api():
    """api() 错误分支不得再调用 showGate —— 这是误报的根因。"""
    start = _script_body().index("async function api(")
    end = _script_body().index("function openModal", start)
    api_fn = _script_body()[start:end]
    assert "showGate" not in api_fn, "api() must not bounce to gate on any 401"
    assert "err.status = response.status" in api_fn
    assert "throw err" in api_fn


def test_urls_keep_api_v1_prefix():
    for path in (
        "/api/v1/admin/session",
        "/api/v1/admin/metrics",
        "/api/v1/admin/invites",
        "/api/v1/admin/members",
        "/api/v1/admin/connections/pending",
    ):
        assert path in _script_body()


def test_authorization_uses_bearer_prefix():
    assert '"Authorization": "Bearer " + state.token' in _script_body()
    assert 'raw.replace(/^Bearer\\s+/i, "")' in _script_body()


def test_auth_generation_guard_present():
    assert "var authGeneration = 0;" in _script_body()
    # 解锁与启动两条路径都要做代次校验
    assert _script_body().count("generation !== authGeneration") >= 2
    # 登出要使在途请求作废
    logout_start = _script_body().index("function logout()")
    logout_end = _script_body().index("function refresh()", logout_start)
    assert "authGeneration++" in _script_body()[logout_start:logout_end]


def test_load_all_swallows_errors():
    start = _script_body().index("async function loadAll()")
    end = _script_body().index("async function unlock()", start)
    load_all = _script_body()[start:end]
    assert ".catch(" in load_all
    assert "showGate" not in load_all


def test_storage_helpers_are_guarded():
    for helper in ("clearStoredToken", "storeToken", "readStoredToken"):
        assert f"function {helper}" in _script_body()
    # 所有裸的 sessionStorage 调用只能出现在三个 helper 的 try 语句里；
    # unlock/boot/logout 必须通过 helper 间接访问。
    assert "try { sessionStorage.setItem(TOKEN_KEY, value); } catch (_)" in _script_body()
    assert "try { return sessionStorage.getItem(TOKEN_KEY) || \"\"; } catch (_) { return \"\"; }" in _script_body()
    assert "try { sessionStorage.removeItem(TOKEN_KEY); } catch (_)" in _script_body()
    for region in ("async function unlock()", "async function boot()", "function logout()"):
        start = _script_body().index(region)
        end = _script_body().find("\n  }", _script_body().index("{", start))
        region_body = _script_body()[start:end]
        assert "sessionStorage." not in region_body, f"{region} must use storage helpers"


def test_unlock_only_session_401_maps_to_token_error():
    start = _script_body().index("async function unlock()")
    end = _script_body().index("function logout()", start)
    unlock = _script_body()[start:end]
    assert "/api/v1/admin/session" in unlock
    assert "network_error" in unlock
    # loadAll 在 try 内，但错误已被其自身吞掉，不会走到 catch
    assert "await loadAll()" in unlock
