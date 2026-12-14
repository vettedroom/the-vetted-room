"""SPA / History fallback 路由测试。

覆盖移动端直接访问子路径、刷新页面、以及 API / 静态资源不被兜底吞掉的情况。
"""

import httpx
import pytest

from app.main import app


async def _get(path: str) -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


@pytest.mark.asyncio
async def test_root_serves_index():
    response = await _get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Vetted Room" in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "marker"),
    [
        ("/directory", "Member Directory"),
        ("/members", "Member Directory"),
        ("/connections", "My Connections"),
        ("/profile", "Membership Tier"),
        ("/dashboard", "Verify Tier"),
    ],
)
async def test_dashboard_clean_urls(path: str, marker: str):
    response = await _get(path)
    assert response.status_code == 200
    assert marker in response.text


@pytest.mark.asyncio
async def test_dashboard_clean_url_keeps_cross_origin_isolation():
    response = await _get("/directory")
    assert response.headers.get("cross-origin-opener-policy") == "same-origin"
    assert response.headers.get("cross-origin-embedder-policy") == "require-corp"


@pytest.mark.asyncio
async def test_register_verify_admin_clean_urls():
    register = await _get("/register")
    verify = await _get("/verify")
    admin = await _get("/admin")
    assert register.status_code == 200 and "Identity Enrollment" in register.text
    assert verify.status_code == 200 and "Independent Verification" in verify.text
    assert admin.status_code == 200 and "ADMIN CONSOLE" in admin.text


@pytest.mark.asyncio
async def test_unknown_path_falls_back_to_index():
    response = await _get("/some/deep/client/route")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Verification-Based Private Network" in response.text


@pytest.mark.asyncio
async def test_api_paths_never_fall_back_to_html():
    response = await _get("/api/v1/does-not-exist")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert response.json() == {"detail": "Not Found"}


@pytest.mark.asyncio
async def test_static_and_status_paths_do_not_fall_back():
    static = await _get("/static/does-not-exist.js")
    # 状态列表只发布了 /status/1，其余 /status/* 必须仍是 JSON 404
    status = await _get("/status/2")
    favicon = await _get("/favicon.ico")
    for response in (static, status, favicon):
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/json")


@pytest.mark.asyncio
async def test_head_requests_are_supported():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        page = await client.head("/directory")
        probe = await client.head("/health")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert probe.status_code == 200


@pytest.mark.asyncio
async def test_health_is_not_shadowed():
    response = await _get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
