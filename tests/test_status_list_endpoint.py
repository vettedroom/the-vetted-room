"""GET /status/1 状态列表发布端点测试。

对外契约（第三方验签器按此抓取）：
- Content-Type: application/statuslist+jwt
- 体是签名过的 JWT，payload.status_list.lst 解压后全 0（STATUS_VALID）
- 允许跨源抓取且禁止缓存（撤销必须立即可见）
"""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from openvc.keys import P256SigningKey
from openvc.status import decode_status_list

from app.core.config import settings
from app.crypto.credential_issuer import build_issuer_did
from app.crypto.status_list import configure_status_list, reset_status_list
from app.main import app


@pytest.fixture(autouse=True)
def _configured_status_list():
    """Self-contained setup.

    These tests publish the process-wide status list singleton. Historically
    they silently relied on whichever test module happened to run before them
    leaving a configured singleton behind. A newer module (refund closure)
    resets that singleton on teardown, which breaks that assumption. Configure
    a fresh, all-zero list here so the result no longer depends on test order.
    """
    reset_status_list()
    key = P256SigningKey.generate("0")
    configure_status_list(
        signing_key=key,
        issuer=build_issuer_did(key),
        uri=settings.STATUS_LIST_URI,
        size=128,
    )


async def _get(path: str, method: str = "GET") -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path)


def _payload(token: str) -> dict:
    segment = token.split(".")[1]
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


@pytest.mark.asyncio
async def test_status_list_is_published_as_signed_token():
    response = await _get("/status/1")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/statuslist+jwt"

    token = response.text
    assert token.count(".") == 2  # compact JWS

    claims = _payload(token)
    assert claims["sub"] == settings.STATUS_LIST_URI
    assert claims["status_list"]["bits"] == 1
    assert isinstance(claims["iat"], int)
    # 发行人是 did:jwk，外部验签器据此取公钥
    assert claims["iss"].startswith("did:jwk:")


@pytest.mark.asyncio
async def test_status_list_bits_are_all_zero_meaning_valid():
    response = await _get("/status/1")
    claims = _payload(response.text)
    packed = decode_status_list(claims["status_list"]["lst"])
    assert packed  # 非空位图
    assert set(packed) == {0}, "all bits must be 0 (STATUS_VALID) before any revocation"


@pytest.mark.asyncio
async def test_status_list_is_cross_origin_readable_and_not_cached():
    response = await _get("/status/1")
    assert response.headers["access-control-allow-origin"] == "*"
    assert response.headers["cross-origin-resource-policy"] == "cross-origin"
    cache_control = response.headers["cache-control"]
    assert "no-store" in cache_control
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.asyncio
async def test_status_list_supports_head_and_options():
    head = await _get("/status/1", "HEAD")
    assert head.status_code == 200
    assert head.headers["content-type"] == "application/statuslist+jwt"
    assert head.text == ""

    options = await _get("/status/1", "OPTIONS")
    assert options.status_code == 204
    assert options.headers["access-control-allow-origin"] == "*"


@pytest.mark.asyncio
async def test_status_list_meta_exposes_no_secrets():
    response = await _get("/status/1/meta")
    assert response.status_code == 200
    body = response.json()
    assert body["uri"] == settings.STATUS_LIST_URI
    assert body["bits"] == 1
    assert body["size"] > 0
    assert body["allocated"] >= 0
    assert set(body) == {"uri", "issuer", "size", "bits", "allocated", "durable"}
    # 绝不能出现密钥材料
    text = json.dumps(body).lower()
    for forbidden in ("private", "pem", "secret", "d="):
        assert forbidden not in text
