"""Creem 网关 HTTP 契约测试（离线 fake，不发起真实外联）。"""

from __future__ import annotations

import pytest

import app.payments.creem_client as cc
from app.core.config import settings
from app.payments.creem_client import CreemGatewayError, create_checkout


class _Response:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self._payload = payload
        self.status_code = status

    def json(self) -> dict:
        return self._payload


class _AsyncClient:
    def __init__(self, response: _Response, calls: list) -> None:
        self._response = response
        self._calls = calls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def post(self, url, json=None, headers=None):
        self._calls.append((url, json, headers))
        return self._response


def _patch_client(monkeypatch, response: _Response, calls: list) -> None:
    monkeypatch.setattr(
        cc.httpx, "AsyncClient", lambda **kw: _AsyncClient(response, calls)
    )


@pytest.mark.asyncio
async def test_create_checkout_uses_test_gateway_and_creem_contract(monkeypatch):
    monkeypatch.setattr(settings, "CREEM_API_KEY", "creem_test_local")
    monkeypatch.setattr(settings, "CREEM_API_BASE", "")
    calls: list = []
    _patch_client(
        monkeypatch,
        _Response(
            {
                "id": "ch_abc",
                "checkout_url": "https://checkout.creem.io/test/ch_abc",
                "request_id": "req_abc",
                "mode": "test",
            }
        ),
        calls,
    )

    result = await create_checkout(
        user_id="user-1",
        product_id="prod_abc",
        request_id="req_abc",
        success_url="https://thevettedroom.com/dashboard",
    )

    assert result["id"] == "ch_abc"
    assert result["url"].startswith("https://")
    assert calls[0][0] == "https://test-api.creem.io/v1/checkouts"
    body, headers = calls[0][1], calls[0][2]
    assert body["product_id"] == "prod_abc"
    assert body["request_id"] == "req_abc"
    assert body["success_url"] == "https://thevettedroom.com/dashboard"
    assert body["metadata"] == {"user_id": "user-1"}
    assert "email" not in body  # 不向第三方外发个人信息
    assert headers["x-api-key"] == "creem_test_local"
    assert headers["Content-Type"] == "application/json"


@pytest.mark.asyncio
async def test_create_checkout_uses_live_gateway_for_live_key(monkeypatch):
    monkeypatch.setattr(settings, "CREEM_API_KEY", "creem_live_local")
    monkeypatch.setattr(settings, "CREEM_API_BASE", "")
    calls: list = []
    _patch_client(
        monkeypatch,
        _Response({"id": "ch_live", "checkout_url": "https://checkout.creem.io/live"}),
        calls,
    )
    await create_checkout(
        user_id="user-1", product_id="prod_abc", request_id="req_1",
        success_url="https://thevettedroom.com/dashboard",
    )
    assert calls[0][0] == "https://api.creem.io/v1/checkouts"


@pytest.mark.asyncio
async def test_create_checkout_rejects_missing_checkout_url(monkeypatch):
    monkeypatch.setattr(settings, "CREEM_API_KEY", "creem_test_local")
    monkeypatch.setattr(settings, "CREEM_API_BASE", "")
    calls: list = []
    _patch_client(monkeypatch, _Response({"id": "ch_abc"}), calls)
    with pytest.raises(CreemGatewayError) as exc:
        await create_checkout(
            user_id="u", product_id="p", request_id="r", success_url="s"
        )
    assert exc.value.code == "creem_bad_response"


@pytest.mark.asyncio
async def test_create_checkout_maps_upstream_error_without_leaking_body(monkeypatch):
    monkeypatch.setattr(settings, "CREEM_API_KEY", "creem_test_local")
    monkeypatch.setattr(settings, "CREEM_API_BASE", "")
    calls: list = []
    _patch_client(monkeypatch, _Response({"error": "sensitive"}, status=400), calls)
    with pytest.raises(CreemGatewayError) as exc:
        await create_checkout(
            user_id="u", product_id="p", request_id="r", success_url="s"
        )
    assert exc.value.code == "creem_rejected"
