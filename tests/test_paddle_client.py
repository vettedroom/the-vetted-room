"""Paddle gateway contract tests -- offline fakes, no network calls.

Locks down the exact request shapes verified against Paddle Billing docs:
Bearer auth, sandbox/live base URLs, POST /transactions with items + custom_data
(and deliberately NO checkout.url), and POST /notification-settings with
type=url / destination / subscribed_events / traffic_source=all.
"""

from __future__ import annotations

import json

import httpx
import pytest

import app.payments.paddle_client as pc
from app.core.config import settings

TXN_URL = "https://sandbox-checkout.paddle.com/txn_1"


class _Resp:
    def __init__(self, status: int = 200, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def _txn_payload():
    return {
        "data": {"id": "txn_1", "checkout": {"url": TXN_URL}},
        "meta": {"request_id": "req_meta"},
    }


class _AsyncClient:
    calls: list = []
    response = None
    error = None

    def __init__(self, *a, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None

    async def post(self, url, json=None, headers=None):
        _AsyncClient.calls.append(("POST", url, json, headers))
        if _AsyncClient.error:
            raise _AsyncClient.error
        return _AsyncClient.response

    async def get(self, url, headers=None):
        _AsyncClient.calls.append(("GET", url, None, headers))
        if _AsyncClient.error:
            raise _AsyncClient.error
        return _AsyncClient.response


class _Client:
    calls: list = []
    response = None

    def __init__(self, *a, **kw):
        pass

    def post(self, url, json=None, headers=None):
        _Client.calls.append((url, json, headers))
        return _Client.response

    def close(self):
        pass


@pytest.fixture
def async_fake(monkeypatch):
    _AsyncClient.calls = []
    _AsyncClient.error = None
    _AsyncClient.response = _Resp(payload=_txn_payload())
    monkeypatch.setattr(pc.httpx, "AsyncClient", _AsyncClient)
    return _AsyncClient


@pytest.fixture
def sync_fake(monkeypatch):
    _Client.calls = []
    _Client.response = _Resp(
        payload={
            "data": {
                "id": "ntfset_1",
                "endpoint_secret_key": "pdl_ntfset_secret_value",
                "destination": "https://thevettedroom.com/api/v1/billing/webhook",
            },
            "meta": {"request_id": "req_meta"},
        }
    )
    monkeypatch.setattr(pc.httpx, "Client", _Client)
    return _Client


def _configure(monkeypatch, env="sandbox"):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "pdl_key_local")
    monkeypatch.setattr(settings, "PADDLE_PRICE_ID", "pri_aaaaaaaaaaaaaaaaaaaaaaaaaa")
    monkeypatch.setattr(settings, "PADDLE_ENVIRONMENT", env)
    monkeypatch.setattr(settings, "PADDLE_API_BASE", "")


# ---------------- POST /transactions ----------------


@pytest.mark.asyncio
async def test_create_checkout_posts_transaction_with_bearer_auth(monkeypatch, async_fake):
    _configure(monkeypatch)
    out = await pc.create_checkout(
        user_id="user_1", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="req_1"
    )
    method, url, body, headers = async_fake.calls[0]
    assert method == "POST"
    assert url == "https://sandbox-api.paddle.com/transactions"
    assert headers["Authorization"] == "Bearer pdl_key_local"
    assert headers["Paddle-Version"] == "1"
    assert headers["Content-Type"] == "application/json"
    assert body["items"] == [{"price_id": "pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", "quantity": 1}]
    assert body["collection_mode"] == "automatic"
    assert body["custom_data"] == {"user_id": "user_1", "request_id": "req_1"}
    # checkout.url means "approved payment-link domain", NOT a success URL.
    assert "checkout" not in body
    assert "success_url" not in body
    assert out == {
        "id": "txn_1",
        "url": TXN_URL,
        "request_id": "req_1",
        "mode": "sandbox",
    }


@pytest.mark.asyncio
async def test_create_checkout_uses_live_gateway_in_production(monkeypatch, async_fake):
    _configure(monkeypatch, env="production")
    out = await pc.create_checkout(
        user_id="user_1", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="req_1"
    )
    assert async_fake.calls[0][0] == "POST"
    assert async_fake.calls[0][1] == "https://api.paddle.com/transactions"
    assert out["mode"] == "production"


@pytest.mark.asyncio
async def test_create_checkout_fails_closed_without_key(monkeypatch, async_fake):
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "")
    with pytest.raises(pc.PaddleConfigurationError):
        await pc.create_checkout(user_id="u", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="r")
    assert async_fake.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status,code",
    [(401, "paddle_auth_failed"), (403, "paddle_auth_failed"),
     (429, "paddle_rate_limited"), (500, "paddle_rejected")],
)
async def test_create_checkout_maps_upstream_errors(monkeypatch, async_fake, status, code):
    _configure(monkeypatch)
    _AsyncClient.response = _Resp(status=status)
    with pytest.raises(pc.PaddleGatewayError) as exc:
        await pc.create_checkout(user_id="u", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="r")
    assert exc.value.code == code


@pytest.mark.asyncio
async def test_create_checkout_rejects_bad_response(monkeypatch, async_fake):
    _configure(monkeypatch)
    _AsyncClient.response = _Resp(payload={"data": {"id": "txn_1"}})  # no checkout.url
    with pytest.raises(pc.PaddleGatewayError) as exc:
        await pc.create_checkout(user_id="u", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="r")
    assert exc.value.code == "paddle_bad_response"


@pytest.mark.asyncio
async def test_create_checkout_maps_network_error(monkeypatch, async_fake):
    _configure(monkeypatch)
    _AsyncClient.error = httpx.ConnectError("offline")
    with pytest.raises(pc.PaddleGatewayError) as exc:
        await pc.create_checkout(user_id="u", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="r")
    assert exc.value.code == "paddle_unreachable"


# ---------------- POST /notification-settings ----------------


def test_create_notification_setting_uses_documented_fields(monkeypatch, sync_fake):
    _configure(monkeypatch)
    out = pc.create_notification_setting(
        url="https://thevettedroom.com/api/v1/billing/webhook",
        events=["transaction.completed"],
        description="Vetted Room billing events",
    )
    url, body, headers = sync_fake.calls[0]
    assert url == "https://sandbox-api.paddle.com/notification-settings"
    assert headers["Authorization"] == "Bearer pdl_key_local"
    assert headers["Paddle-Version"] == "1"
    assert body["type"] == "url"
    assert body["destination"] == "https://thevettedroom.com/api/v1/billing/webhook"
    assert body["subscribed_events"] == ["transaction.completed"]
    # 'all' is required so simulated test events reach the endpoint.
    assert body["traffic_source"] == "all"
    assert body["include_sensitive_fields"] is False
    assert out["id"] == "ntfset_1"
    assert out["secret"] == "pdl_ntfset_secret_value"


def test_create_notification_setting_requires_secret_in_response(monkeypatch, sync_fake):
    _configure(monkeypatch)
    _Client.response = _Resp(payload={"data": {"id": "ntfset_1"}})
    with pytest.raises(pc.PaddleGatewayError) as exc:
        pc.create_notification_setting(
            url="https://example.test/hook", events=[], description="x"
        )
    assert exc.value.code == "paddle_missing_secret"


@pytest.mark.parametrize(
    "status,code",
    [(401, "paddle_webhook_scope_denied"), (403, "paddle_webhook_scope_denied"),
     (409, "paddle_webhook_exists"), (429, "paddle_rate_limited")],
)
def test_create_notification_setting_maps_upstream_errors(
    monkeypatch, sync_fake, status, code
):
    _configure(monkeypatch)
    _Client.response = _Resp(status=status)
    with pytest.raises(pc.PaddleGatewayError) as exc:
        pc.create_notification_setting(
            url="https://example.test/hook", events=[], description="x"
        )
    assert exc.value.code == code


# ---------------- 403 incident hardening ----------------


def test_paddle_version_header_is_mandatory_on_every_call(monkeypatch, sync_fake):
    """Paddle-Version: 1 is required; omitting it gets a 403 that mimics a scope error."""
    _configure(monkeypatch)
    pc.create_notification_setting(
        url="https://example.test/hook", events=[], description="x"
    )
    assert sync_fake.calls[0][2]["Paddle-Version"] == pc.PADDLE_VERSION == "1"


def test_api_key_strips_pasted_whitespace(monkeypatch, sync_fake):
    """A CR/LF or NBSP pasted from the dashboard silently corrupts Bearer auth."""
    _configure(monkeypatch)
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "  pdl_sdbx_apikey_abc\r\n\u00a0 ")
    assert pc.api_key() == "pdl_sdbx_apikey_abc"
    pc.create_notification_setting(
        url="https://example.test/hook", events=[], description="x"
    )
    assert sync_fake.calls[0][2]["Authorization"] == "Bearer pdl_sdbx_apikey_abc"


@pytest.mark.parametrize(
    "value,expected",
    [
        ("pdl_sdbx_apikey_" + "a" * 26 + "_" + "b" * 22 + "_" + "c" * 3, "sandbox"),
        ("pdl_live_apikey_" + "a" * 26 + "_" + "b" * 22 + "_" + "c" * 3, "live"),
        ("da3f01dbed7a549cf0d8eb454bf5fded90d021f9975eba5cae", "legacy_no_permissions"),
        ("totally-unrecognised", "unrecognised"),
    ],
)
def test_key_kind_is_classified_without_disclosing_key(value, expected):
    """Legacy keys carry no permissions and are the classic 403 cause."""
    assert pc.key_kind(value) == expected


@pytest.mark.asyncio
async def test_403_logs_safe_diagnostics_only(monkeypatch, async_fake, caplog):
    """Log upstream error.code + request_id, never the PII-bearing detail or the key."""
    _configure(monkeypatch)
    _AsyncClient.response = _Resp(
        status=403,
        payload={
            "error": {
                "type": "request_error",
                "code": "forbidden",
                "detail": "contact alice@private-example.com about this",
            },
            "meta": {"request_id": "9346b365-4cad-43a6-b7c1-48ff6a1c7836"},
        },
    )
    with pytest.raises(pc.PaddleGatewayError) as exc:
        await pc.create_checkout(user_id="u", price_id="pri_aaaaaaaaaaaaaaaaaaaaaaaaaa", request_id="r")
    assert exc.value.code == "paddle_auth_failed"
    logged = caplog.text
    assert "status=403" in logged
    assert "error=forbidden" in logged
    assert "request_id=9346b365-4cad-43a6-b7c1-48ff6a1c7836" in logged
    assert "hint=key_permission_or_version_header" in logged
    assert "alice@private-example.com" not in logged
    assert "pdl_key_local" not in logged


def test_upstream_diagnostic_rejects_unsafe_request_id():
    response = _Resp(
        status=403,
        payload={
            "error": {"code": "forbidden", "detail": "secret detail"},
            "meta": {"request_id": "https://evil.example/steal?x=1"},
        },
    )
    diagnostic = pc._upstream_diagnostic(response)
    assert diagnostic["error"] == "forbidden"
    assert "request_id" not in diagnostic


def test_upstream_diagnostic_extracts_400_field_errors():
    response = _Resp(
        status=400,
        payload={
            "error": {
                "type": "request_error",
                "code": "invalid_field",
                "detail": "Request does not pass validation.",
                "errors": [
                    {"field": "items.0.price_id", "message": "must match the pri_ pattern"},
                    {"field": "collection_mode", "message": "unknown value"},
                ],
            },
            "meta": {"request_id": "9346b365-4cad-43a6-b7c1-48ff6a1c7836"},
        },
    )
    diagnostic = pc._upstream_diagnostic(response)
    assert diagnostic["error"] == "invalid_field"
    assert diagnostic["fields"] == "items.0.price_id,collection_mode"
    assert diagnostic["request_id"] == "9346b365-4cad-43a6-b7c1-48ff6a1c7836"


@pytest.mark.asyncio
async def test_400_maps_to_invalid_request_with_diagnostic(monkeypatch, async_fake):
    """An upstream 400 is a validation problem, not an internal crash."""
    _configure(monkeypatch)
    _AsyncClient.response = _Resp(
        status=400,
        payload={
            "error": {
                "code": "invalid_field",
                "errors": [{"field": "items.0.price_id", "message": "invalid"}],
            },
            "meta": {"request_id": "9346b365-4cad-43a6-b7c1-48ff6a1c7836"},
        },
    )
    with pytest.raises(pc.PaddleGatewayError) as exc:
        await pc.create_checkout(
            user_id="u", price_id="pri_" + "a" * 26, request_id="r"
        )
    assert exc.value.code == "paddle_invalid_request"
    assert exc.value.diagnostic["fields"] == "items.0.price_id"


@pytest.mark.asyncio
async def test_invalid_price_id_is_rejected_before_network(monkeypatch, async_fake):
    """A pro_... product ID never reaches Paddle; fail locally and explain."""
    _configure(monkeypatch)
    with pytest.raises(pc.PaddleConfigurationError) as exc:
        await pc.create_checkout(
            user_id="u", price_id="pro_" + "a" * 26, request_id="r"
        )
    assert str(exc.value) == "paddle_invalid_price_id"
    assert async_fake.calls == []


def test_diagnostic_sanitises_emails_and_long_tokens():
    response = _Resp(
        status=400,
        payload={
            "error": {
                "code": "invalid_field",
                "errors": [
                    {
                        "field": "custom_data.user_id",
                        "message": "alice@private.com bad pri_abcdefghijklmnopqrstuvwxyz1234",
                    }
                ],
            },
        },
    )
    detail = pc._upstream_diagnostic(response).get("detail", "")
    assert "@" not in detail and "alice" not in detail
    assert "pri_abcdefghijklmnopqrstuvwxyz1234" not in detail


# ---------------- config helpers ----------------


def test_webhook_secret_configured(monkeypatch):
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")
    assert pc.webhook_secret_configured() is False
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "pdl_ntfset_x")
    assert pc.webhook_secret_configured() is True


def test_webhook_diagnostic_distinguishes_wrong_secret_from_stale_timestamp():
    import hashlib
    import hmac
    import time

    payload = b'{"event_id":"evt_1"}'
    stamp = str(int(time.time()))
    ok_sig = hmac.new(
        b"right", stamp.encode("ascii") + b":" + payload, hashlib.sha256
    ).hexdigest()

    wrong = pc.webhook_diagnostic(
        payload, f"ts={stamp};h1={ok_sig}", "wrong", tolerance_s=-1
    )
    assert wrong["parse"] == "ok"
    assert wrong["signature_match"] is False
    assert wrong["h1_count"] == 1
    assert wrong["body_is_bytes"] is True

    good = pc.webhook_diagnostic(
        payload, f"ts={stamp};h1={ok_sig}", "right", tolerance_s=-1
    )
    assert good["signature_match"] is True
    assert good["ts_fresh"] is True

    stale = pc.webhook_diagnostic(
        payload, f"ts={stamp};h1={ok_sig}", "right", tolerance_s=5, now=int(stamp) + 60
    )
    assert stale["signature_match"] is True
    assert stale["ts_fresh"] is False
    assert stale["ts_age_s"] == 60


def test_webhook_diagnostic_never_leaks_secret_or_signature():
    import time

    payload = b"raw"
    header = f"ts={int(time.time())};h1=" + "a" * 64
    d = pc.webhook_diagnostic(payload, header, "pdl_ntfset_TOPSECRET")
    dumped = str(d)
    assert "TOPSECRET" not in dumped
    assert "a" * 64 not in dumped
    assert d["secret_kind"] == "notification_secret"
    assert d["h1_count"] == 1


@pytest.mark.asyncio
async def test_fetch_transaction_uses_get_with_authoritative_status(monkeypatch, async_fake):
    _configure(monkeypatch)
    async_fake.response = _Resp(
        payload={
            "data": {
                "id": "txn_paid",
                "status": "completed",
                "details": {"totals": {"total": "29900", "currency_code": "USD"}},
            }
        }
    )
    out = await pc.fetch_transaction("txn_paid")
    method, url, body, headers = async_fake.calls[0]
    assert method == "GET"
    assert url == "https://sandbox-api.paddle.com/transactions/txn_paid"
    assert headers["Authorization"] == "Bearer pdl_key_local"
    assert headers["Paddle-Version"] == "1"
    assert body is None
    assert out["paid"] is True
    assert out["amount_total"] == "29900"
    assert out["currency"] == "USD"


@pytest.mark.asyncio
async def test_fetch_transaction_only_paid_statuses_settle(monkeypatch, async_fake):
    _configure(monkeypatch)
    for status, paid in (("paid", True), ("completed", True), ("b-ready", False), ("past_due", False)):
        async_fake.response = _Resp(payload={"data": {"id": "txn_x", "status": status}})
        assert (await pc.fetch_transaction("txn_x"))["paid"] is paid


@pytest.mark.asyncio
async def test_fetch_transaction_rejects_bad_id_before_network(monkeypatch, async_fake):
    _configure(monkeypatch)
    with pytest.raises(pc.PaddleConfigurationError):
        await pc.fetch_transaction("../../admin")
    assert async_fake.calls == []


def test_signed_material_is_bytes_not_reencoded_json(monkeypatch):
    """A body with non-ASCII / odd spacing must still verify byte-for-byte."""
    import hashlib
    import hmac
    import time

    payload = json.dumps({"event_id": "evt_1", "note": "café  "}, ensure_ascii=False).encode("utf-8")
    stamp = str(int(time.time()))
    digest = hmac.new(
        b"secret", stamp.encode("ascii") + b":" + payload, hashlib.sha256
    ).hexdigest()
    header = f"ts={stamp};h1={digest}"
    assert pc.verify_webhook_signature(payload, header, "secret", tolerance_s=-1) is True
    reencoded = json.dumps(json.loads(payload)).encode("utf-8")
    assert pc.verify_webhook_signature(reencoded, header, "secret", tolerance_s=-1) is False
