"""Dodo Payments gateway: Standard Webhooks verification + checkout endpoints.

The signature vector is built from the algorithm in Dodo's official docs
(developer-resources/webhooks): signed content is
``{webhook-id}.{webhook-timestamp}.{raw_body}``, the secret is ``whsec_`` +
base64, and the expected signature is base64(HMAC-SHA256(key, signed)).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401 - register every table
from app.api.v1.dodo_billing import router as dodo_router
from app.auth.session import get_current_user_id
from app.core.config import settings as app_settings
from app.db.base import Base
from app.db.session import get_db
from app.models.credential import Credential
from app.models.payment import PaymentEvent, PaymentOrder
from app.payments import dodo_client as dc

SECRET_RAW = b"vettedroom-dodo-webhook-signing-key-32bytes!"
SECRET = "whsec_" + base64.b64encode(SECRET_RAW).decode("ascii")
SESSION_ID = "cks_test_session_0001"
PAYMENT_ID = "pay_test_payment_0001"
USER_ID = uuid4()


# ---------------------------------------------------------------------------
# Standard Webhooks helpers (independent implementation of the documented algo)
# ---------------------------------------------------------------------------
def _sign(payload: bytes, *, event_id: str = "msg_test_0001", ts: int | None = None,
          secret: str = SECRET, extra_signatures: list[str] | None = None) -> dict[str, str]:
    stamp = int(time.time()) if ts is None else ts
    raw = secret[len("whsec_"):] if secret.startswith("whsec_") else secret
    key = base64.b64decode(raw + "=" * (-len(raw) % 4))
    signed = f"{event_id}.{stamp}.".encode("utf-8") + payload
    sig = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
    parts = list(extra_signatures or []) + [f"v1,{sig}"]
    return {
        "webhook-id": event_id,
        "webhook-timestamp": str(stamp),
        "webhook-signature": " ".join(parts),
    }


def _event(event_type: str = "payment.succeeded", **data: object) -> bytes:
    body: dict[str, object] = {
        "business_id": "bus_test",
        "type": event_type,
        "timestamp": "2026-12-10T09:00:00Z",
        "data": {
            "payload_type": "Payment",
            "payment_id": PAYMENT_ID,
            "checkout_session_id": SESSION_ID,
            "status": "succeeded",
            "total_amount": 29900,
            "currency": "USD",
            "metadata": {"user_id": "internal-only"},
            **data,
        },
    }
    return json.dumps(body).encode("utf-8")


class _Resp:
    def __init__(self, status_code: int = 200, payload: dict | None = None) -> None:
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self) -> dict:
        return self._payload


class _Client:
    def __init__(self, response: _Resp) -> None:
        self.response = response
        self.calls: list[tuple[str, dict | None, dict]] = []

    async def post(self, url: str, *, json: dict, headers: dict) -> _Resp:
        self.calls.append((url, json, headers))
        return self.response

    async def get(self, url: str, *, headers: dict) -> _Resp:
        self.calls.append((url, None, headers))
        return self.response

    async def aclose(self) -> None:
        pass


@pytest.fixture(autouse=True)
def _dodo_defaults(monkeypatch):
    """Every test starts from a clean, test-mode configuration."""
    monkeypatch.setattr(app_settings, "DODO_ENABLED", True)
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "test_mode")
    monkeypatch.setattr(app_settings, "DODO_API_KEY", "dodo_test_unit_key")
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "pdt_test_299")
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_TOLERANCE_S", 300)
    monkeypatch.setattr(app_settings, "DODO_API_BASE", "")
    monkeypatch.setattr(app_settings, "DODO_RETURN_URL", "https://thevettedroom.com/dashboard")


# ---------------------------------------------------------------------------
# Signature verification
# ---------------------------------------------------------------------------
def test_valid_signature_is_accepted() -> None:
    payload = _event()
    assert dc.verify_webhook_signature(payload, _sign(payload), secret=SECRET)


def test_known_answer_vector_matches_standard_webhooks_spec() -> None:
    """Hardcoded vector, computed independently from the documented formula.

    This guards against a self-consistent-but-wrong implementation: the helper
    above and the client share an algorithm, so a KAT is the only real proof
    that we match Standard Webhooks / Dodo.
    """
    payload = b'{"type":"payment.succeeded","data":{"total_amount":29900}}'
    headers = {
        "webhook-id": "msg_kat_20261210",
        "webhook-timestamp": "1765370000",
        "webhook-signature": "v1,5P86MaGFm+/AqEobz3sFQrbm2Xhn+PrdNyPvUhDNbCU=",
    }
    secret = "whsec_a2F0LWRvZG8tc2lnbmluZy1rZXktMDEyMzQ1Njc4OWFiY2RlZg=="
    assert dc.verify_webhook_signature(
        payload, headers, secret=secret, now=1765370000
    )
    # Same vector via the settings resolver (no explicit secret argument).
    before = app_settings.DODO_WEBHOOK_SECRET
    app_settings.DODO_WEBHOOK_SECRET = secret
    try:
        assert dc.verify_webhook_signature(payload, headers, now=1765370000)
    finally:
        app_settings.DODO_WEBHOOK_SECRET = before


def test_altered_body_is_rejected() -> None:
    payload = _event()
    headers = _sign(payload)
    assert not dc.verify_webhook_signature(payload + b" ", headers, secret=SECRET)


@pytest.mark.parametrize("field", ["webhook-id", "webhook-timestamp"])
def test_altered_signed_header_is_rejected(field: str) -> None:
    payload = _event()
    headers = _sign(payload)
    headers[field] = headers[field] + "x"
    assert not dc.verify_webhook_signature(payload, headers, secret=SECRET)


def test_wrong_secret_is_rejected() -> None:
    payload = _event()
    other = "whsec_" + base64.b64encode(b"a-completely-different-key-000000").decode()
    assert not dc.verify_webhook_signature(payload, _sign(payload, secret=other), secret=SECRET)


def test_empty_secret_is_fail_closed() -> None:
    payload = _event()
    assert not dc.verify_webhook_signature(payload, _sign(payload), secret="")


def test_replay_window_is_enforced() -> None:
    payload = _event()
    now = int(time.time())
    assert dc.verify_webhook_signature(
        payload, _sign(payload, ts=now - 300), secret=SECRET, now=now
    )
    assert not dc.verify_webhook_signature(
        payload, _sign(payload, ts=now - 301), secret=SECRET, now=now
    )


def test_tolerance_can_be_disabled_for_clock_debugging() -> None:
    payload = _event()
    now = int(time.time())
    assert dc.verify_webhook_signature(
        payload, _sign(payload, ts=now - 99999), secret=SECRET,
        tolerance_s=-1, now=now,
    )


def test_multiple_v1_signatures_support_secret_rotation() -> None:
    payload = _event()
    headers = _sign(payload, extra_signatures=["v1,Ym9ndXMtc2lnbmF0dXJl"])
    assert dc.verify_webhook_signature(payload, headers, secret=SECRET)


@pytest.mark.parametrize(
    "header",
    [None, "", "garbage", "v2,Ym9ndXM=", "v1,!!!", "v1,"],
)
def test_malformed_signature_header_is_rejected(header: str | None) -> None:
    payload = _event()
    headers = _sign(payload)
    headers["webhook-signature"] = header or ""
    assert not dc.verify_webhook_signature(payload, headers, secret=SECRET)


def test_missing_required_headers_are_rejected() -> None:
    payload = _event()
    headers = _sign(payload)
    headers.pop("webhook-id")
    assert not dc.verify_webhook_signature(payload, headers, secret=SECRET)


def test_diagnostic_never_leaks_secret_or_signature() -> None:
    payload = _event()
    headers = _sign(payload)
    d = dc.webhook_diagnostic(payload, headers, secret=SECRET)
    rendered = json.dumps(d)
    assert SECRET not in rendered
    assert headers["webhook-signature"] not in rendered
    assert d["signature_match"] is True
    assert d["ts_fresh"] is True
    assert d["secret_kind"] == "whsec_base64"


def test_diagnostic_explains_wrong_secret_vs_clock_skew() -> None:
    payload = _event()
    now = int(time.time())
    wrong = "whsec_" + base64.b64encode(b"another-key-0000000000000000000").decode()
    d = dc.webhook_diagnostic(payload, _sign(payload, secret=wrong), secret=SECRET, now=now)
    assert d["signature_match"] is False
    assert d["ts_fresh"] is True
    assert d["parse"] == "ok"


# ---------------------------------------------------------------------------
# Secret handling / event decoding
# ---------------------------------------------------------------------------
def test_whsec_secret_is_base64_decoded() -> None:
    key, kind = dc._signing_key(SECRET)
    assert key == SECRET_RAW
    assert kind == "whsec_base64"


def test_bare_and_raw_secrets_do_not_crash() -> None:
    assert dc._signing_key("")[0] == b""
    key, kind = dc._signing_key("not-base64-@@@")
    assert key and kind == "raw"


def test_verified_event_exposes_only_minimum_fields() -> None:
    payload = _event()
    event = dc.verified_event(payload, _sign(payload), secret=SECRET)
    assert set(event) == {
        "event_id", "event_type", "business_id", "payload_type",
        "checkout_session_id", "payment_id", "refund_id", "status",
        "is_partial", "amount_total", "currency",
    }
    assert event["event_id"] == "msg_test_0001"
    assert event["event_type"] == "payment.succeeded"
    assert event["checkout_session_id"] == SESSION_ID
    assert event["amount_total"] == 29900
    assert event["currency"] == "USD"
    assert "metadata" not in event


def test_verified_event_rejects_invalid_json_even_when_signed() -> None:
    payload = b"not-json"
    with pytest.raises(dc.DodoWebhookError, match="invalid_payload"):
        dc.verified_event(payload, _sign(payload), secret=SECRET)


def test_verified_event_rejects_unsigned_body() -> None:
    payload = _event()
    headers = _sign(payload)
    headers["webhook-signature"] = "v1,Ym9ndXM="
    with pytest.raises(dc.DodoWebhookError, match="invalid_signature"):
        dc.verified_event(payload, headers, secret=SECRET)


def test_webhook_secret_falls_back_to_dotenv(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", "")
    monkeypatch.setattr(dc, "_webhook_secret_from_env_file", lambda: SECRET)
    assert dc.webhook_secret() == SECRET
    assert dc.webhook_secret_source() == "dotenv"


def test_webhook_secret_source_is_none_when_missing(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", "")
    monkeypatch.setattr(dc, "_webhook_secret_from_env_file", lambda: "")
    assert dc.webhook_secret_source() == "none"
    assert dc.webhook_secret_configured() is False


# ---------------------------------------------------------------------------
# Environment / key validation
# ---------------------------------------------------------------------------
def test_api_base_follows_environment(monkeypatch) -> None:
    assert dc.is_test_mode() is True
    assert dc.api_base() == dc.TEST_BASE
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "live_mode")
    assert dc.is_test_mode() is False
    assert dc.api_base() == dc.LIVE_BASE
    monkeypatch.setattr(app_settings, "DODO_API_BASE", "https://custom.example/")
    assert dc.api_base() == "https://custom.example"


def test_unknown_environment_falls_back_to_test(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "something_else")
    assert dc.is_test_mode() is True


def test_key_environment_mismatch_is_rejected_locally(monkeypatch) -> None:
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "live_mode")
    with pytest.raises(dc.DodoConfigurationError, match="test_key_in_live_mode"):
        dc.api_key()
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "test_mode")
    monkeypatch.setattr(app_settings, "DODO_API_KEY", "dodo_live_unit_key")
    with pytest.raises(dc.DodoConfigurationError, match="live_key_in_test_mode"):
        dc.api_key()


def test_configuration_requires_exactly_the_three_injected_values(monkeypatch) -> None:
    """The boss injects only 3 credentials + DODO_ENVIRONMENT=test.

    There must be NO fourth mandatory switch: a default-off gate would leave
    /checkout returning 503 even with a valid dashboard configuration.
    """
    assert dc.is_dodo_configured() is True
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "")
    assert dc.is_dodo_configured() is False
    monkeypatch.setattr(app_settings, "DODO_PRODUCT_ID", "pdt_test_299")
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", "")
    assert dc.is_dodo_configured() is False
    monkeypatch.setattr(app_settings, "DODO_WEBHOOK_SECRET", SECRET)
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "test")
    assert dc.is_dodo_configured() is True
    # Optional emergency kill switch still works.
    monkeypatch.setattr(app_settings, "DODO_ENABLED", False)
    assert dc.is_dodo_configured() is False


def test_injected_environment_value_test_selects_test_host(monkeypatch) -> None:
    """DODO_ENVIRONMENT=test (as injected) must hit test.dodopayments.com."""
    monkeypatch.setattr(app_settings, "DODO_ENVIRONMENT", "test")
    assert dc.is_test_mode() is True
    assert dc.api_base() == dc.TEST_BASE
    assert dc.api_key() == "dodo_test_unit_key"


# ---------------------------------------------------------------------------
# REST endpoints
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_create_checkout_posts_to_checkouts_with_fixed_product() -> None:
    client = _Client(_Resp(200, {"session_id": SESSION_ID,
                                 "checkout_url": "https://test.checkout.dodopayments.com/session/cks_1"}))
    result = await dc.create_checkout(
        user_id=str(USER_ID), product_id="pdt_test_299",
        request_id="req_1", client=client,
    )
    url, body, headers = client.calls[0]
    assert url == f"{dc.TEST_BASE}/checkouts"
    assert body["product_cart"] == [{"product_id": "pdt_test_299", "quantity": 1}]
    assert body["metadata"] == {"user_id": str(USER_ID), "request_id": "req_1"}
    assert body["return_url"] == "https://thevettedroom.com/dashboard"
    assert headers["Authorization"] == "Bearer dodo_test_unit_key"
    assert result["id"] == SESSION_ID
    assert result["mode"] == "test"


@pytest.mark.asyncio
async def test_create_checkout_rejects_paddle_price_id_without_http_call() -> None:
    client = _Client(_Resp(200))
    with pytest.raises(dc.DodoConfigurationError, match="invalid_product_id"):
        await dc.create_checkout(
            user_id="u", product_id="pri_01h", request_id="r", client=client
        )
    assert client.calls == []


@pytest.mark.asyncio
async def test_create_checkout_maps_upstream_400_to_invalid_request() -> None:
    client = _Client(_Resp(400, {"code": "invalid_field", "message": "product_id not found"}))
    with pytest.raises(dc.DodoGatewayError) as exc:
        await dc.create_checkout(
            user_id="u", product_id="pdt_test_299", request_id="r", client=client
        )
    assert exc.value.code == "dodo_invalid_request"


@pytest.mark.asyncio
async def test_create_checkout_requires_https_checkout_url() -> None:
    client = _Client(_Resp(200, {"session_id": SESSION_ID, "checkout_url": None}))
    with pytest.raises(dc.DodoGatewayError, match="bad_response"):
        await dc.create_checkout(
            user_id="u", product_id="pdt_test_299", request_id="r", client=client
        )


@pytest.mark.asyncio
async def test_fetch_payment_is_authoritative() -> None:
    client = _Client(_Resp(200, {
        "payment_id": PAYMENT_ID,
        "checkout_session_id": SESSION_ID,
        "status": "succeeded",
        "total_amount": 29900,
        "currency": "USD",
    }))
    result = await dc.fetch_payment(PAYMENT_ID, client=client)
    assert client.calls[0][0] == f"{dc.TEST_BASE}/payments/{PAYMENT_ID}"
    assert result["paid"] is True
    assert result["checkout_session_id"] == SESSION_ID


@pytest.mark.asyncio
async def test_failed_payment_is_not_paid() -> None:
    client = _Client(_Resp(200, {"payment_id": PAYMENT_ID, "status": "failed"}))
    result = await dc.fetch_payment(PAYMENT_ID, client=client)
    assert result["paid"] is False


@pytest.mark.asyncio
async def test_fetch_payment_rejects_path_injection() -> None:
    client = _Client(_Resp(200))
    with pytest.raises(dc.DodoConfigurationError, match="invalid_payment_id"):
        await dc.fetch_payment("../../admin", client=client)
    assert client.calls == []


# ---------------------------------------------------------------------------
# Webhook router: idempotency, order state, RED LINE
# ---------------------------------------------------------------------------
def _make_app(maker):
    async def override_db():
        async with maker() as session:
            yield session

    app = FastAPI()
    app.include_router(dodo_router)
    app.dependency_overrides[get_db] = override_db
    return app


@pytest_asyncio.fixture
async def dodo_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield maker, _make_app(maker)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_webhook_marks_order_paid_and_never_issues_credential(dodo_db) -> None:
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="pending",
        ))
        await db.commit()

    payload = _event()
    response = TestClient(app).post(
        "/dodo/webhook", content=payload, headers=_sign(payload)
    )
    assert response.status_code == 200
    assert response.json() == {"received": True}

    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"
        assert order.amount_total == 29900
        assert order.currency == "USD"
        # RED LINE: payment must NEVER issue an A8/A9 credential.
        credentials = (await db.execute(select(Credential))).scalars().all()
        assert credentials == []
        events = (await db.execute(select(PaymentEvent))).scalars().all()
        assert len(events) == 2  # the event + the payment_id -> session_id map


@pytest.mark.asyncio
async def test_webhook_replay_is_idempotent(dodo_db) -> None:
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="pending",
        ))
        await db.commit()

    payload = _event()
    headers = _sign(payload)
    client = TestClient(app)
    assert client.post("/dodo/webhook", content=payload, headers=headers).status_code == 200
    second = client.post("/dodo/webhook", content=payload, headers=headers)
    assert second.status_code == 200
    assert second.json().get("duplicate") is True
    async with maker() as db:
        assert len((await db.execute(select(PaymentEvent))).scalars().all()) == 2


@pytest.mark.asyncio
async def test_webhook_rejects_invalid_signature_before_any_write(dodo_db) -> None:
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="pending",
        ))
        await db.commit()

    payload = _event()
    headers = _sign(payload)
    headers["webhook-signature"] = "v1,Ym9ndXM="
    response = TestClient(app).post("/dodo/webhook", content=payload, headers=headers)
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_signature"
    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "pending"
        assert (await db.execute(select(PaymentEvent))).scalars().all() == []


@pytest.mark.asyncio
async def test_pending_refund_does_not_revoke(dodo_db) -> None:
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="paid",
        ))
        await db.commit()

    payload = json.dumps({
        "business_id": "bus_test",
        "type": "refund.succeeded",
        "timestamp": "2026-12-10T09:00:00Z",
        "data": {
            "payload_type": "Refund",
            "payment_id": PAYMENT_ID,
            "refund_id": "ref_1",
            "status": "pending",
            "is_partial": False,
        },
    }).encode()
    # No checkout_session_id in the payload and no mapping row -> no order match.
    assert TestClient(app).post(
        "/dodo/webhook", content=payload, headers=_sign(payload, event_id="msg_refund_pending")
    ).status_code == 200
    async with maker() as db:
        assert (await db.execute(select(PaymentOrder))).scalar_one().status == "paid"


@pytest.mark.asyncio
async def test_approved_refund_revokes_without_overwriting_order_total(dodo_db) -> None:
    """A partial refund's `amount` must never replace the original charge."""
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="paid",
            amount_total=29900, currency="USD",
        ))
        await db.commit()

    client = TestClient(app)
    # First the payment event: it records payment_id -> checkout_session_id.
    paid = _event()
    assert client.post(
        "/dodo/webhook", content=paid, headers=_sign(paid, event_id="msg_paid")
    ).status_code == 200

    refund = json.dumps({
        "business_id": "bus_test",
        "type": "refund.succeeded",
        "timestamp": "2026-12-10T10:00:00Z",
        "data": {
            "payload_type": "Refund",
            "payment_id": PAYMENT_ID,
            "refund_id": "ref_partial_1",
            "status": "succeeded",
            "is_partial": True,
            "amount": 5000,
            "currency": "USD",
        },
    }).encode()
    assert client.post(
        "/dodo/webhook", content=refund,
        headers=_sign(refund, event_id="msg_refund_approved"),
    ).status_code == 200

    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "refunded"
        assert order.amount_total == 29900  # NOT 5000
        assert order.currency == "USD"
        assert (await db.execute(select(Credential))).scalars().all() == []


@pytest.mark.asyncio
async def test_reconcile_trusts_only_upstream_status(dodo_db, monkeypatch) -> None:
    """A browser can name a payment_id but can never assert 'paid' itself."""
    maker, app = dodo_db
    async with maker() as db:
        db.add(PaymentOrder(
            id=uuid4(), user_id=USER_ID, stripe_session_id=SESSION_ID,
            price_id="pdt_test_299", status="pending",
        ))
        await db.commit()

    async def fake_fetch(payment_id: str, **_: object) -> dict:
        assert payment_id == PAYMENT_ID
        return {
            "id": PAYMENT_ID,
            "checkout_session_id": SESSION_ID,
            "status": "succeeded",
            "paid": True,
            "amount_total": 29900,
            "currency": "USD",
            "mode": "test",
        }

    monkeypatch.setattr(dc, "fetch_payment", fake_fetch)

    async def override_user():
        return USER_ID

    app.dependency_overrides[get_current_user_id] = override_user
    response = TestClient(app).post(
        "/dodo/reconcile",
        json={"payment_id": PAYMENT_ID, "status": "paid"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["paid"] is True
    assert body["updated"] is True
    assert body["grant_tier_enabled"] is False
    async with maker() as db:
        order = (await db.execute(select(PaymentOrder))).scalar_one()
        assert order.status == "paid"
        assert (await db.execute(select(Credential))).scalars().all() == []


# ---------------------------------------------------------------------------
# Static RED LINE guards
# ---------------------------------------------------------------------------
def test_dodo_sources_never_import_tier_grant() -> None:
    """RED LINE: no payment module may import the legacy grant machinery."""
    root = Path(__file__).resolve().parents[1]
    for relative in (
        "app/payments/dodo_client.py",
        "app/api/v1/dodo_billing.py",
    ):
        text = (root / relative).read_text(encoding="utf-8")
        assert "import tier_grant" not in text, relative
        assert "from app.payments.tier_grant" not in text, relative


def test_dodo_webhook_path_is_rate_limit_exempt() -> None:
    from app.core.rate_limit import match_rule

    assert match_rule("/api/v1/dodo/webhook") is None
    assert match_rule("/api/v1/billing/webhook") is None
