"""Dodo Payments gateway: Checkout Sessions + Standard Webhooks verification.

Only ``httpx`` + stdlib are used -- no new dependency, no official SDK. The
SDK's ``webhooks.unwrap()`` wants a framework request object; FastAPI must
verify the raw body itself, exactly like the Paddle gateway.

Verified against Dodo Payments official docs (2026-12-10)
--------------------------------------------------------
1. Test base ``https://test.dodopayments.com``; live base
   ``https://live.dodopayments.com``. A ``dodo_test_`` key works ONLY against
   the test host, and a ``dodo_live_`` key only against the live host.
2. Auth: ``Authorization: Bearer <DODO_PAYMENTS_API_KEY>``.
3. Checkout session: ``POST /checkouts``. The SDK method is called
   ``checkoutSessions.create`` and the docs URL slug is ``checkout-sessions``,
   but the REST path in the official curl example is **/checkouts**. Minimal
   one-time body::

       {"product_cart": [{"product_id": "pdt_...", "quantity": 1}],
        "metadata": {...}, "return_url": "https://..."}

   Response::

       {"session_id": "cks_...", "checkout_url": "https://..."}

   Only ``session_id`` is guaranteed. ``checkout_url`` is a SINGLE-USE hosted
   checkout page (24 h default) and is null when ``payment_method_id`` or
   ``confirm: true`` is used. Unlike Paddle's ``data.checkout.url`` (an
   approved-domain payment link that needs Paddle.js), Dodo's ``checkout_url``
   is a real hosted cashier: a plain browser redirect is enough, no JS SDK.
4. Authoritative lookup: ``GET /payments/{payment_id}``. The response carries
   ``checkout_session_id`` -- that is how a payment maps back to our order.
5. Webhooks follow the **Standard Webhooks** spec, NOT Paddle's ``ts:body``::

       headers  webhook-id / webhook-timestamp / webhook-signature
       signed   "{webhook-id}.{webhook-timestamp}.{raw_body}"
       secret   "whsec_<base64>" -> strip prefix, base64-decode -> key bytes
       HMAC     HMAC-SHA256(key, signed), base64-encoded
       header   space separated "v1,<base64>" entries; ANY v1 match is valid
       replay   reject if timestamp differs from now by > 300 s (5 minutes)
       idem     "webhook-id" is the unique event id -> our primary key

   Envelope: ``{"business_id","type","timestamp","data":{"payload_type",...}}``.
   Payment data: ``payment_id`` / ``checkout_session_id`` / ``status`` /
   ``total_amount`` (minor units: 29900 = $299.00) / ``currency`` / ``metadata``
   / ``product_cart``. Refund data: ``refund_id`` / ``payment_id`` / ``status``
   (``succeeded`` / ``failed`` / ``pending`` / ``review``).
   Events (official event catalog): ``payment.succeeded``, ``payment.failed``,
   ``payment.processing``, ``payment.cancelled``, ``refund.succeeded``,
   ``refund.failed``, ``dispute.opened`` ... ``dispute.lost``.

Security conventions (same as paddle_client.py)
----------------------------------------------
* API key and webhook secret never reach the front end, logs or stdout.
* Webhook payloads are never logged; only minimum correlation fields are read.
* An empty secret is ALWAYS rejected -- there is no "accept unsigned" back door.
* RED LINE: payment NEVER issues an A8/A9 credential. This module contains no
  tier-grant logic at all; only ``POST /api/v1/verify/callback`` may issue one.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import re
import time
from collections.abc import Mapping
from typing import Any

import httpx

from app.core.config import ROOT, settings

logger = logging.getLogger("vettedroom.dodo")

TEST_BASE = "https://test.dodopayments.com"
LIVE_BASE = "https://live.dodopayments.com"
_USER_AGENT = "vettedroom-dodo/1.0"

# Dodo SDK names the environments test_mode / live_mode; accept the common
# aliases too. Anything unrecognised falls back to TEST (fail-safe).
_LIVE_NAMES = frozenset({"live_mode", "live", "production", "prod"})
_PRODUCTION_NAMES = _LIVE_NAMES

_TS = re.compile(r"^\d{10,12}$")
_PRODUCT_ID = re.compile(r"^pdt_[A-Za-z0-9_-]{1,64}$")
_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_V1_SIG = re.compile(r"^v1,([A-Za-z0-9+/=]{1,256})$")
_PAID_STATUSES = frozenset({"succeeded", "completed", "paid"})
_EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_]{20,}\b")


class DodoConfigurationError(RuntimeError):
    """Dodo is not configured, or the configuration is invalid."""


class DodoGatewayError(RuntimeError):
    """Upstream call failed. Only an opaque code is exposed to callers.

    ``diagnostic`` carries safe, field-level hints for our own logs; it never
    contains the API key, raw payloads or customer data.
    """

    def __init__(self, code: str, diagnostic: dict[str, str] | None = None) -> None:
        self.code = code
        self.diagnostic = diagnostic or {}
        super().__init__(code)


class DodoWebhookError(ValueError):
    """Webhook could not be verified or decoded. Never leaks secrets."""


# ---------------------------------------------------------------------------
# Value normalisation (identical pitfalls to the Paddle gateway)
# ---------------------------------------------------------------------------
def _clean_key(value: str | None) -> str:
    """Strip every whitespace char, including CR/LF / NBSP from a pasted key."""
    return re.sub(r"\s+", "", value or "")


def _unquote_env_value(value: str) -> str:
    """Remove matching surrounding quotes left by a pasted env value."""
    text = (value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1].strip()
    return text


def _webhook_secret_from_env_file() -> str:
    """Read .env with python-dotenv's last-write-wins semantics.

    pydantic-settings never overrides a process environment variable with the
    .env file. A systemd ``Environment=DODO_WEBHOOK_SECRET=`` (or an exported
    empty variable) therefore hides a perfectly valid .env entry, and the LAST
    of several duplicate keys wins. This read-only fallback covers both cases
    -- the exact bug that hit the Paddle Live cutover.
    """
    try:
        from dotenv import dotenv_values

        values = dotenv_values(str(ROOT / ".env"))
        raw = str(values.get("DODO_WEBHOOK_SECRET") or "")
    except Exception:  # noqa: BLE001 - config fallback must never raise
        return ""
    return _unquote_env_value(_clean_key(raw))


def _resolved_webhook_secret() -> tuple[str, str]:
    """Return the effective secret and a SAFE source label for diagnostics."""
    configured = _unquote_env_value(_clean_key(settings.DODO_WEBHOOK_SECRET))
    if configured:
        return configured, "settings"
    from_file = _webhook_secret_from_env_file()
    if from_file:
        return from_file, "dotenv"
    return "", "none"


def webhook_secret() -> str:
    """Effective Dodo webhook secret, whatever shadowed the settings value."""
    return _resolved_webhook_secret()[0]


def webhook_secret_source() -> str:
    """``settings`` / ``dotenv`` / ``none`` -- safe to log."""
    return _resolved_webhook_secret()[1]


def webhook_secret_configured() -> bool:
    return bool(webhook_secret())


# ---------------------------------------------------------------------------
# Environment / key handling
# ---------------------------------------------------------------------------
def is_test_mode() -> bool:
    """Test unless live is explicitly declared (fail-safe default)."""
    env = (settings.DODO_ENVIRONMENT or "").strip().lower()
    return env not in _PRODUCTION_NAMES


def api_base() -> str:
    override = (settings.DODO_API_BASE or "").strip().rstrip("/")
    if override:
        return override
    return TEST_BASE if is_test_mode() else LIVE_BASE


def key_kind(key: str) -> str:
    """Non-secret classification for logs only -- never returned to a client."""
    clean = _clean_key(key)
    if clean.startswith("dodo_test_"):
        return "test"
    if clean.startswith("dodo_live_"):
        return "live"
    return "legacy_untagged"


def api_key() -> str:
    """Return a clean API key, or fail closed.

    Dodo keys are environment-tagged (unlike Paddle's). Sending a test key to
    the live host (or vice versa) returns an opaque 401, so reject locally with
    an actionable code before any outbound request.
    """
    key = _clean_key(settings.DODO_API_KEY)
    if not key:
        raise DodoConfigurationError("dodo_not_configured")
    kind = key_kind(key)
    if kind == "test" and not is_test_mode():
        raise DodoConfigurationError("dodo_test_key_in_live_mode")
    if kind == "live" and is_test_mode():
        raise DodoConfigurationError("dodo_live_key_in_test_mode")
    return key


def is_dodo_configured() -> bool:
    """Can we take a Dodo payment? All three credentials must be present.

    The boss injects exactly three values (API Key / Product ID / Webhook
    Secret) plus DODO_ENVIRONMENT into systemd. There is deliberately NO
    fourth required switch: requiring one would silently leave checkout
    returning 503 even though the dashboard credentials are in place. An
    empty webhook secret also disables checkout -- taking money without being
    able to verify the webhook is never acceptable.

    ``DODO_ENABLED`` remains as an optional emergency kill switch (default on).
    """
    if not settings.DODO_ENABLED:
        return False
    try:
        api_key()
    except DodoConfigurationError:
        return False
    if not (settings.DODO_PRODUCT_ID or "").strip():
        return False
    return webhook_secret_configured()


def _headers(key: str) -> dict[str, str]:
    return {
        "Authorization": "Bearer " + _clean_key(key),
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }


def _sanitise_detail(value: Any) -> str:
    """Keep validation text useful but free of PII / secrets."""
    text = _EMAIL.sub("[email]", str(value or ""))
    text = _LONG_TOKEN.sub("[token]", text)
    text = "".join(c if 32 <= ord(c) < 127 else " " for c in text)
    return re.sub(r"\s+", " ", text).strip()[:200]


def _upstream_diagnostic(response: Any) -> dict[str, str]:
    """Safe, field-level hints from a Dodo error response."""
    out: dict[str, str] = {}
    try:
        body = response.json()
    except Exception:  # noqa: BLE001
        return out
    if not isinstance(body, dict):
        return out
    for key in ("code", "error", "type", "status"):
        raw = str(body.get(key) or "")
        if raw and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", raw):
            out[key] = raw
    for key in ("message", "detail", "error_message"):
        text = _sanitise_detail(body.get(key))
        if text:
            out["detail"] = text
            break
    request_id = str(body.get("request_id") or "")
    if re.fullmatch(r"[0-9a-fA-F-]{8,64}", request_id):
        out["request_id"] = request_id
    return out


def _reject(response: Any, *, action: str) -> DodoGatewayError:
    """Build a safe gateway error for a non-2xx upstream response."""
    diag = _upstream_diagnostic(response)
    status = int(getattr(response, "status_code", 0))
    logger.warning(
        "dodo %s rejected | status=%s code=%s detail=%s key_kind=%s",
        action,
        status,
        diag.get("code") or diag.get("error") or "unknown",
        diag.get("detail") or "none",
        key_kind(_clean_key(settings.DODO_API_KEY)),
    )
    if status in (401, 403):
        code = "dodo_auth_failed"
    elif status == 429:
        code = "dodo_rate_limited"
    elif status == 400:
        code = "dodo_invalid_request"
    else:
        code = "dodo_rejected"
    return DodoGatewayError(code, diagnostic=diag)


# ---------------------------------------------------------------------------
# Checkout session
# ---------------------------------------------------------------------------
async def create_checkout(
    *,
    user_id: str,
    product_id: str,
    request_id: str,
    return_url: str | None = None,
    client: Any | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Create a Dodo Checkout Session and return its hosted checkout URL.

    ``product_id`` comes from server-side config only; the HTTP endpoint does
    not accept any product, price or amount from the browser. ``metadata``
    carries only our internal correlation ids. Returns
    ``{id, url, request_id, mode}`` where ``id`` is the ``cks_...`` session id
    used as the payment_orders correlation key.
    """
    key = api_key()
    base = api_base()
    if not _PRODUCT_ID.fullmatch(product_id):
        # Reject a Paddle price (pri_...), a typo, or an empty id locally.
        raise DodoConfigurationError("dodo_invalid_product_id")

    payload: dict[str, Any] = {
        "product_cart": [{"product_id": product_id, "quantity": 1}],
        # Dodo echoes metadata in the payment object / webhook data. Keep it
        # strictly internal: no email, no name, no PII.
        "metadata": {"user_id": user_id, "request_id": request_id},
        "return_url": return_url or settings.DODO_RETURN_URL,
    }

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout)
    try:
        try:
            response = await http.post(
                f"{base}/checkouts", json=payload, headers=_headers(key)
            )
        except httpx.HTTPError:
            logger.warning("dodo checkout request failed | kind=network_error")
            raise DodoGatewayError("dodo_unreachable") from None
    finally:
        if owns_client:
            await http.aclose()

    if int(getattr(response, "status_code", 0)) >= 400:
        raise _reject(response, action="checkout")

    try:
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError("response is not an object")
        session_id = str(body.get("session_id") or "")
        checkout_url = str(body.get("checkout_url") or "")
    except (ValueError, TypeError, AttributeError):
        raise DodoGatewayError("dodo_bad_response") from None

    if not _ID.fullmatch(session_id) or not checkout_url.startswith("https://"):
        # A null checkout_url happens with confirm:true / payment_method_id;
        # we never set those, so a missing URL is a real upstream anomaly.
        raise DodoGatewayError("dodo_bad_response")
    return {
        "id": session_id,
        "url": checkout_url,
        "request_id": request_id,
        "mode": "test" if is_test_mode() else "live",
    }


async def fetch_payment(
    payment_id: str,
    *,
    client: Any | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Authoritative ``GET /payments/{id}`` for server-side reconciliation.

    A browser never supplies a status: it may only name a payment_id and we
    ask Dodo ourselves. Only Dodo's own ``succeeded`` status can flip an order
    to ``paid``. ``checkout_session_id`` from the response maps back to our
    locally created order.
    """
    pid = (payment_id or "").strip()
    if not _ID.fullmatch(pid):
        raise DodoConfigurationError("dodo_invalid_payment_id")
    key = api_key()
    base = api_base()

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout)
    try:
        try:
            response = await http.get(
                f"{base}/payments/{pid}", headers=_headers(key)
            )
        except httpx.HTTPError:
            logger.warning("dodo payment lookup failed | kind=network_error")
            raise DodoGatewayError("dodo_unreachable") from None
    finally:
        if owns_client:
            await http.aclose()

    if int(getattr(response, "status_code", 0)) >= 400:
        raise _reject(response, action="payment lookup")

    try:
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError("payment payload is not an object")
        status = str(body.get("status") or "")
        raw_amount = body.get("total_amount")
        amount = int(raw_amount) if isinstance(raw_amount, int) and not isinstance(raw_amount, bool) else None
        currency = str(body.get("currency") or "")
    except (ValueError, TypeError, AttributeError):
        raise DodoGatewayError("dodo_bad_response") from None

    return {
        "id": str(body.get("payment_id") or pid),
        "checkout_session_id": str(body.get("checkout_session_id") or ""),
        "status": status,
        "paid": status.lower() in _PAID_STATUSES,
        "amount_total": amount,
        "currency": currency[:8] or None,
        "mode": "test" if is_test_mode() else "live",
    }


# ---------------------------------------------------------------------------
# Standard Webhooks signature verification
# ---------------------------------------------------------------------------
def _signing_key(secret: str) -> tuple[bytes, str]:
    """Derive HMAC key bytes from a Dodo webhook secret.

    ``whsec_<base64>`` -> strip the prefix and base64-decode. A bare base64
    string is also accepted. Anything that cannot be decoded is used verbatim
    as UTF-8 bytes (some dashboards hand out plain secrets); ``kind`` surfaces
    that deviation in diagnostics without ever printing the secret.
    """
    text = _unquote_env_value(_clean_key(secret))
    if not text:
        return b"", "none"
    if text.startswith("whsec_"):
        body = text[len("whsec_") :]
        kind = "whsec_base64"
    else:
        body = text
        kind = "base64"
    if not body:
        return b"", "malformed"
    # Accept standard and URL-safe base64 and add missing padding.
    normalised = body.replace("-", "+").replace("_", "/")
    padded = normalised + "=" * (-len(normalised) % 4)
    try:
        key = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return text.encode("utf-8"), "raw"
    if not key:
        return text.encode("utf-8"), "raw"
    return key, kind


def parse_signature_header(header: str | None) -> list[str] | None:
    """Parse ``v1,<b64> v1,<b64>`` into a list of v1 signatures.

    Returns ``None`` when the header is missing or has no valid v1 entry.
    Non-v1 versions are ignored so a future v2 does not break verification.
    """
    if not header:
        return None
    signatures: list[str] = []
    for part in header.split():
        matched = _V1_SIG.fullmatch(part.strip())
        if matched:
            signatures.append(matched.group(1))
    return signatures or None


def _normalise_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        out[str(key).lower()] = str(value or "")
    return out


def _header_values(
    headers: Mapping[str, str] | None,
    webhook_id: str | None,
    webhook_timestamp: str | None,
    webhook_signature: str | None,
) -> tuple[str, str, str]:
    normalised = _normalise_headers(headers)
    return (
        webhook_id if webhook_id is not None else normalised.get("webhook-id", ""),
        webhook_timestamp
        if webhook_timestamp is not None
        else normalised.get("webhook-timestamp", ""),
        webhook_signature
        if webhook_signature is not None
        else normalised.get("webhook-signature", ""),
    )


def _expected_signature(
    key: bytes, payload: bytes, webhook_id: str, timestamp: str
) -> str:
    """base64(HMAC-SHA256(key, b"{id}.{ts}." + raw_body)).

    The prefix is built from the exact header values and the body is appended
    as RECEIVED bytes. Never decode/re-encode or json.dumps the body: a single
    whitespace difference breaks the HMAC.
    """
    signed = f"{webhook_id}.{timestamp}.".encode("utf-8") + bytes(payload)
    digest = hmac.new(key, signed, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_webhook_signature(
    payload: bytes,
    headers: Mapping[str, str] | None = None,
    *,
    webhook_id: str | None = None,
    webhook_timestamp: str | None = None,
    webhook_signature: str | None = None,
    secret: str | None = None,
    tolerance_s: int | None = None,
    now: int | None = None,
) -> bool:
    """Verify a Dodo (Standard Webhooks) delivery against the raw body.

    ``payload`` MUST be the exact bytes received. An empty secret is always
    rejected. Timestamp tolerance defaults to the Standard Webhooks value of
    300 s; pass ``tolerance_s=-1`` to disable it (local clock debugging only).
    """
    whsec = (
        _unquote_env_value(_clean_key(secret))
        if secret is not None
        else webhook_secret()
    )
    if not whsec:
        return False
    key, _ = _signing_key(whsec)
    if not key:
        return False

    event_id, timestamp, signature_header = _header_values(
        headers, webhook_id, webhook_timestamp, webhook_signature
    )
    if not event_id or not _TS.match(timestamp):
        return False
    signatures = parse_signature_header(signature_header)
    if signatures is None:
        return False

    tolerance = (
        tolerance_s
        if tolerance_s is not None
        else settings.DODO_WEBHOOK_TOLERANCE_S
    )
    if tolerance is not None and tolerance >= 0:
        current = int(time.time()) if now is None else now
        try:
            if abs(current - int(timestamp)) > tolerance:
                return False
        except (TypeError, ValueError):
            return False

    expected = _expected_signature(key, payload, event_id, timestamp)
    return any(hmac.compare_digest(expected, sig) for sig in signatures)


def webhook_diagnostic(
    payload: bytes,
    headers: Mapping[str, str] | None = None,
    *,
    webhook_id: str | None = None,
    webhook_timestamp: str | None = None,
    webhook_signature: str | None = None,
    secret: str | None = None,
    tolerance_s: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Explain a rejected webhook WITHOUT leaking secret / body / signatures.

    ``signature_match`` vs ``ts_fresh`` is the decisive pair:
      * match=True, fresh=False  -> clock skew, not the secret
      * match=False, parse=ok    -> wrong secret / wrong endpoint / body altered
      * parse=malformed          -> proxy stripped or mangled the header
    """
    event_id, timestamp, signature_header = _header_values(
        headers, webhook_id, webhook_timestamp, webhook_signature
    )
    whsec = (
        _unquote_env_value(_clean_key(secret))
        if secret is not None
        else webhook_secret()
    )
    _, kind = _signing_key(whsec)
    signatures = parse_signature_header(signature_header)

    out: dict[str, Any] = {
        "headers": {
            "webhook_id": "present" if event_id else "missing",
            "webhook_timestamp": "present" if timestamp else "missing",
            "webhook_signature": "present" if signature_header else "missing",
        },
        "parse": "unknown",
        "timestamp_valid": bool(_TS.match(timestamp)),
        "ts_age_s": "none",
        "tolerance_s": "none",
        "ts_fresh": False,
        "signature_count": len(signatures or []),
        "signature_match": False,
        "secret_present": bool(whsec),
        "secret_len": len(whsec),
        "secret_kind": kind,
        "secret_source": "explicit" if secret is not None else webhook_secret_source(),
        "body_len": len(payload or b""),
        "body_is_bytes": isinstance(payload, (bytes, bytearray)),
    }
    if signatures is None:
        out["parse"] = "malformed"
        return out
    out["parse"] = "ok"

    tolerance = (
        tolerance_s
        if tolerance_s is not None
        else settings.DODO_WEBHOOK_TOLERANCE_S
    )
    out["tolerance_s"] = -1 if tolerance is None else tolerance
    if tolerance is None or tolerance < 0:
        out["ts_fresh"] = True
    else:
        current = int(time.time()) if now is None else now
        try:
            age = abs(current - int(timestamp))
        except (TypeError, ValueError):
            return out
        out["ts_age_s"] = age
        out["ts_fresh"] = age <= tolerance

    if whsec and isinstance(payload, (bytes, bytearray)) and _TS.match(timestamp):
        key, _ = _signing_key(whsec)
        expected = _expected_signature(key, payload, event_id, timestamp)
        out["signature_match"] = any(
            hmac.compare_digest(expected, sig) for sig in signatures
        )
    return out


def verified_event(
    payload: bytes,
    headers: Mapping[str, str] | None,
    *,
    secret: str | None = None,
    tolerance_s: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify THEN parse. Raises ``DodoWebhookError`` on any failure.

    The returned dict contains only minimum, non-PII fields needed to update
    an order. The raw payload is never returned, persisted or logged.
    """
    if not verify_webhook_signature(
        payload,
        headers,
        secret=secret,
        tolerance_s=tolerance_s,
        now=now,
    ):
        raise DodoWebhookError("invalid_signature")

    normalised = _normalise_headers(headers)
    event_id = normalised.get("webhook-id", "")
    try:
        event = json.loads(payload)
        if not isinstance(event, dict):
            raise ValueError("event is not an object")
        event_type = str(event.get("type") or "")
        data = event.get("data") if isinstance(event.get("data"), dict) else {}
    except (ValueError, TypeError, AttributeError):
        raise DodoWebhookError("invalid_payload") from None
    if not event_id or not event_type:
        raise DodoWebhookError("invalid_payload")

    raw_amount = data.get("total_amount") or data.get("amount")
    amount = (
        int(raw_amount)
        if isinstance(raw_amount, int) and not isinstance(raw_amount, bool)
        else None
    )
    return {
        "event_id": event_id,
        "event_type": event_type,
        "business_id": str(event.get("business_id") or ""),
        "payload_type": str(data.get("payload_type") or ""),
        "checkout_session_id": str(data.get("checkout_session_id") or ""),
        "payment_id": str(data.get("payment_id") or ""),
        "refund_id": str(data.get("refund_id") or ""),
        "status": str(data.get("status") or "").lower(),
        "is_partial": bool(data.get("is_partial")),
        "amount_total": amount,
        "currency": (str(data.get("currency") or "")[:8] or None),
    }


__all__ = [
    "LIVE_BASE",
    "TEST_BASE",
    "DodoConfigurationError",
    "DodoGatewayError",
    "DodoWebhookError",
    "api_base",
    "api_key",
    "create_checkout",
    "fetch_payment",
    "is_dodo_configured",
    "is_test_mode",
    "key_kind",
    "parse_signature_header",
    "verified_event",
    "verify_webhook_signature",
    "webhook_diagnostic",
    "webhook_secret",
    "webhook_secret_configured",
    "webhook_secret_source",
]
