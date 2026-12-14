"""Paddle Billing REST gateway: transactions, notification settings, webhook signatures.

Uses only the already-installed ``httpx`` plus stdlib ``hmac`` / ``hashlib``.
No Paddle SDK, zero ``pip install``. The official Python SDK's ``Verifier``
only accepts Flask/Django request objects; FastAPI must verify manually.

Verified against Paddle Billing developer docs (2026-12-10)
-----------------------------------------------------------
1. Auth is ``Authorization: Bearer <api_key>`` (Creem used ``x-api-key``).
2. Sandbox ``https://sandbox-api.paddle.com`` / production
   ``https://api.paddle.com``. Paddle API keys carry environment in the key
   itself (``pdl_sdbx_apikey_...`` vs ``pdl_live_apikey_...``); using a live
   key against the sandbox host fails. Our ``PADDLE_ENVIRONMENT`` still
   declares the target explicitly (default ``sandbox`` = fail safe). Sandbox
   and live are separate accounts: notification destinations and their secret
   keys are NOT shared between them.
3. **Every** API request MUST send ``Paddle-Version: 1``. Omitting it is
   rejected with 403, which is indistinguishable from a missing permission
   unless the upstream ``error.code`` is logged.
4. ``POST /transactions`` with ``items:[{price_id, quantity}]``,
   ``collection_mode:"automatic"`` and ``custom_data``. The hosted checkout
   link is in the response at ``data.checkout.url``. Paddle requires a default
   payment link / approved domain to be configured in Checkout settings;
   sandbox domains are approved automatically.
5. ``Paddle-Signature: ts=<unix>;h1=<hex>[;h1=<hex>]`` where
   ``h1 = HMAC_SHA256(secret, ts + ":" + raw_body)`` as lowercase hex.
   The official SDKs enforce a **5 second** replay tolerance; multiple ``h1``
   values appear during secret rotation. The signed material must be built
   from the raw bytes -- never decode/re-encode the body.

403 troubleshooting (2026-12-10 incident)
-----------------------------------------
Paddle defines 403 ``forbidden`` as "the authentication method used doesn't
have permission to perform that request". Four causes, in order:
  * missing ``Paddle-Version: 1`` (fixed here);
  * API key lacks ``transaction.write`` (creating transactions) or
    ``notification_setting.write`` (registering webhooks);
  * live key sent to the sandbox host, or vice versa;
  * legacy pre-2025-05-06 keys (50 lowercase alphanumerics, no ``pdl_``
    prefix) carry no permissions at all and cannot create transactions.
Only the upstream ``error.code`` and ``meta.request_id`` are logged -- the
``detail`` field may contain PII and must never enter our logs.

``data.checkout.url`` is NOT a Paddle-hosted cashier: the API docs define it
as an approved-domain payment link composed of the account's default payment
URL plus ``?_ptxn=<txn_id>``. Opening it on a page without Paddle.js simply
lands back on that page. The browser therefore loads Paddle.js v2 and calls
``Paddle.Checkout.open({transactionId, settings:{displayMode:"overlay"}})``;
sandbox sessions must call ``Paddle.Environment.set("sandbox")`` first.
See DEPLOY_paddle_1210.md.

Security conventions
--------------------
* API key / webhook secret never reach the front end, logs or stdout.
* Raw webhook payloads are never persisted or logged -- only the minimum
  ``event_id`` / ``event_type`` / ``data.id`` fields are read.
* Missing key means fail-closed: no outbound request is made.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import time
from typing import Any

import httpx

from app.core.config import ROOT, settings

logger = logging.getLogger("vettedroom.paddle")

SANDBOX_BASE = "https://sandbox-api.paddle.com"
LIVE_BASE = "https://api.paddle.com"
PADDLE_VERSION = "1"
_PRODUCTION_NAMES = frozenset({"production", "prod", "live"})
_USER_AGENT = "vettedroom-billing/1.0"
_TS = re.compile(r"^\d{10,12}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_PRICE_ID = re.compile(r"^pri_[a-z\d]{26}$")
_TXN_ID = re.compile(r"^txn_[a-z\d_]{1,64}$")
_PAID_STATUSES = frozenset({"paid", "completed"})
_SAFE_ERROR_CODES = frozenset(
    {
        "forbidden",
        "invalid_token",
        "authentication_missing",
        "authentication_malformed",
        "rate_limited",
        "not_found",
        "invalid_field",  # Paddle's 400 validation code
    }
)
_EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9_]{20,}\b")
_FIELD = re.compile(r"[A-Za-z0-9_.\[\]-]{1,80}")


class PaddleConfigurationError(RuntimeError):
    """Paddle is not configured, or the configuration is invalid."""


class PaddleGatewayError(RuntimeError):
    """Upstream call failed. Only an opaque code is exposed to callers.

    ``diagnostic`` carries safe, field-level Paddle validation hints for our
    own logs and API responses. It never contains the API key, raw payloads,
    or customer data.
    """

    def __init__(self, code: str, diagnostic: dict[str, str] | None = None) -> None:
        self.code = code
        self.diagnostic = diagnostic or {}
        super().__init__(code)


def _clean_key(value: str | None) -> str:
    """Strip every whitespace char, including CR/LF and NBSP from a pasted key.

    A trailing newline from ``.env`` or a copy-paste from the dashboard used
    to survive ``.strip()`` in the middle of a value and corrupt the Bearer
    token. Paddle keys never contain whitespace, so removing all of it is safe.
    """
    return re.sub(r"\s+", "", value or "")


def _unquote_env_value(value: str) -> str:
    """Remove matching surrounding quotes left by a pasted env value."""
    text = (value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1].strip()
    return text


def _webhook_secret_from_env_file() -> str:
    """Read the .env file with python-dotenv's last-write-wins semantics.

    pydantic-settings never overrides a process environment variable with the
    .env file. A systemd ``Environment=PADDLE_WEBHOOK_SECRET=`` (or an exported
    empty variable) therefore hides a perfectly valid .env entry. Duplicate
    keys behave the same way: the LAST line wins, so a blank line appended by
    an earlier cutover silently blanks the secret. Re-reading the file here is
    a narrow, read-only fallback for exactly this case.
    """
    try:
        from dotenv import dotenv_values

        values = dotenv_values(str(ROOT / ".env"))
        raw = str(values.get("PADDLE_WEBHOOK_SECRET") or "")
    except Exception:  # noqa: BLE001 - config fallback must never raise in a webhook
        return ""
    return _unquote_env_value(_clean_key(raw))


def _resolved_webhook_secret() -> tuple[str, str]:
    """Return the effective signing secret and where it came from.

    The source label is safe to log (``settings`` / ``dotenv`` / ``none``); the
    secret itself is never logged or returned to a client.
    """
    configured = _unquote_env_value(_clean_key(settings.PADDLE_WEBHOOK_SECRET))
    if configured:
        return configured, "settings"
    from_file = _webhook_secret_from_env_file()
    if from_file:
        return from_file, "dotenv"
    return "", "none"


def webhook_secret() -> str:
    """Effective Paddle webhook secret, whatever shadowed the settings value."""
    return _resolved_webhook_secret()[0]


def webhook_secret_source() -> str:
    """Where the effective secret came from, for safe operator diagnostics."""
    return _resolved_webhook_secret()[1]


def api_key() -> str:
    key = _clean_key(settings.PADDLE_API_KEY)
    if not key:
        raise PaddleConfigurationError("paddle_not_configured")
    return key


def key_kind(key: str) -> str:
    """Non-secret classification for logs only -- never returned to a client."""
    clean = _clean_key(key)
    if clean.startswith("pdl_sdbx_apikey_"):
        return "sandbox"
    if clean.startswith("pdl_live_apikey_"):
        return "live"
    if re.fullmatch(r"[a-z0-9]{50}", clean):
        return "legacy_no_permissions"
    return "unrecognised"


def is_sandbox() -> bool:
    """Sandbox unless production is explicitly declared (fail-safe default)."""
    env = (settings.PADDLE_ENVIRONMENT or "").strip().lower()
    return env not in _PRODUCTION_NAMES


def api_base() -> str:
    override = (settings.PADDLE_API_BASE or "").strip().rstrip("/")
    if override:
        return override
    return SANDBOX_BASE if is_sandbox() else LIVE_BASE


def is_paddle_configured() -> bool:
    """For /billing/config and Admin health: can we take a payment?"""
    try:
        api_key()
        return bool((settings.PADDLE_PRICE_ID or "").strip())
    except PaddleConfigurationError:
        return False


def webhook_secret_configured() -> bool:
    return bool(webhook_secret())


def _headers(key: str) -> dict[str, str]:
    return {
        "Authorization": "Bearer " + _clean_key(key),
        "Paddle-Version": PADDLE_VERSION,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }


def _sanitise_detail(value: Any) -> str:
    """Keep Paddle's field-validation text useful but free of PII / secrets.

    Emails, long tokens (a pasted price/customer ID) and non-ASCII runs are
    replaced. What remains is Paddle's fixed validation template, which is
    exactly what we need to diagnose a 400.
    """
    text = _EMAIL.sub("[email]", str(value or ""))
    text = _LONG_TOKEN.sub("[token]", text)
    text = "".join(c if 32 <= ord(c) < 127 else " " for c in text)
    return re.sub(r"\s+", " ", text).strip()[:200]


def _upstream_diagnostic(response: Any) -> dict[str, str]:
    """Return safe, field-level diagnostics from a Paddle error response.

    A 400 looks like ``{"error":{"code":"invalid_field","errors":[
    {"field":"items.0.price_id","message":"..."}]},"meta":{"request_id":"..."}}``.
    We keep the error code, field names (strongly validated), request id and
    aggressively sanitised validation text. The API key and raw payloads are
    never read; PII-bearing values cannot survive ``_sanitise_detail``.
    """
    out: dict[str, str] = {}
    try:
        body = response.json()
    except Exception:
        return out
    if not isinstance(body, dict):
        return out

    error = body.get("error")
    if isinstance(error, dict):
        raw_code = str(error.get("code") or "")
        out["error"] = raw_code if raw_code in _SAFE_ERROR_CODES else "other"
        parts: list[str] = []
        top_detail = _sanitise_detail(error.get("detail"))
        if top_detail:
            parts.append(top_detail)
        fields: list[str] = []
        for item in error.get("errors") or []:
            if not isinstance(item, dict):
                continue
            field = str(item.get("field") or "")
            if field and _FIELD.fullmatch(field):
                fields.append(field)
            message = _sanitise_detail(item.get("message"))
            if message:
                parts.append(message)
        if fields:
            out["fields"] = ",".join(fields[:8])
        if parts:
            out["detail"] = " | ".join(parts[:4])[:200]

    meta = body.get("meta")
    if isinstance(meta, dict):
        raw_id = str(meta.get("request_id") or "")
        if re.fullmatch(r"[0-9a-fA-F-]{8,64}", raw_id):
            out["request_id"] = raw_id
    return out


def parse_signature_header(header: str | None) -> tuple[str, list[str]] | None:
    """Parse ``ts=<unix>;h1=<hex>[;h1=<hex>]``.

    Returns ``None`` on any malformed part. ``h1`` is 64 hex chars and at
    least one is required; extra ones are kept for rotation tolerance.
    """
    if not header:
        return None
    ts: str | None = None
    signatures: list[str] = []
    for part in header.split(";"):
        part = part.strip()
        if part.startswith("ts="):
            ts = part[3:].strip()
        elif part.startswith("h1="):
            signatures.append(part[3:].strip())
    if not ts or not _TS.match(ts) or not signatures:
        return None
    if any(not _HEX64.match(sig) for sig in signatures):
        return None
    return ts, signatures


def verify_webhook_signature(
    payload: bytes,
    signature_header: str | None,
    secret: str | None = None,
    tolerance_s: int | None = None,
    now: int | None = None,
) -> bool:
    """Verify a ``Paddle-Signature`` header against the raw request body.

    ``payload`` MUST be the exact bytes received. The signed material is
    ``ts.encode() + b":" + payload``; building it from ``str(payload)`` or a
    re-serialized JSON object would silently break the signature.

    An empty secret is always rejected (an empty HMAC key can be forged by
    anyone). Timestamp tolerance defaults to Paddle's SDK value of 5s; pass
    ``tolerance_s=None`` explicitly to disable it (tests / clock debugging).
    """
    whsec = (
        _unquote_env_value(_clean_key(secret))
        if secret is not None
        else webhook_secret()
    )
    if not whsec:
        return False
    parsed = parse_signature_header(signature_header)
    if parsed is None:
        return False
    ts, signatures = parsed

    tolerance = (
        tolerance_s
        if tolerance_s is not None
        else settings.PADDLE_WEBHOOK_TOLERANCE_S
    )
    if tolerance is not None and tolerance >= 0:
        current = int(time.time()) if now is None else now
        try:
            if abs(current - int(ts)) > tolerance:
                return False
        except (TypeError, ValueError):
            return False

    signed = ts.encode("ascii") + b":" + payload
    expected = hmac.new(whsec.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig.lower()) for sig in signatures)


def webhook_diagnostic(
    payload: bytes,
    signature_header: str | None,
    secret: str | None = None,
    tolerance_s: int | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Explain a rejected webhook WITHOUT leaking the secret, body or signature.

    ``signature_match`` vs ``ts_fresh`` is the decisive pair:
      * match=True, fresh=False  -> clock/tolerance problem, not the secret
      * match=False, header=ok   -> wrong secret, wrong destination, or a body
        that middleware transformed; compare the configured secret with the
        one shown on the notification destination that actually sent the event
      * parse=malformed          -> proxy stripped/mangled the header
    """
    out: dict[str, Any] = {
        "header": "present" if signature_header else "missing",
        "parse": "unknown",
        "ts_age_s": "none",
        "tolerance_s": "none",
        "ts_fresh": False,
        "h1_count": 0,
        "signature_match": False,
        "secret_present": False,
        "secret_len": 0,
        "secret_kind": "none",
        "secret_source": "explicit" if secret is not None else webhook_secret_source(),
        "body_len": len(payload or b""),
        "body_is_bytes": isinstance(payload, (bytes, bytearray)),
    }
    whsec = (
        _unquote_env_value(_clean_key(secret))
        if secret is not None
        else webhook_secret()
    )
    out["secret_present"] = bool(whsec)
    out["secret_len"] = len(whsec)
    if whsec.startswith(("pdl_ntfset_", "pdl_ntsetf_")):
        out["secret_kind"] = "notification_secret"
    elif whsec.startswith("whsec_"):
        out["secret_kind"] = "whsec_prefix"
    elif whsec:
        out["secret_kind"] = "unrecognised"

    parsed = parse_signature_header(signature_header)
    if parsed is None:
        out["parse"] = "malformed"
        return out
    out["parse"] = "ok"

    ts, signatures = parsed
    out["h1_count"] = len(signatures)

    tolerance = (
        tolerance_s
        if tolerance_s is not None
        else settings.PADDLE_WEBHOOK_TOLERANCE_S
    )
    out["tolerance_s"] = -1 if tolerance is None else tolerance
    if tolerance is None or tolerance < 0:
        out["ts_fresh"] = True
    else:
        current = int(time.time()) if now is None else now
        try:
            age = abs(current - int(ts))
        except (TypeError, ValueError):
            return out
        out["ts_age_s"] = age
        out["ts_fresh"] = age <= tolerance

    if whsec and isinstance(payload, (bytes, bytearray)):
        signed = ts.encode("ascii") + b":" + bytes(payload)
        expected = hmac.new(whsec.encode("utf-8"), signed, hashlib.sha256).hexdigest()
        out["signature_match"] = any(
            hmac.compare_digest(expected, sig.lower()) for sig in signatures
        )
    return out


async def create_checkout(
    *,
    user_id: str,
    price_id: str,
    request_id: str,
) -> dict[str, Any]:
    """Create a Paddle transaction and return its hosted checkout link.

    ``price_id`` comes from server-side config only; the HTTP endpoint does
    not accept any price/product parameter from the browser. ``request_id``
    and the internal ``user_id`` are stored in ``custom_data`` so Paddle
    echoes them back in webhooks and API responses.

    Returns ``{id, url, request_id, mode}``. ``id`` is the Paddle transaction
    id (``txn_...``) and is our payment_orders correlation key.
    """
    key = api_key()
    base = api_base()
    if not _PRICE_ID.fullmatch(price_id):
        # Reject a product ID (pro_...), a live price in sandbox, or a typo
        # locally. A round trip to Paddle would only return an opaque 400.
        raise PaddleConfigurationError("paddle_invalid_price_id")
    body: dict[str, Any] = {
        "items": [{"price_id": price_id, "quantity": 1}],
        "collection_mode": "automatic",
        "custom_data": {"user_id": user_id, "request_id": request_id},
    }

    # NOTE: do NOT put a success URL in "checkout.url". In Paddle Billing that
    # field means "approved domain used to build the payment link", not a
    # post-payment redirect; passing an unapproved domain breaks the call.
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{base}/transactions", json=body, headers=_headers(key)
            )
    except httpx.HTTPError:
        logger.warning("paddle checkout request failed | kind=network_error")
        raise PaddleGatewayError("paddle_unreachable") from None

    if response.status_code >= 400:
        diag = _upstream_diagnostic(response)
        error_code = diag.get("error", "")
        hint = {
            "forbidden": "key_permission_or_version_header",
            "invalid_token": "wrong_key_or_environment",
            "authentication_missing": "missing_authorization_header",
            "authentication_malformed": "malformed_authorization_header",
            "invalid_field": "check_price_id_and_payment_link_setup",
        }.get(error_code, "see_paddle_error_code")
        # Safe fields only: status / error code / request id / key class /
        # validated field names / sanitised validation text. Never the key.
        logger.warning(
            "paddle checkout rejected | status=%s error=%s request_id=%s "
            "key_kind=%s fields=%s detail=%s hint=%s",
            response.status_code,
            error_code or "unknown",
            diag.get("request_id") or "none",
            key_kind(key),
            diag.get("fields") or "none",
            diag.get("detail") or "none",
            hint,
        )
        code = "paddle_auth_failed" if response.status_code in (401, 403) else (
            "paddle_rate_limited" if response.status_code == 429 else (
                "paddle_invalid_request" if response.status_code == 400
                else "paddle_rejected"
            )
        )
        raise PaddleGatewayError(code, diagnostic=diag)

    try:
        payload = response.json()
        txn = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(txn, dict):
            txn = payload
        txn_id = str(txn.get("id") or "")
        checkout = txn.get("checkout") or {}
        url = str(checkout.get("url") or "") if isinstance(checkout, dict) else ""
    except (ValueError, KeyError, TypeError, AttributeError):
        raise PaddleGatewayError("paddle_bad_response") from None

    if not txn_id or not url.startswith("https://"):
        raise PaddleGatewayError("paddle_bad_response")
    return {
        "id": txn_id,
        "url": url,
        "request_id": request_id,
        "mode": "sandbox" if is_sandbox() else "production",
    }


async def fetch_transaction(transaction_id: str) -> dict[str, Any]:
    """Authoritative ``GET /transactions/{id}`` for webhook-outage recovery.

    This is deliberately a server-to-server call with the secret API key. A
    browser never supplies a status or amount: it can only name a transaction
    that is already an order belonging to the signed-in user. Only Paddle's
    own ``paid`` / ``completed`` status can flip our order to ``paid``.
    """
    txn_id = (transaction_id or "").strip()
    if not _TXN_ID.fullmatch(txn_id):
        raise PaddleConfigurationError("paddle_invalid_transaction_id")
    key = api_key()
    base = api_base()
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(
                f"{base}/transactions/{txn_id}", headers=_headers(key)
            )
    except httpx.HTTPError:
        logger.warning("paddle transaction lookup failed | kind=network_error")
        raise PaddleGatewayError("paddle_unreachable") from None

    status_code = int(getattr(response, "status_code", 0))
    if status_code >= 400:
        diag = _upstream_diagnostic(response)
        logger.warning(
            "paddle transaction lookup rejected | status=%s error=%s "
            "request_id=%s key_kind=%s",
            status_code,
            diag.get("error") or "unknown",
            diag.get("request_id") or "none",
            key_kind(key),
        )
        if status_code in (401, 403):
            code = "paddle_auth_failed"
        elif status_code == 404:
            code = "paddle_transaction_not_found"
        elif status_code == 429:
            code = "paddle_rate_limited"
        else:
            code = "paddle_rejected"
        raise PaddleGatewayError(code, diagnostic=diag)

    try:
        body = response.json()
        txn = body.get("data") if isinstance(body, dict) else None
        if not isinstance(txn, dict):
            raise ValueError("transaction payload is not an object")
        status = str(txn.get("status") or "")
        details = txn.get("details") or {}
        totals = details.get("totals") if isinstance(details, dict) else {}
        amount = ""
        currency = ""
        if isinstance(totals, dict):
            amount = str(totals.get("total") or "")
            currency = str(totals.get("currency_code") or "")
    except (ValueError, TypeError, AttributeError, KeyError):
        raise PaddleGatewayError("paddle_bad_response") from None

    return {
        "id": str(txn.get("id") or txn_id),
        "status": status,
        "paid": status in _PAID_STATUSES,
        "amount_total": amount,
        "currency": currency,
        "mode": "sandbox" if is_sandbox() else "production",
    }


async def list_refund_adjustments(
    transaction_ids: list[str],
    *,
    client: Any | None = None,
    timeout: float = 15.0,
) -> list[dict[str, Any]]:
    """Approved refund/chargeback adjustments for the given transactions.

    Used by the reconciliation safety net: a pending live refund is approved
    asynchronously, and our current notification destination only subscribes
    to ``adjustment.created``. A periodic sweep of ``GET /adjustments`` closes
    that gap without touching Paddle's locked dashboard configuration.
    """
    ids = [str(value).strip() for value in transaction_ids if str(value).strip()]
    if not ids:
        return []
    key = api_key()
    base = api_base()
    params = {
        "transaction_id": ",".join(dict.fromkeys(ids[:50])),
        "action": "refund,chargeback",
        "status": "approved",
        "per_page": 50,
    }
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout)
    try:
        try:
            response = await http.get(
                f"{base}/adjustments", params=params, headers=_headers(key)
            )
        except httpx.HTTPError:
            raise PaddleGatewayError("paddle_unreachable") from None
    finally:
        if owns_client:
            await http.aclose()

    status = int(getattr(response, "status_code", 0))
    if status >= 400:
        diag = _upstream_diagnostic(response)
        logger.warning(
            "paddle adjustment lookup rejected | status=%s error=%s request_id=%s",
            status,
            diag.get("error") or "unknown",
            diag.get("request_id") or "none",
        )
        code = "paddle_auth_failed" if status in (401, 403) else (
            "paddle_rate_limited" if status == 429 else "paddle_rejected"
        )
        raise PaddleGatewayError(code, diagnostic=diag)

    try:
        body = response.json()
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, list):
            raise ValueError("adjustments payload is not a list")
    except (ValueError, TypeError, AttributeError):
        raise PaddleGatewayError("paddle_bad_response") from None

    out: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        adjustment_id = str(item.get("id") or "")
        txn_id = str(item.get("transaction_id") or "")
        if not adjustment_id or not txn_id:
            continue
        out.append(
            {
                "id": adjustment_id,
                "transaction_id": txn_id,
                "action": str(item.get("action") or ""),
                "status": str(item.get("status") or ""),
            }
        )
    return out


def create_notification_setting(
    *,
    url: str,
    events: list[str],
    description: str,
    key: str | None = None,
    base: str | None = None,
    client: Any | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Synchronous ``POST /notification-settings`` (webhook destination).

    Returns ``{id, secret, url, events, mode}``. ``endpoint_secret_key`` is
    only returned on create -- persist it immediately. ``traffic_source`` is
    set to ``all`` so Paddle's webhook *simulator* events can reach us too,
    which is how we verify connectivity without a real card charge.
    """
    api_key_value = _clean_key(key or api_key())
    endpoint_base = (base or api_base()).rstrip("/")
    payload: dict[str, Any] = {
        "description": description,
        "type": "url",
        "destination": url,
        "subscribed_events": events,
        "traffic_source": "all",
        "include_sensitive_fields": False,
    }

    owns_client = client is None
    http = client or httpx.Client(timeout=timeout)
    try:
        try:
            response = http.post(
                f"{endpoint_base}/notification-settings",
                json=payload,
                headers=_headers(api_key_value),
            )
        except httpx.HTTPError:
            raise PaddleGatewayError("paddle_unreachable") from None
    finally:
        if owns_client:
            http.close()

    status = int(getattr(response, "status_code", 0))
    if status >= 400:
        diag = _upstream_diagnostic(response)
        logger.warning(
            "paddle notification setting rejected | status=%s error=%s "
            "request_id=%s key_kind=%s fields=%s detail=%s",
            status,
            diag.get("error") or "unknown",
            diag.get("request_id") or "none",
            key_kind(api_key_value),
            diag.get("fields") or "none",
            diag.get("detail") or "none",
        )
        if status in (401, 403):
            code = "paddle_webhook_scope_denied"
        elif status == 429:
            code = "paddle_rate_limited"
        elif status == 409:
            code = "paddle_webhook_exists"
        else:
            code = "paddle_rejected"
        raise PaddleGatewayError(code)

    try:
        payload_out = response.json()
        data = payload_out.get("data") if isinstance(payload_out, dict) else None
        if not isinstance(data, dict):
            data = payload_out
    except (ValueError, AttributeError):
        raise PaddleGatewayError("paddle_bad_response") from None

    secret = str((data or {}).get("endpoint_secret_key") or "")
    if not secret:
        raise PaddleGatewayError("paddle_missing_secret")
    return {
        "id": str((data or {}).get("id") or ""),
        "secret": secret,
        "url": str((data or {}).get("destination") or url),
        "events": list(events),
        "mode": "sandbox" if is_sandbox() else "production",
    }


__all__ = [
    "LIVE_BASE",
    "PADDLE_VERSION",
    "PaddleConfigurationError",
    "PaddleGatewayError",
    "SANDBOX_BASE",
    "api_base",
    "api_key",
    "create_checkout",
    "create_notification_setting",
    "fetch_transaction",
    "is_paddle_configured",
    "is_sandbox",
    "key_kind",
    "list_refund_adjustments",
    "parse_signature_header",
    "verify_webhook_signature",
    "webhook_diagnostic",
    "webhook_secret",
    "webhook_secret_configured",
    "webhook_secret_source",
]
