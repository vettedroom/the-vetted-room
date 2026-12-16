# The Vetted Room

Privacy-first access infrastructure for high-trust rooms.

The Vetted Room lets users prove an asset tier (A8/A9) without exposing balances or PII, using Passkey (WebAuthn), zkTLS (Primus Labs), SD-JWT verifiable credentials, and a dynamic, replay-resistant Door Pass QR for gated access.

- Website: https://thevettedroom.com
- Product Hunt: https://www.producthunt.com/products/the-vetted-room
- Demo A8 card is mock-issued for showcase. We do not claim real user asset verification yet.
- Payment never grants a tier. A8/A9 credentials can only be issued by the verification callback (`tier_scope = net_worth`).
- No custody, no asset management, no trade matching.

---

## 中文摘要

面向高信任房间的隐私优先准入基础设施。

The Vetted Room 让用户在不暴露余额和个人身份信息（PII）的前提下，证明自己达到某个资产层级（A8/A9）：使用 Passkey（WebAuthn）、zkTLS（Primus Labs）、SD-JWT 可验证凭证，以及防截图/防重放的动态 Door Pass 二维码完成门禁准入。

- 官网：https://thevettedroom.com
- Product Hunt：https://www.producthunt.com/products/the-vetted-room
- 演示 A8 卡片为展示用模拟签发；目前不宣称已完成真实用户资产验证。
- 付款永不授予层级。A8/A9 只能由验证回调签发（`tier_scope = net_worth`）。
- 不做资金托管、不代客理财、不撮合交易。

---
# Vetted Room

**A verification-gated private network for high-net-worth members — prove you qualify without ever revealing what you're worth.**

> zkTLS asset-threshold verification · Passkey-bound SD-JWT credentials · anti-screenshot door-pass QR

Members complete a **zkTLS** threshold check (net worth ≥ ¥10M for A8, ≥ ¥100M for A9), receive a **Selective-Disclosure JWT VC** signed by our issuer and bound to their **Passkey**, and present it to third parties via a **one-time challenge / key-bound proof**. Raw financial data never reaches our servers. A steward verifies the credential offline by scanning a **door-pass QR** — no app login, no replay, no screenshot.

Built for the **BNB Hack**: a working privacy primitive, not a social network.

---

## The three things we built

### 1. zkTLS proof of threshold, zero asset exposure

The only way to earn a tier is `POST /api/v1/verify/callback`. It accepts exactly three fields (`session_id`, `tier_conclusion`, `proof_hash`) and immediately issues a signed credential in the same transaction — rollback on any failure, so there is never "verified but no credential". The zkTLS provider (zkMe zkOBS) returns a pass/fail conclusion; **we persist only the mapped enum**, never the raw payload, account, balances, or TLS trace.

- `tier_scope` is hard-coded to `net_worth`, never `total_assets`.
- Callback logs never contain the raw response body (acceptance test greps for test account values).
- The credentials carry no amounts, no accounts, no provider detail.

### 2. Passkey-bound SD-JWT VC + holder key binding

Credentials follow the SD-JWT VC data model with an **IETF Token Status List** (zlib/base64url bitmap, `0 = valid`, revocation sets `1` with a tombstone against resurrection). `status`, `credentialStatus`, and `cnf` are deliberately **not** selectively disclosable (openvc-core rejects them). `vct` is the URI `https://vettedroom.com/credentials/tier/v1`; `tier` and `tier_scope` are top-level claims.

The holder key never leaves the browser: an ES256 P-256 JWK is generated client-side, stored as `cnf`, and the private key stays in WebAuthn-backed storage. Presentation requires a **key-bound JWT (KB-JWT)** signing a one-time nonce from Redis (`GETDEL`, TTL 60s — replay is impossible). A static screenshot has no private key and fails verification. The verify endpoint does **not** depend on the main app's login session.

Passkey enrollment/authentication uses a Redis allowlist Bearer token (SHA-256 stored, 30-minute TTL), constant-time comparison for the admin token, and explicit non-enumeration of user email on authentication options.

### 3. Anti-screenshot door-pass QR

The issued card renders a QR that deep-links to `/verify?c=<credential_id>` — an **independent verification page** with no sign-in. The steward's device reads the public status and verifies the credential holder-key binding; the QR itself contains only the credential id, never the SD-JWT or a bearer secret, so capturing it grants nothing. Rendering is done on-device onto a `<canvas>` with explicit pixel dimensions (mobile WebKit computes percentage-sized inline SVGs as zero-size) and works fully offline from the app login.

---

## Product rules (non-negotiable)

| Rule | Enforcement |
|---|---|
| Payment **never** grants a tier | A8/A9 only via the zkTLS callback; payment records are ledger-only |
| No raw financial data at rest | Column allowlist on verification sessions; no full request-body logging anywhere |
| Non-enumerable connections | Request/approve only; a decline is stored and returned as `closed`, never `declined` |
| Directory shows tier + short bio only | No amounts, no accounts, no email, no wealth ranking; tier read live from the latest unexpired credential |
| Maximum privacy by default | Verification page independent of login; status list is self-contained |

These rules live as executable acceptance checks in `.codebuddy/rules/` and `tests/` (595 tests, 0 failures).

---

## Architecture

```
Browser (Passkey / ES256 key in WebAuthn)
  |  zkTLS app (zkMe zkOBS) -- threshold proof --> /api/v1/verify/callback
  v
FastAPI (Python 3.12)  -- SQLAlchemy 2.x async --> PostgreSQL  /  SQLite (local demo)
  |                     -- Redis --> challenge / enrollment / session / rate limit
  +-- openvc-core: SD-JWT VC issuance + IETF Status List
  +-- Payment ledgers (Paddle / Dodo / Stripe adapters) -- ledger only, no tier grant
  +-- Static SPA: dashboard, /verify (no login), /diag (on-device engine diagnostics)
```

Key routes: `POST /api/v1/verify/callback` · `POST /api/v1/credential/present/verify` · `POST /api/v1/credential/present/challenge` · `POST /api/v1/auth/passkey/{enroll,authenticate}` · `GET /api/v1/members` · `/api/v1/connection/*`.

Security-sensitive files that require diff review before changes: `app/crypto/credential_issuer.py`, `app/crypto/status_list.py`, `app/auth/webauthn_verify.py`, `app/api/verify_callback.py`.

---

## Quick start (zero external services)

```bash
python -m venv .venv && . .venv/Scripts/activate   # Windows
# or: source .venv/bin/activate                     # macOS / Linux
pip install -r requirements.txt
cp .env.example .env
python create_tables_sync.py          # creates ./vettedroom.db (SQLite)
python run_uvicorn_windows.py         # http://localhost:8001
```

Local demo mode (no real zkTLS provider needed): keep `PRIMUS_ENABLED=false`, `ENABLE_MOCK_DEMO=true`, `ALLOW_MOCK=true`, and ensure `ENVIRONMENT` / `PADDLE_ENVIRONMENT` are **not** `production`. Production hard gates close every mock backdoor. The local engine runs the WASM proving core self-hosted under `app/static/vendor/page-core/` with COOP/COEP isolation and a streaming-compilation loader.

Run the suite:

```bash
pytest -q        # 595 passed
```

---

## Configuration

All configuration is via environment variables; see `.env.example` for the complete, documented list. **No secrets are included in this repository.** Required in production: `DATABASE_URL`, `KEK` (key-encryption key), `ADMIN_TOKEN`, zkMe credentials, WebAuthn RP settings, and one payment adapter's live credentials. Missing live credentials fail closed — the app never falls back to mock behavior in production.

---

## Built for BNB Hack

This is a complete, runnable implementation of a privacy-preserving membership credential: real zkTLS callback flow, real SD-JWT VC signing and status-list revocation, Passkey holder binding with replay-proof presentation, and an offline door-pass verification path. The privacy discipline is enforced in code and tests, not just described in a deck.
