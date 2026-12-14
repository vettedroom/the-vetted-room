"""Register a Paddle Billing notification destination and save its secret.

Usage
-----
    python scripts/register_paddle_webhook.py --dry-run
    python scripts/register_paddle_webhook.py
    python scripts/register_paddle_webhook.py --force        # after switching env

What it does
------------
1. Reads ``PADDLE_API_KEY`` from the environment or the .env file.
2. Selects the gateway from ``PADDLE_ENVIRONMENT``: sandbox ->
   ``https://sandbox-api.paddle.com``, production -> ``https://api.paddle.com``.
   Paddle API keys have NO environment prefix, so this must be explicit.
3. Calls ``POST /notification-settings`` with type=url, the webhook URL,
   the subscribed event names and ``traffic_source=all``. The last one is
   important: it lets Paddle's webhook *simulator* events reach the endpoint,
   so connectivity can be verified without a real card charge.
4. Writes ``PADDLE_WEBHOOK_SECRET`` (response field ``endpoint_secret_key``,
   returned only on create) and ``PADDLE_NOTIFICATION_SETTING_ID`` back to the
   env file atomically, without ever printing the secret.
5. If a non-empty secret already exists, it does nothing by default. Sandbox
   and live are **separate Paddle accounts**: destinations and their secrets
   are not shared, so switching PADDLE_ENVIRONMENT requires clearing the old
   secret or passing ``--force``.

Ownership: reuses ``_write_atomic`` from register_creem_webhook.py, which
preserves the original file owner (running under sudo must not turn .env into
root:root -- uvicorn runs as ubuntu with mode 0600). Nothing is printed that
could leak the API key or the webhook secret.

The API key needs the ``notification_setting.write`` permission. On 401/403,
create a new key in Paddle > Developer Tools > Authentication, or configure
the destination by hand and paste its secret into .env.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:  # works both as ``python scripts/x.py`` and as an imported module
    from scripts.register_creem_webhook import (
        _get,
        _read_lines,
        _upsert,
        _write_atomic,
    )
except ImportError:  # pragma: no cover - direct execution fallback
    from register_creem_webhook import (  # type: ignore[no-redef]
        _get,
        _read_lines,
        _upsert,
        _write_atomic,
    )

from app.core.config import settings

DEFAULT_EVENTS = [
    "transaction.completed",
    "transaction.paid",
    "transaction.payment_failed",
    "transaction.canceled",
    "adjustment.created",
    "adjustment.updated",
]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Register a Paddle webhook destination and save its signing secret"
    )
    parser.add_argument("--env-file", default=str(ROOT / ".env"), help="path to the .env file")
    parser.add_argument("--url", default="", help="override the webhook URL")
    parser.add_argument("--events", default="", help="comma-separated event list")
    parser.add_argument("--name", default="Vetted Room billing events")
    parser.add_argument(
        "--force",
        action="store_true",
        help="register a NEW destination even if a secret exists (needed after switching sandbox/live)",
    )
    parser.add_argument("--dry-run", action="store_true", help="print the plan without any network call or write")
    args = parser.parse_args(argv)

    env_path = Path(args.env_file).resolve()
    lines = _read_lines(env_path)

    key = (
        os.environ.get("PADDLE_API_KEY")
        or _get(lines, "PADDLE_API_KEY")
        or (settings.PADDLE_API_KEY or "")
    ).strip()
    if not key:
        print("ERROR: PADDLE_API_KEY is missing. Add it to your .env first.", file=sys.stderr)
        return 2

    # Keep the gateway decision local to the env FILE (not just the process
    # env), without mutating global settings. This script must have no side
    # effects on import or when imported by tests.
    env_value = (
        _get(lines, "PADDLE_ENVIRONMENT")
        or settings.PADDLE_ENVIRONMENT
        or "sandbox"
    ).strip().lower()
    is_prod = env_value in ("production", "prod", "live")
    base_override = (
        _get(lines, "PADDLE_API_BASE") or settings.PADDLE_API_BASE or ""
    ).strip().rstrip("/")
    from app.payments.paddle_client import LIVE_BASE, SANDBOX_BASE

    base = base_override or (LIVE_BASE if is_prod else SANDBOX_BASE)
    mode = "production" if is_prod else "sandbox"

    url = (args.url or _get(lines, "PADDLE_WEBHOOK_URL") or settings.PADDLE_WEBHOOK_URL).strip()
    events_raw = (args.events or _get(lines, "PADDLE_WEBHOOK_EVENTS") or "").strip()
    events = [e.strip() for e in events_raw.split(",") if e.strip()] or DEFAULT_EVENTS

    existing = _get(lines, "PADDLE_WEBHOOK_SECRET")
    if existing and not args.force:
        print("PADDLE_WEBHOOK_SECRET is already set; nothing to do.")
        print("Switching sandbox -> production? Clear the old secret or pass --force.")
        return 0

    mode = "production" if is_prod else "sandbox"
    print("Paddle webhook registration")
    print(f"  mode     : {mode} ({base})")
    print(f"  url      : {url}")
    print(f"  events   : {', '.join(events)}")
    print(f"  traffic  : platform + simulation (allows Send test event)")
    print(f"  env file : {env_path}")
    if args.dry_run:
        print("[dry-run] no request sent, no file written.")
        return 0

    from app.payments.paddle_client import (
        PaddleGatewayError,
        create_notification_setting,
    )

    try:
        result = create_notification_setting(
            url=url,
            events=events,
            description=args.name,
            key=key,
            base=base,
        )
    except PaddleGatewayError as exc:
        hints = {
            "paddle_webhook_scope_denied": (
                "The API key lacks the notification_setting.write permission. "
                "Create a new key in Paddle > Developer Tools > Authentication, "
                "or configure the destination by hand and paste its secret into .env."
            ),
            "paddle_rate_limited": "Rate limited. Read Retry-After and retry later.",
            "paddle_webhook_exists": (
                "A destination for this URL already exists. Disable it in "
                "Paddle > Events > Notifications, or pass --force."
            ),
            "paddle_missing_secret": (
                "Paddle did not return endpoint_secret_key. Open the destination "
                "in the Dashboard and copy its secret key into .env manually."
            ),
            "paddle_unreachable": "Network error reaching Paddle. Check outbound HTTPS access.",
            "paddle_auth_failed": "Paddle rejected the API key (401/403). Check the key and environment.",
        }
        print(f"ERROR: registration failed ({exc.code}).", file=sys.stderr)
        print("       " + hints.get(exc.code, "Check Paddle > Events > Notifications."), file=sys.stderr)
        return 1

    lines = _upsert(lines, "PADDLE_WEBHOOK_SECRET", result["secret"])
    lines = _upsert(lines, "PADDLE_NOTIFICATION_SETTING_ID", result["id"])
    ownership = _write_atomic(env_path, lines)

    print(f"  destination : {result['id']}")
    print("  secret      : written to PADDLE_WEBHOOK_SECRET (not printed)")
    stream = sys.stderr if ownership.startswith("WARNING") else sys.stdout
    print(f"  owner       : {ownership}", file=stream)
    print("Restart the service so it picks up the new secret.")
    return 0


__all__ = ["main"]


if __name__ == "__main__":
    raise SystemExit(main())
