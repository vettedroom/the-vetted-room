#!/usr/bin/env python3
"""Register the Creem webhook endpoint and store its signing secret into .env.

Usage (from the project root)::

    python scripts/register_creem_webhook.py
    python scripts/register_creem_webhook.py --dry-run
    python scripts/register_creem_webhook.py --force

What it does:

1. Reads ``CREEM_API_KEY`` from the env file (or the process environment);
   the key is never printed.
2. Selects the gateway from the key prefix: ``creem_test_`` -> test-api,
   otherwise -> live api.
3. Calls ``POST /v1/webhooks`` with ``delivery_mode=http`` and the billing
   events. Creem returns the signing secret **only on create**.
4. Writes ``CREEM_WEBHOOK_SECRET`` (and ``CREEM_WEBHOOK_ID``) back to the env
   file atomically, without ever printing the secret, and restores the file's
   original owner/group plus its 0600 mode.
5. If a non-empty secret already exists, it does nothing by default. A second
   registration would create a *new* endpoint whose secret we would have to
   store, while the old endpoint keeps its own -- easy to misconfigure.

Why ownership matters
---------------------
The write is an atomic replace: a new ``.env.tmp`` is created by the current
process and then renamed over ``.env``. When this script is run with ``sudo``
(common on a server, since ``.env`` holds the KEK and is mode 0600), the temp
file -- and therefore the final ``.env`` -- ends up owned by ``root:root``.
The service runs as an unprivileged user (e.g. ``ubuntu``) and can no longer
read its own configuration, so it silently falls back to defaults. We capture
the original uid/gid before writing and re-apply them with ``os.chown`` after
the replace. On platforms without chown, or when the file already has the
right owner, this is a no-op; a failed chown never aborts the write, it prints
an actionable command instead.

The API key needs the ``webhooks:write`` scope. On 401/403, generate a new
key in the Creem dashboard or configure the endpoint by hand and paste its
secret into ``.env``.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.core.config import settings  # noqa: E402
from app.payments.creem_client import (  # noqa: E402
    CreemGatewayError,
    api_base,
    create_webhook_endpoint,
    is_test_mode,
)

DEFAULT_EVENTS = ["checkout.completed", "refund.created"]


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return path.read_text(encoding="utf-8").splitlines()


def _clean_env_value(value: str) -> str:
    """Mirror python-dotenv for the value shapes we write: quotes and comments."""
    # Unquoted trailing comments are stripped by dotenv; our secrets are
    # alphanumeric so a "#" inside one is never legitimate. Strip the comment
    # first so a quoted value followed by "# note" still unquotes cleanly.
    text = re.split(r"\s+#", (value or "").strip(), maxsplit=1)[0].strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1].strip()
    return text


def _assignment(line: str, key: str) -> str | None:
    """Match `KEY=value`, `KEY = value` and `export KEY=value`."""
    match = re.match(
        r"^\s*(?:export\s+)?" + re.escape(key) + r"\s*=\s*(.*)$", line
    )
    return match.group(1) if match else None


def _get(lines: list[str], key: str) -> str:
    """Return the value dotenv would use: the LAST matching line wins.

    Reading the first match used to hide a blank duplicate appended by an
    earlier cutover. The script thought a secret existed and skipped
    registration, while pydantic-settings read the blank line and rejected
    every signed event. Last-write-wins keeps the script and the app in agreement.
    """
    found = ""
    for line in lines:
        value = _assignment(line, key)
        if value is not None:
            found = _clean_env_value(value)
    return found


def _upsert(lines: list[str], key: str, value: str) -> list[str]:
    """Write one canonical line and delete every duplicate of the same key."""
    out: list[str] = []
    written = False
    for line in lines:
        if _assignment(line, key) is not None:
            if not written:
                out.append(f"{key}={value}")
                written = True
            continue
        out.append(line)
    if not written:
        out.append(f"{key}={value}")
    return out


# Resolved once at import time so tests can swap it, and so Windows (where
# os.chown does not exist) degrades to a clean no-op instead of AttributeError.
_CHOWN = getattr(os, "chown", None)


def _capture_owner(path: Path) -> tuple[int, int] | None:
    """Work out which uid/gid the rewritten file should keep.

    Priority, most trustworthy first:

    1. the existing file's owner -- never change a live deployment's ownership;
    2. ``SUDO_UID`` / ``SUDO_GID`` -- the human behind ``sudo python ...`` when
       the file does not exist yet (a fresh install);
    3. the parent directory's owner -- a brand new .env inside the project.
    """
    try:
        st = path.stat()
        return (st.st_uid, st.st_gid)
    except OSError:
        pass

    try:
        uid = int(os.environ.get("SUDO_UID", ""))
        gid = int(os.environ.get("SUDO_GID", ""))
        if uid > 0 and gid >= 0:
            return (uid, gid)
    except (TypeError, ValueError):
        pass

    try:
        st = path.parent.stat()
        return (st.st_uid, st.st_gid)
    except OSError:
        return None


def _apply_owner(path: Path, owner: tuple[int, int] | None) -> str | None:
    """Best-effort chown. Returns a warning string on failure, else None."""
    if owner is None or _CHOWN is None:
        return None
    try:
        st = path.stat()
        if (st.st_uid, st.st_gid) == owner:
            # Already correct. A non-root process is not allowed to chown even
            # to its own uid, so calling it here would produce a false alarm.
            return None
    except OSError:
        pass
    try:
        _CHOWN(path, owner[0], owner[1])
    except (OSError, NotImplementedError) as exc:
        return (
            f"could not restore .env ownership to {owner[0]}:{owner[1]} "
            f"({type(exc).__name__}); run: sudo chown {owner[0]}:{owner[1]} {path}"
        )
    return None


def _write_atomic(path: Path, lines: list[str]) -> str:
    """Rewrite the env file atomically, preserving ownership and 0600 mode.

    Returns a one-line ownership status for the deployment log. It never
    contains the secret. A failed chown does NOT abort the write.
    """
    text = "\n".join(lines).rstrip("\n") + "\n"
    owner = _capture_owner(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except (OSError, NotImplementedError):
        pass

    # chown BEFORE the rename: the temp file is owned by whoever runs this
    # script (root under sudo), and os.replace carries that ownership over.
    try:
        _apply_owner(tmp, owner)
        os.replace(tmp, path)
    finally:
        # If the rename fails, never leave a root-owned temp file containing
        # the signing secret sitting next to .env.
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    try:
        os.chmod(path, 0o600)
    except (OSError, NotImplementedError):
        pass
    # Decisive check on the final path; also covers filesystems that do not
    # carry ownership across a rename.
    warning = _apply_owner(path, owner)

    if warning:
        return "WARNING: " + warning
    if owner is None or _CHOWN is None:
        return "not applicable on this platform"
    return f"preserved ({owner[0]}:{owner[1]})"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Register a Creem webhook and save its signing secret to .env"
    )
    parser.add_argument("--env-file", default=str(ROOT / ".env"), help="path to the .env file")
    parser.add_argument("--url", default="", help="override the webhook URL")
    parser.add_argument("--events", default="", help="comma-separated event list")
    parser.add_argument("--name", default="Vetted Room billing events")
    parser.add_argument("--force", action="store_true", help="register a new endpoint even if a secret exists")
    parser.add_argument("--dry-run", action="store_true", help="print the plan without any network call or write")
    args = parser.parse_args(argv)

    env_path = Path(args.env_file).resolve()
    lines = _read_lines(env_path)

    key = (
        os.environ.get("CREEM_API_KEY")
        or _get(lines, "CREEM_API_KEY")
        or (settings.CREEM_API_KEY or "")
    ).strip()
    if not key:
        print("ERROR: CREEM_API_KEY is missing. Add it to your .env first.", file=sys.stderr)
        return 2
    if not key.startswith("creem_"):
        print("ERROR: CREEM_API_KEY has an unexpected prefix.", file=sys.stderr)
        return 2
    base = api_base(key)

    url = (args.url or _get(lines, "CREEM_WEBHOOK_URL") or settings.CREEM_WEBHOOK_URL).strip()
    events_raw = (
        args.events or _get(lines, "CREEM_WEBHOOK_EVENTS") or settings.CREEM_WEBHOOK_EVENTS
    ).strip()
    events = [e.strip() for e in events_raw.split(",") if e.strip()] or DEFAULT_EVENTS

    existing = _get(lines, "CREEM_WEBHOOK_SECRET")
    if existing and not args.force:
        print("CREEM_WEBHOOK_SECRET is already set; nothing to do.")
        print("Use --force only if you intend to register a NEW endpoint.")
        return 0

    mode = "test" if is_test_mode(key) else "live"
    print("Creem webhook registration")
    print(f"  mode     : {mode} ({base})")
    print(f"  url      : {url}")
    print(f"  events   : {', '.join(events)}")
    print(f"  env file : {env_path}")
    if args.dry_run:
        print("[dry-run] no request sent, no file written.")
        return 0

    try:
        result = create_webhook_endpoint(
            url=url, events=events, name=args.name, key=key, base=base
        )
    except CreemGatewayError as exc:
        hints = {
            "creem_webhook_scope_denied": (
                "The API key lacks the webhooks:write scope. Generate a new key in "
                "Creem Dashboard > API Keys, or configure the endpoint by hand and "
                "paste its secret into .env."
            ),
            "creem_rate_limited": "Rate limited. Read the Retry-After header and retry later.",
            "creem_webhook_exists": (
                "An endpoint for this URL already exists. Disable it in the Dashboard "
                "or pass --force to create another one."
            ),
            "creem_missing_secret": (
                "Creem did not return a signing secret. Configure the endpoint in the "
                "Dashboard and copy the secret into .env manually."
            ),
            "creem_unreachable": "Network error reaching Creem. Check outbound HTTPS access.",
        }
        print(f"ERROR: registration failed ({exc.code}).", file=sys.stderr)
        print("       " + hints.get(exc.code, "Check Creem Dashboard > Developers > Webhooks."), file=sys.stderr)
        return 1

    lines = _upsert(lines, "CREEM_WEBHOOK_SECRET", result["secret"])
    lines = _upsert(lines, "CREEM_WEBHOOK_ID", result["id"])
    ownership = _write_atomic(env_path, lines)

    print(f"  webhook  : {result['id']}")
    print("  secret   : written to CREEM_WEBHOOK_SECRET (not printed)")
    stream = sys.stderr if ownership.startswith("WARNING") else sys.stdout
    print(f"  owner    : {ownership}", file=stream)
    print("Restart the service so it picks up the new secret.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
