"""Regression tests for the PADDLE_WEBHOOK_SECRET read failure.

Two independent failure modes made a valid secret look missing:

1. An empty process-env variable (systemd ``Environment=...=``) takes
   precedence over ``.env`` in pydantic-settings, so ``settings`` was blank.
2. Duplicate keys in ``.env`` are resolved LAST-write-wins by python-dotenv.
   A trailing blank ``PADDLE_WEBHOOK_SECRET=`` shadowed the real value while
   the registration script read the FIRST line and skipped re-registration.

The resolver must find the effective secret without ever logging it.
"""

from __future__ import annotations

import hashlib
import hmac
import time

import pytest

import app.payments.paddle_client as pc
from app.core.config import settings
from scripts.register_creem_webhook import _get, _upsert

SECRET = "pdl_ntfset_abcdefghijklmnopqrstuvwxyz"


def _write_env(tmp_path, text: str) -> None:
    (tmp_path / ".env").write_text(text, encoding="utf-8")


def test_secret_is_normalised_from_settings(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(pc, "ROOT", tmp_path)
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", '  "pdl_ntfset_abc"\n')
    assert pc.webhook_secret() == "pdl_ntfset_abc"
    assert pc.webhook_secret_source() == "settings"
    assert pc.webhook_secret_configured() is True


def test_empty_process_env_falls_back_to_dotenv(monkeypatch, tmp_path) -> None:
    _write_env(tmp_path, f"OTHER=1\nPADDLE_WEBHOOK_SECRET={SECRET}\n")
    monkeypatch.setattr(pc, "ROOT", tmp_path)
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")
    assert pc.webhook_secret() == SECRET
    assert pc.webhook_secret_source() == "dotenv"
    assert pc.webhook_secret_configured() is True


def test_last_duplicate_blank_line_is_treated_as_missing(monkeypatch, tmp_path) -> None:
    """The resolver must agree with dotenv, not with the first .env line."""
    _write_env(
        tmp_path,
        f"PADDLE_WEBHOOK_SECRET={SECRET}\nPADDLE_WEBHOOK_SECRET=\n",
    )
    monkeypatch.setattr(pc, "ROOT", tmp_path)
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")
    assert pc.webhook_secret() == ""
    assert pc.webhook_secret_source() == "none"
    assert pc.webhook_secret_configured() is False


def test_signature_verification_uses_the_recovered_secret(monkeypatch, tmp_path) -> None:
    _write_env(tmp_path, f"PADDLE_WEBHOOK_SECRET={SECRET}\n")
    monkeypatch.setattr(pc, "ROOT", tmp_path)
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")

    payload = b'{"event_id":"evt_regression","event_type":"transaction.paid"}'
    ts = str(int(time.time()))
    signature = hmac.new(
        SECRET.encode("utf-8"), ts.encode("ascii") + b":" + payload, hashlib.sha256
    ).hexdigest()

    assert (
        pc.verify_webhook_signature(payload, f"ts={ts};h1={signature}") is True
    )
    assert (
        pc.verify_webhook_signature(payload, f"ts={ts};h1={'0' * 64}") is False
    )


def test_diagnostic_reports_source_without_leaking_secret(monkeypatch, tmp_path) -> None:
    _write_env(tmp_path, f"PADDLE_WEBHOOK_SECRET={SECRET}\n")
    monkeypatch.setattr(pc, "ROOT", tmp_path)
    monkeypatch.setattr(settings, "PADDLE_WEBHOOK_SECRET", "")

    diagnostic = pc.webhook_diagnostic(b"raw", None)
    assert diagnostic["secret_present"] is True
    assert diagnostic["secret_len"] == len(SECRET)
    assert diagnostic["secret_source"] == "dotenv"
    assert SECRET not in str(diagnostic)


def test_env_get_mirrors_dotenv_last_write_wins() -> None:
    lines = [
        f"PADDLE_WEBHOOK_SECRET={SECRET}",
        "PADDLE_WEBHOOK_SECRET=",
    ]
    assert _get(lines, "PADDLE_WEBHOOK_SECRET") == ""
    assert _get(
        [f"PADDLE_WEBHOOK_SECRET=\"{SECRET}\" # pasted"],
        "PADDLE_WEBHOOK_SECRET",
    ) == SECRET
    assert _get(
        [f"export PADDLE_WEBHOOK_SECRET = {SECRET}"],
        "PADDLE_WEBHOOK_SECRET",
    ) == SECRET


def test_env_upsert_deletes_every_duplicate() -> None:
    lines = [
        "KEEP=1",
        f"PADDLE_WEBHOOK_SECRET={SECRET}",
        "PADDLE_WEBHOOK_SECRET=",
        f"PADDLE_WEBHOOK_SECRET={SECRET}",
    ]
    out = _upsert(lines, "PADDLE_WEBHOOK_SECRET", "NEW_SECRET")
    assert out[0] == "KEEP=1"
    assert [line for line in out if line.startswith("PADDLE_WEBHOOK_SECRET=")] == [
        "PADDLE_WEBHOOK_SECRET=NEW_SECRET"
    ]
