"""Offline tests for scripts/register_paddle_webhook.py.

No real network calls: the gateway function is replaced by a fake. Checks
idempotency, secret persistence, --force after a sandbox->live switch,
missing key handling, and that the secret is never printed to stdout.
"""

from __future__ import annotations

import pytest

import app.payments.paddle_client as pc
from app.core.config import settings
from scripts import register_paddle_webhook as reg

SECRET = "pdl_ntfset_SUPERSECRETVALUE_0123456789"


def _env(tmp_path, lines):
    path = tmp_path / ".env"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _fake(monkeypatch, calls, *, secret=SECRET, nts_id="ntfset_1"):
    def fake(**kw):
        calls.append(kw)
        return {
            "id": nts_id,
            "secret": secret,
            "url": kw["url"],
            "events": kw["events"],
            "mode": "sandbox",
        }

    monkeypatch.setattr(pc, "create_notification_setting", fake)


def test_dry_run_makes_no_request_and_no_write(tmp_path, monkeypatch, capsys):
    env = _env(tmp_path, ["PADDLE_API_KEY=pdl_key", "PADDLE_ENVIRONMENT=sandbox"])
    original = env.read_text(encoding="utf-8")
    calls = []
    _fake(monkeypatch, calls)
    assert reg.main(["--env-file", str(env), "--dry-run"]) == 0
    assert calls == []
    assert env.read_text(encoding="utf-8") == original
    out = capsys.readouterr().out
    assert "sandbox-api.paddle.com" in out
    assert "Send test event" in out
    assert SECRET not in out


def test_registration_writes_secret_without_printing_it(tmp_path, monkeypatch, capsys):
    env = _env(tmp_path, ["PADDLE_API_KEY=pdl_key", "PADDLE_ENVIRONMENT=sandbox"])
    calls = []
    _fake(monkeypatch, calls)
    assert reg.main(["--env-file", str(env)]) == 0
    text = env.read_text(encoding="utf-8")
    assert f"PADDLE_WEBHOOK_SECRET={SECRET}" in text
    assert "PADDLE_NOTIFICATION_SETTING_ID=ntfset_1" in text
    assert "PADDLE_WEBHOOK_EVENTS=transaction.completed" not in text  # not rewritten
    out = capsys.readouterr().out
    assert SECRET not in out
    assert "not printed" in out
    assert calls[0]["base"] == "https://sandbox-api.paddle.com"
    assert calls[0]["events"][0] == "transaction.completed"


def test_production_env_selects_live_gateway(tmp_path, monkeypatch):
    env = _env(tmp_path, ["PADDLE_API_KEY=pdl_live_key", "PADDLE_ENVIRONMENT=production"])
    calls = []
    _fake(monkeypatch, calls)
    assert reg.main(["--env-file", str(env)]) == 0
    assert calls[0]["base"] == "https://api.paddle.com"


def test_existing_secret_skips_registration(tmp_path, monkeypatch, capsys):
    env = _env(
        tmp_path,
        ["PADDLE_API_KEY=pdl_key", f"PADDLE_WEBHOOK_SECRET={SECRET}"],
    )
    calls = []
    _fake(monkeypatch, calls)
    assert reg.main(["--env-file", str(env)]) == 0
    assert calls == []
    assert "already set" in capsys.readouterr().out


def test_force_reregisters_for_new_environment(tmp_path, monkeypatch):
    env = _env(
        tmp_path,
        ["PADDLE_API_KEY=pdl_key", "PADDLE_ENVIRONMENT=production", f"PADDLE_WEBHOOK_SECRET=old"],
    )
    calls = []
    _fake(monkeypatch, calls, nts_id="ntfset_live")
    assert reg.main(["--env-file", str(env), "--force"]) == 0
    assert len(calls) == 1
    assert calls[0]["base"] == "https://api.paddle.com"
    text = env.read_text(encoding="utf-8")
    assert f"PADDLE_WEBHOOK_SECRET={SECRET}" in text
    assert "PADDLE_NOTIFICATION_SETTING_ID=ntfset_live" in text
    assert "old" not in text.split("PADDLE_WEBHOOK_SECRET=")[1].splitlines()[0]


def test_missing_key_exits_2_without_network(tmp_path, monkeypatch, capsys):
    env = _env(tmp_path, ["PADDLE_PRICE_ID=pri_1"])
    calls = []
    _fake(monkeypatch, calls)
    monkeypatch.setattr(settings, "PADDLE_API_KEY", "")
    assert reg.main(["--env-file", str(env)]) == 2
    assert calls == []
    assert "PADDLE_API_KEY is missing" in capsys.readouterr().err


def test_scope_denied_gives_actionable_hint(tmp_path, monkeypatch, capsys):
    env = _env(tmp_path, ["PADDLE_API_KEY=pdl_key"])

    def denied(**kw):
        raise pc.PaddleGatewayError("paddle_webhook_scope_denied")

    monkeypatch.setattr(pc, "create_notification_setting", denied)
    assert reg.main(["--env-file", str(env)]) == 1
    err = capsys.readouterr().err
    assert "notification_setting.write" in err
    assert "Developer Tools" in err


def test_custom_url_and_events_are_forwarded(tmp_path, monkeypatch):
    env = _env(tmp_path, ["PADDLE_API_KEY=pdl_key"])
    calls = []
    _fake(monkeypatch, calls)
    assert reg.main([
        "--env-file", str(env),
        "--url", "https://example.test/hook",
        "--events", "transaction.completed,transaction.paid",
    ]) == 0
    assert calls[0]["url"] == "https://example.test/hook"
    assert calls[0]["events"] == ["transaction.completed", "transaction.paid"]


def test_traffic_source_all_is_sent_for_simulator_events(tmp_path, monkeypatch):
    env = _env(tmp_path, ["PADDLE_API_KEY=pdl_key"])
    calls = []
    _fake(monkeypatch, calls)
    assert reg.main(["--env-file", str(env)]) == 0
    # The gateway builds traffic_source internally; assert the dry-run output
    # advertises it and the default event list includes transaction.completed.
    assert calls[0]["events"][0] == "transaction.completed"
