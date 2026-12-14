"""Creem Webhook 自动注册脚本测试（全程离线，不发起真实外联）。"""

from __future__ import annotations

import pytest

from app.payments.creem_client import CreemGatewayError, create_webhook_endpoint
from scripts import register_creem_webhook as reg


class _FakeResponse:
    def __init__(self, payload: dict, status: int = 200) -> None:
        self._payload = payload
        self.status_code = status

    def json(self) -> dict:
        return self._payload


class _FakeClient:
    def __init__(self, response: _FakeResponse, calls: list) -> None:
        self._response = response
        self._calls = calls
        self.closed = False

    def post(self, url, json=None, headers=None):
        self._calls.append((url, json, headers))
        return self._response

    def close(self):
        self.closed = True


def _ok_result() -> dict:
    return {
        "id": "wh_local_1",
        "secret": "whsec_SUPER_SECRET_VALUE",
        "url": "https://thevettedroom.com/api/v1/billing/webhook",
        "events": ["checkout.completed", "refund.created"],
        "mode": "test",
    }


def test_registration_contract_uses_correct_endpoint_and_headers():
    calls: list = []
    fake = _FakeClient(
        _FakeResponse(
            {"id": "wh_1", "secret": "whsec_abc", "url": "u", "events": []}
        ),
        calls,
    )
    result = create_webhook_endpoint(
        url="https://thevettedroom.com/api/v1/billing/webhook",
        events=["checkout.completed", "refund.created"],
        name="Vetted Room billing events",
        key="creem_test_local",
        base="https://test-api.creem.io",
        client=fake,
    )
    assert result["secret"] == "whsec_abc"
    assert calls[0][0] == "https://test-api.creem.io/v1/webhooks"
    assert calls[0][1]["delivery_mode"] == "http"
    assert calls[0][1]["events"] == ["checkout.completed", "refund.created"]
    assert calls[0][2]["x-api-key"] == "creem_test_local"
    assert calls[0][2]["User-Agent"]  # Creem 拒绝默认 Python UA
    assert fake.closed is False  # 外部注入的 client 不归我们关闭


def test_missing_secret_in_response_is_rejected():
    fake = _FakeClient(_FakeResponse({"id": "wh_1"}), [])
    with pytest.raises(CreemGatewayError) as exc:
        create_webhook_endpoint(
            url="u", events=[], name="n", key="creem_test_local",
            base="https://test-api.creem.io", client=fake,
        )
    assert exc.value.code == "creem_missing_secret"


def test_scope_error_is_classified():
    fake = _FakeClient(_FakeResponse({}, status=403), [])
    with pytest.raises(CreemGatewayError) as exc:
        create_webhook_endpoint(
            url="u", events=[], name="n", key="creem_test_local",
            base="https://test-api.creem.io", client=fake,
        )
    assert exc.value.code == "creem_webhook_scope_denied"


def test_dry_run_sends_nothing_and_writes_nothing(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_text("CREEM_API_KEY=creem_test_dummy\n", encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        reg, "create_webhook_endpoint", lambda **kw: calls.append(kw) or _ok_result()
    )
    assert reg.main(["--env-file", str(env), "--dry-run"]) == 0
    assert calls == []
    assert "CREEM_WEBHOOK_SECRET" not in env.read_text(encoding="utf-8")
    assert "[dry-run]" in capsys.readouterr().out


def test_registration_writes_secret_without_echoing_it(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_text(
        "CREEM_API_KEY=creem_test_dummy\nCREEM_PRODUCT_ID=prod_x\n# keep me\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reg, "create_webhook_endpoint", lambda **kw: _ok_result())
    assert reg.main(["--env-file", str(env)]) == 0

    text = env.read_text(encoding="utf-8")
    assert "CREEM_WEBHOOK_SECRET=whsec_SUPER_SECRET_VALUE" in text
    assert "CREEM_WEBHOOK_ID=wh_local_1" in text
    assert "CREEM_API_KEY=creem_test_dummy" in text  # 原有键保留
    assert "# keep me" in text  # 注释保留

    out = capsys.readouterr().out
    assert "whsec_SUPER_SECRET_VALUE" not in out
    assert "creem_test_dummy" not in out


def test_existing_secret_skips_registration(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        "CREEM_API_KEY=creem_test_dummy\nCREEM_WEBHOOK_SECRET=whsec_existing\n",
        encoding="utf-8",
    )
    calls = []
    monkeypatch.setattr(
        reg, "create_webhook_endpoint", lambda **kw: calls.append(kw) or _ok_result()
    )
    assert reg.main(["--env-file", str(env)]) == 0
    assert calls == []


def test_force_reregisters(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        "CREEM_API_KEY=creem_test_dummy\nCREEM_WEBHOOK_SECRET=whsec_old\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(reg, "create_webhook_endpoint", lambda **kw: _ok_result())
    assert reg.main(["--env-file", str(env), "--force"]) == 0
    assert "CREEM_WEBHOOK_SECRET=whsec_SUPER_SECRET_VALUE" in env.read_text(
        encoding="utf-8"
    )


def test_missing_api_key_returns_2(tmp_path):
    env = tmp_path / ".env"
    env.write_text("SOMETHING_ELSE=1\n", encoding="utf-8")
    assert reg.main(["--env-file", str(env)]) == 2


def test_scope_error_prints_actionable_hint(tmp_path, monkeypatch, capsys):
    env = tmp_path / ".env"
    env.write_text("CREEM_API_KEY=creem_test_dummy\n", encoding="utf-8")

    def boom(**kw):
        raise CreemGatewayError("creem_webhook_scope_denied")

    monkeypatch.setattr(reg, "create_webhook_endpoint", boom)
    assert reg.main(["--env-file", str(env)]) == 1
    assert "webhooks:write" in capsys.readouterr().err
