"""移动端 Page Core SDK：本地资源、服务端下发模板与签名接口分流验证。"""

from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from fastapi.responses import Response

from app.api.v1.primus import (
    ChallengeRequest,
    SignRequest,
    page_core_config,
    primus_challenge,
    primus_sign,
)
from app.core.config import settings
from app.crypto.primus_binding import expected_addition, nonce_key
from app.main import page_core_isolation_headers
from tests.test_primus_flow import (  # noqa: F401
    APP_ID,
    USER_ADDRESS,
    USER_ID,
    configure,
    drive,
    fake_db,
)


def page_core_sign_params(session_id, nonce, request=None, resolves=None):
    pc = page_core_config()
    return json.dumps(
        {
            "appId": APP_ID,
            "userAddress": USER_ADDRESS,
            "timestamp": 1752730452083,
            "attMode": {"algorithmType": "proxytls", "resultType": "plain"},
            "request": request if request is not None else pc["request"],
            "responseResolves": resolves if resolves is not None else pc["responseResolves"],
            "additionParams": json.dumps(
                expected_addition(UUID(str(session_id)), USER_ID, nonce),
                separators=(",", ":"),
            ),
        },
        separators=(",", ":"),
    )


def test_page_core_config_derives_template(monkeypatch):
    configure(monkeypatch)
    monkeypatch.setattr(settings, "PRIMUS_PAGE_CORE_URL", "https://bank.example/assets")
    monkeypatch.setattr(settings, "PRIMUS_PAGE_CORE_HEADERS_JSON", '{"X-A": "b"}')
    pc = page_core_config()
    assert pc["request"] == {
        "url": "https://bank.example/assets",
        "method": "GET",
        "header": {"X-A": "b"},
        "body": "",
    }
    assert pc["responseResolves"] == [
        {"keyName": "net_worth", "parsePath": "$.net_worth"}
    ]
    assert pc["sdk_url"].startswith("/static/vendor/")
    assert pc["assets_url"].startswith("/static/vendor/page-core/")

    monkeypatch.setattr(settings, "PRIMUS_PAGE_CORE_URL", "")
    assert page_core_config() is None


def test_challenge_carries_page_core_template(monkeypatch, fake_redis):
    configure(monkeypatch)
    monkeypatch.setattr(settings, "PRIMUS_PAGE_CORE_URL", "https://bank.example/assets")
    challenge = drive(
        primus_challenge(
            body=ChallengeRequest(platform="android"),
            user_id=USER_ID,
            redis=fake_redis,
            db=fake_db(),
        )
    )
    assert challenge.page_core["request"]["url"] == "https://bank.example/assets"
    assert drive(fake_redis.get(nonce_key(challenge.nonce))) is not None


def test_page_core_sign_accepts_template_and_rejects_tampered_url(monkeypatch, fake_redis):
    configure(monkeypatch)
    monkeypatch.setattr(settings, "PRIMUS_PAGE_CORE_URL", "https://bank.example/assets")

    session_id = uuid4()
    nonce = "page-core-nonce-123"
    drive(
        fake_redis.set(
            nonce_key(nonce),
            json.dumps(
                {
                    "user_id": str(USER_ID),
                    "session_id": str(session_id),
                    "nonce": nonce,
                    "platform": "android",
                },
                separators=(",", ":"),
            ),
            ex=600,
        )
    )

    ok = drive(
        primus_sign(
            body=SignRequest(
                session_id=session_id,
                nonce=nonce,
                sign_params=page_core_sign_params(session_id, nonce),
                sdk="page-core",
            ),
            user_agent="Mozilla/5.0 (Linux; Android 14)",
            user_id=USER_ID,
            redis=fake_redis,
        )
    )
    body = json.loads(ok.signed_request)
    assert body["attRequest"]["appId"] == APP_ID
    assert len(body["appSignature"]) == 132

    altered = page_core_sign_params(
        session_id,
        nonce,
        request={
            "url": "https://evil.example/assets",
            "method": "GET",
            "header": {},
            "body": "",
        },
    )
    with pytest.raises(HTTPException) as exc:
        drive(
            primus_sign(
                body=SignRequest(session_id=session_id, nonce=nonce,
                                 sign_params=altered, sdk="page-core"),
                user_agent="Mozilla/5.0 (Linux; Android 14)",
                user_id=USER_ID,
                redis=fake_redis,
            )
        )
    assert exc.value.status_code == 400
    assert exc.value.detail == "primus_page_core_mismatch"


def test_extension_sign_still_requires_template(monkeypatch, fake_redis):
    configure(monkeypatch)
    session_id = uuid4()
    nonce = "extension-nonce-123"
    drive(
        fake_redis.set(
            nonce_key(nonce),
            json.dumps(
                {"user_id": str(USER_ID), "session_id": str(session_id),
                 "nonce": nonce, "platform": "pc"},
                separators=(",", ":"),
            ),
            ex=600,
        )
    )
    # Page Core 形状缺少 attTemplateID，扩展 SDK 模式必须拒绝。
    no_template = json.dumps(
        {"appId": APP_ID, "userAddress": USER_ADDRESS}, separators=(",", ":")
    )
    with pytest.raises(HTTPException) as exc:
        drive(
            primus_sign(
                body=SignRequest(session_id=session_id, nonce=nonce,
                                 sign_params=no_template, sdk="extension"),
                user_agent=None,
                user_id=USER_ID,
                redis=fake_redis,
            )
        )
    assert exc.value.detail == "primus_template_mismatch"


def test_dashboard_has_isolation_headers(monkeypatch):
    async def call_next(_):
        return Response("ok")

    resp = drive(
        page_core_isolation_headers(
            SimpleNamespace(url=SimpleNamespace(path="/static/dashboard.html")),
            call_next,
        )
    )
    assert resp.headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert resp.headers["Cross-Origin-Embedder-Policy"] == "require-corp"

    resp = drive(
        page_core_isolation_headers(
            SimpleNamespace(url=SimpleNamespace(path="/static/register.html")),
            call_next,
        )
    )
    assert "Cross-Origin-Embedder-Policy" not in resp.headers
