"""线下验签（Door Pass）公开查询端点测试。

GET /api/v1/credential/public/{credential_id} 是扫码后唯一的数据来源，
必须满足：无需登录、只回状态、不回任何身份或凭证原文、不可枚举且不缓存。
"""

from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.config import settings
from app.db.session import get_db
from app.main import app


def _sd_jwt_stub(issuer: str, iat: int) -> str:
    """构造一个只含 issuer-jwt 明文的桩凭证；端点只读明文 claims。"""
    header = base64.urlsafe_b64encode(b'{"alg":"ES256","typ":"vc+sd-jwt"}').decode().rstrip("=")
    payload = (
        base64.urlsafe_b64encode(
            json.dumps({"iss": issuer, "iat": iat, "tier": "A8"}).encode()
        )
        .decode()
        .rstrip("=")
    )
    return f"{header}.{payload}.sig~"


class _Row:
    def __init__(self, *, status: str = "active", expires_delta: timedelta = timedelta(days=30)):
        self.id = uuid.uuid4()
        self.tier = "A8"
        self.status = status
        self.status_index = 7
        self.expires_at = datetime.now(timezone.utc) + expires_delta
        self.sd_jwt = _sd_jwt_stub("did:jwk:eyJrIjoiYSJ9", int(datetime.now(timezone.utc).timestamp()))


class _Result:
    def __init__(self, row: _Row | None) -> None:
        self._row = row

    def scalar_one_or_none(self) -> _Row | None:
        return self._row


class _DB:
    def __init__(self, row: _Row | None) -> None:
        self._row = row

    async def execute(self, _stmt):  # noqa: ANN001 - 只用到结果集
        return _Result(self._row)


@pytest.fixture
def _override_db():
    def _install(row: _Row | None) -> None:
        async def override():
            yield _DB(row)

        app.dependency_overrides[get_db] = override

    yield _install
    app.dependency_overrides.pop(get_db, None)


async def _get(path: str, method: str = "GET") -> httpx.Response:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.request(method, path)


@pytest.mark.asyncio
async def test_active_credential_reads_back_without_login(_override_db):
    row = _Row()
    _override_db(row)

    response = await _get(f"/api/v1/credential/public/{row.id}")

    assert response.status_code == 200
    body = response.json()
    assert body["valid"] is True
    assert body["tier"] == "A8"
    assert body["status"] == "active"
    assert body["issuer"] == "did:jwk:eyJrIjoiYSJ9"
    assert body["status_list"] == {"uri": settings.STATUS_LIST_URI, "index": 7}
    assert body["expires_at"].startswith(row.expires_at.date().isoformat())


@pytest.mark.asyncio
async def test_response_carries_no_identity_or_credential_body(_override_db):
    row = _Row()
    _override_db(row)

    body = (await _get(f"/api/v1/credential/public/{row.id}")).json()

    allowed = {"valid", "tier", "status", "issuer", "issued_at", "expires_at", "status_list"}
    assert set(body) == allowed
    text = json.dumps(body).lower()
    for forbidden in ("email", "sd_jwt", "holder", "display_name", "alias", "balance", "amount"):
        assert forbidden not in text


@pytest.mark.asyncio
async def test_revoked_credential_is_reported_as_invalid(_override_db):
    row = _Row(status="revoked")
    _override_db(row)

    body = (await _get(f"/api/v1/credential/public/{row.id}")).json()
    assert body["valid"] is False
    assert body["status"] == "revoked"


@pytest.mark.asyncio
async def test_expired_credential_is_reported_as_expired(_override_db):
    row = _Row(expires_delta=timedelta(days=-1))
    _override_db(row)

    body = (await _get(f"/api/v1/credential/public/{row.id}")).json()
    assert body["valid"] is False
    assert body["status"] == "expired"


@pytest.mark.asyncio
async def test_unknown_or_malformed_id_returns_generic_404(_override_db):
    _override_db(None)

    missing = await _get(f"/api/v1/credential/public/{uuid.uuid4()}")
    malformed = await _get("/api/v1/credential/public/not-a-uuid")

    for response in (missing, malformed):
        assert response.status_code == 404
        assert response.json() == {"error": "credential_not_found"}
        # 两种情况返回完全一致的响应，避免通过报错差异探测凭证是否存在
        assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_lookup_is_cross_origin_and_head_friendly(_override_db):
    row = _Row()
    _override_db(row)

    get_resp = await _get(f"/api/v1/credential/public/{row.id}")
    head_resp = await _get(f"/api/v1/credential/public/{row.id}", "HEAD")
    options_resp = await _get(f"/api/v1/credential/public/{row.id}", "OPTIONS")

    assert get_resp.headers["access-control-allow-origin"] == "*"
    assert head_resp.status_code == 200 and head_resp.text == ""
    assert options_resp.status_code == 204
