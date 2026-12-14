"""邀请码校验接口测试：正常 / 异常 / 边界三类场景。"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import ASGITransport, AsyncClient

from app.db.session import get_db
from app.main import app
from app.models.invite_code import InviteCode


def _invite(**overrides) -> InviteCode:
    """构造一个有效邀请码对象。"""
    values = {
        "id": uuid.uuid4(),
        "code": "INVITE-OK",
        "inviter_id": uuid.uuid4(),
        "max_uses": 3,
        "used_count": 0,
        "is_active": True,
        "expires_at": None,
        "created_at": datetime.now(timezone.utc),
    }
    values.update(overrides)
    return InviteCode(**values)


def _set_db(invite: InviteCode | None) -> MagicMock:
    """覆盖 get_db 依赖，返回 mock session。"""
    db = MagicMock()
    result = MagicMock()
    result.scalar_one_or_none.return_value = invite
    db.execute = AsyncMock(return_value=result)

    async def override():
        yield db

    app.dependency_overrides[get_db] = override
    return db


@pytest.fixture(autouse=True)
def _clear_overrides():
    yield
    app.dependency_overrides.clear()


def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


@pytest.mark.asyncio
async def test_validate_success():
    """正常：有效邀请码返回 inviter_id，且不消耗次数。"""
    invite = _invite()
    db = _set_db(invite)

    async with _client() as client:
        response = await client.post(
            "/api/v1/invite/validate", json={"code": invite.code}
        )

    assert response.status_code == 200
    body = response.json()
    assert body["valid"] is True
    assert body["inviter_id"] == str(invite.inviter_id)
    assert invite.used_count == 0  # 只读校验，不扣减
    db.execute.assert_awaited_once()


@pytest.mark.asyncio
async def test_validate_not_found():
    """异常：邀请码不存在返回 404。"""
    _set_db(None)

    async with _client() as client:
        response = await client.post(
            "/api/v1/invite/validate", json={"code": "NOPE"}
        )

    assert response.status_code == 404
    assert response.json()["detail"] == "invite_code_not_found"


@pytest.mark.parametrize(
    "invite,expected_reason",
    [
        pytest.param(_invite(is_active=False), "inactive", id="inactive"),
        pytest.param(
            _invite(expires_at=datetime.now(timezone.utc) - timedelta(days=1)),
            "expired",
            id="expired",
        ),
        pytest.param(_invite(used_count=3), "exhausted", id="exhausted"),
    ],
)
@pytest.mark.asyncio
async def test_validate_boundary(invite, expected_reason):
    """边界：禁用 / 过期 / 次数用尽均返回 valid=False 及原因。"""
    _set_db(invite)

    async with _client() as client:
        response = await client.post(
            "/api/v1/invite/validate", json={"code": invite.code}
        )

    assert response.status_code == 200
    assert response.json() == {
        "valid": False,
        "inviter_id": None,
        "reason": expected_reason,
    }
