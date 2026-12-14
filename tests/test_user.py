"""用户注册接口测试：正常 / 异常 / 边界三类场景。

使用 mock AsyncSession 验证事务内行锁、条件扣减与 rowcount 防超发逻辑。
"""

import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import IntegrityError

from app.db.session import get_db
from app.main import app
from app.models.invite_code import InviteCode


def _invite(**overrides) -> InviteCode:
    values = {
        "id": uuid.uuid4(),
        "code": "INVITE-OK",
        "inviter_id": uuid.uuid4(),
        "max_uses": 2,
        "used_count": 0,
        "is_active": True,
        "expires_at": None,
        "created_at": datetime.now(timezone.utc),
    }
    values.update(overrides)
    return InviteCode(**values)


def _set_db(invite: InviteCode | None, update_rowcount: int = 1,
            raise_integrity: bool = False) -> MagicMock:
    """覆盖 get_db；execute 依次返回 select 结果、update 结果。"""
    db = MagicMock()

    select_result = MagicMock()
    select_result.scalar_one_or_none.return_value = invite
    update_result = MagicMock()
    update_result.rowcount = update_rowcount

    if raise_integrity:
        db.execute = AsyncMock(side_effect=IntegrityError("stmt", {}, Exception("dup")))
    else:
        db.execute = AsyncMock(side_effect=[select_result, update_result])

    # 事务上下文管理器
    tx = MagicMock()
    tx.__aenter__ = AsyncMock(return_value=None)
    tx.__aexit__ = AsyncMock(return_value=None)
    db.begin = MagicMock(return_value=tx)
    # 真实 flush 会生成主键；mock 里在 add 时补上，避免响应序列化拿到 None。
    def _assign_primary_key(obj) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid.uuid4()

    db.add = MagicMock(side_effect=_assign_primary_key)
    # 路由里 `await db.flush()` 需要异步 mock，否则 MagicMock 不能被 await。
    db.flush = AsyncMock()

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


def _payload(**overrides) -> dict:
    values = {
        "invite_code": "INVITE-OK",
        "email": "test@example.com",
        "display_name": "tester",
        "password": "plain_test_password",
    }
    values.update(overrides)
    return values


@pytest.mark.asyncio
async def test_register_success():
    """正常：有效邀请码注册成功，邀请码次数原子扣减 1。"""
    invite = _invite()
    db = _set_db(invite)

    async with _client() as client:
        response = await client.post("/api/v1/user/register", json=_payload())

    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "test@example.com"
    assert uuid.UUID(body["user_id"])
    assert invite.used_count == 0  # mock 未实际执行 SQL，验证调用次数
    assert db.execute.await_count == 2  # select + update
    db.begin.assert_called_once()
    db.add.assert_called_once()


@pytest.mark.asyncio
async def test_register_invite_not_found():
    """异常：邀请码不存在返回 404。"""
    _set_db(None)

    async with _client() as client:
        response = await client.post("/api/v1/user/register", json=_payload())

    assert response.status_code == 404
    assert response.json()["detail"] == "invite_code_not_found"


@pytest.mark.asyncio
async def test_register_email_duplicate():
    """异常：邮箱唯一约束冲突返回 409。"""
    _set_db(_invite(), raise_integrity=True)

    async with _client() as client:
        response = await client.post("/api/v1/user/register", json=_payload())

    assert response.status_code == 409
    assert response.json()["detail"] == "email_already_registered"


@pytest.mark.parametrize(
    "invite,update_rowcount,expected_status,expected_detail",
    [
        # 无效 / 过期邀请码是请求参数问题，路由返回 400；次数耗尽与条件更新
        # 0 行属于并发冲突，返回 409。
        pytest.param(_invite(is_active=False), 1, 400, "invite_code_inactive", id="inactive"),
        pytest.param(
            _invite(expires_at=datetime.now(timezone.utc) - timedelta(days=1)),
            1,
            400,
            "invite_code_expired",
            id="expired",
        ),
        pytest.param(_invite(used_count=2), 1, 409, "invite_code_exhausted", id="exhausted"),
        pytest.param(_invite(), 0, 409, "invite_code_exhausted", id="rowcount_zero"),
    ],
)
@pytest.mark.asyncio
async def test_register_boundary(invite, update_rowcount, expected_status, expected_detail):
    """边界：禁用 / 过期 / 次数用尽 / 条件更新 0 行，均拒绝注册。"""
    _set_db(invite, update_rowcount=update_rowcount)

    async with _client() as client:
        response = await client.post("/api/v1/user/register", json=_payload())

    assert response.status_code == expected_status
    assert response.json()["detail"] == expected_detail


@pytest.mark.asyncio
async def test_register_invalid_email():
    """边界：非法邮箱格式被 Pydantic 拒绝（422）。"""
    _set_db(_invite())

    async with _client() as client:
        response = await client.post(
            "/api/v1/user/register", json=_payload(email="not-an-email")
        )

    assert response.status_code == 422
