"""状态列表落库测试：重启不丢撤销、不重复发号。

用**真实 SQLite 临时库**跑完整读写，而不是 mock —— 这里要验证的正是
「UPDATE ... RETURNING 原子取号 + ON CONFLICT DO NOTHING 建行」这两条
数据库方言细节，mock 会把它们全盖掉。

模拟重启的方式：``reset_status_list()`` 清空进程内存，再 ``hydrate_status_list()``
从库里还原。如果位图没有真正落库，第二步拿到的会是空位图。
"""

from __future__ import annotations

import base64
import json
from uuid import uuid4

import pytest
from openvc.keys import P256SigningKey
from openvc.status import decode_status_list
from openvc.status.bitstring import StatusListError
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.crypto.credential_issuer import build_issuer_did
from app.crypto.issuer_context import get_issuer_context
from app.crypto.status_list import (
    allocate_status_index,
    allocate_status_index_persisted,
    configure_status_list,
    hydrate_status_list,
    reset_status_list,
    revoke_credential,
    revoke_status_index_persisted,
    status_list_info,
    status_list_token,
)
from app.db.base import Base
from app.models import Credential, VerificationSession

_URI = "https://thevettedroom.com/status/1"
_SIZE = 128


@pytest.fixture(autouse=True)
def _restore_global_state():
    """本模块会清空全局内存位图，结束后恢复默认配置，避免污染其他用例。"""
    yield
    reset_status_list()
    get_issuer_context.cache_clear()
    try:
        get_issuer_context()
    except Exception:  # noqa: BLE001 - 恢复失败不应让用例报错
        pass


async def _make_engine(tmp_path):
    """临时 SQLite 库 + 建表。

    建表走**同步**引擎：DDL 只是准备数据，走 aiosqlite 的线程往返
    在 Windows 兼容事件循环下会让每个用例多等数秒（每个语句一次 25ms 轮询），
    而这里并不需要验证 DDL 的异步行为。
    """
    path = tmp_path / "status.db"
    sync_engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(sync_engine)
    sync_engine.dispose()
    return create_async_engine(f"sqlite+aiosqlite:///{path}")


def _boot(signing_key):
    """模拟进程启动：重置内存 + 装好密钥骨架（不等于 hydrate）。"""
    reset_status_list()
    configure_status_list(
        signing_key=signing_key,
        issuer=build_issuer_did(signing_key),
        uri=_URI,
        size=_SIZE,
    )


def _bits() -> list[int]:
    """把当前 token 里的位图展开成按索引的位值。

    ``decode_status_list`` 返回的是**压紧的字节串**（每字节 8 位），
    按 IETF Token Status List 规定低位在前（bit 0 = 字节 0 的最低位），
    这里展开成 bits[index] 方便断言。
    """
    token = status_list_token()
    segment = token.split(".")[1]
    padded = segment + "=" * (-len(segment) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded))
    packed = decode_status_list(claims["status_list"]["lst"])
    bits: list[int] = []
    for byte in packed:
        for shift in range(8):
            bits.append((int(byte) >> shift) & 1)
    return bits


@pytest.mark.asyncio
async def test_allocate_persists_and_survives_restart(tmp_path):
    """核心：取号 -> 重启 -> 位图与游标都还在，新凭证不会复用旧索引。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    first_id, second_id = str(uuid4()), str(uuid4())
    async with Session() as db:
        async with db.begin():
            i0 = await allocate_status_index_persisted(db, first_id)
            i1 = await allocate_status_index_persisted(db, second_id)
    assert (i0, i1) == (0, 1)

    # ---- 模拟重启：内存清空，只剩数据库 ----
    _boot(key)
    async with Session() as db:
        info = await hydrate_status_list(db)
        await db.commit()

    assert info["durable"] is True
    assert info["allocated"] == 2, "重启后游标必须从库里恢复，不能归零"
    assert info["credentials"] == 2

    async with Session() as db:
        async with db.begin():
            i2 = await allocate_status_index_persisted(db, str(uuid4()))
    assert i2 == 2, "重启后必须继续往后发号，而不是复用 0"

    await engine.dispose()


@pytest.mark.asyncio
async def test_allocate_is_idempotent_per_credential(tmp_path):
    """同一凭证取两次号必须是同一个索引（内存缓存与数据库都要幂等）。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    credential_id = str(uuid4())
    async with Session() as db:
        async with db.begin():
            first = await allocate_status_index_persisted(db, credential_id)
            again = await allocate_status_index_persisted(db, credential_id)
    assert first == again

    # 清掉内存后再查一次：走数据库幂等分支
    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()
        async with db.begin():
            third = await allocate_status_index_persisted(db, credential_id)
    assert third == first

    await engine.dispose()


@pytest.mark.asyncio
async def test_revocation_survives_restart(tmp_path):
    """撤销后重启：位图里那一位仍是 1，第三方抓到的 token 仍显示失效。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    async with Session() as db:
        async with db.begin():
            idx = await allocate_status_index_persisted(db, str(uuid4()))
    assert _bits()[idx] == 0, "刚分配的凭证必须是 VALID"

    async with Session() as db:
        async with db.begin():
            await revoke_status_index_persisted(db, idx)
    assert _bits()[idx] == 1, "撤销后必须立即翻位"

    # ---- 模拟重启 ----
    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    assert _bits()[idx] == 1, "重启后撤销记录必须还在（这正是落库要解决的问题）"

    await engine.dispose()


@pytest.mark.asyncio
async def test_revoke_unknown_index_is_rejected(tmp_path):
    """撤销一个从未分配过的索引必须报错，不能悄悄造出一行。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()
        async with db.begin():
            with pytest.raises(StatusListError):
                await revoke_status_index_persisted(db, 99)

    await engine.dispose()


@pytest.mark.asyncio
async def test_revoke_credential_marks_both_tables(tmp_path):
    """按凭证 ID 撤销：状态位与 credentials.status 必须同时改。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    from datetime import datetime, timedelta, timezone

    user_id, session_id, credential_id = uuid4(), uuid4(), uuid4()
    async with Session() as db:
        async with db.begin():
            db.add(
                VerificationSession(
                    id=session_id,
                    user_id=user_id,
                    target_tier="A8",
                    data_source="zktls_zkme",
                    zkme_account="MOCK",
                    result="passed",
                    concluded_at=datetime.now(timezone.utc),
                )
            )
            await db.flush()
            idx = await allocate_status_index_persisted(db, str(credential_id))
            db.add(
                Credential(
                    id=credential_id,
                    user_id=user_id,
                    session_id=session_id,
                    tier="A8",
                    sd_jwt="x.y.z~",
                    status_index=idx,
                    expires_at=datetime.now(timezone.utc) + timedelta(days=1),
                    status="active",
                )
            )

    async with Session() as db:
        async with db.begin():
            revoked = await revoke_credential(db, str(credential_id))
    assert revoked == idx

    from sqlalchemy import select

    async with Session() as db:
        row = (
            await db.execute(select(Credential).where(Credential.id == credential_id))
        ).scalar_one()
    assert row.status == "revoked"
    assert _bits()[idx] == 1

    await engine.dispose()


@pytest.mark.asyncio
async def test_memory_allocate_refuses_in_durable_mode(tmp_path):
    """落库模式下禁止走内存取号，避免「内存有号、库里没有」的错位。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    assert status_list_info()["durable"] is True
    with pytest.raises(StatusListError):
        allocate_status_index("cred-x")

    await engine.dispose()


@pytest.mark.asyncio
async def test_capacity_exhaustion_is_explicit(tmp_path):
    """容量用尽必须明确报错，不允许回绕到 0 复用索引。"""
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    # 用一个 2 位的列表，第 3 次取号必须失败
    reset_status_list()
    configure_status_list(
        signing_key=key,
        issuer=build_issuer_did(key),
        uri=_URI,
        size=2,
    )
    async with Session() as db:
        await hydrate_status_list(db)
        await db.commit()

    async with Session() as db:
        async with db.begin():
            await allocate_status_index_persisted(db, str(uuid4()))
            await allocate_status_index_persisted(db, str(uuid4()))

    async with Session() as db:
        with pytest.raises(StatusListError):
            async with db.begin():
                await allocate_status_index_persisted(db, str(uuid4()))

    await engine.dispose()


@pytest.mark.asyncio
async def test_legacy_credentials_are_backfilled_on_first_boot(tmp_path):
    """老库升级：credentials 里已有索引、credential_status 为空时自动回填。

    这是「落库」最危险的一步——若不回填，游标从 0 开始，新凭证会和历史
    凭证撞号，撤销新凭证就顺带废掉一张旧凭证。
    """
    engine = await _make_engine(tmp_path)
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    _boot(key)

    from datetime import datetime, timedelta, timezone

    user_id = uuid4()
    legacy = []
    async with Session() as db:
        async with db.begin():
            for index, status in ((0, "active"), (3, "revoked"), (7, "active")):
                session_id, credential_id = uuid4(), uuid4()
                db.add(
                    VerificationSession(
                        id=session_id,
                        user_id=user_id,
                        target_tier="A8",
                        data_source="zktls_zkme",
                        zkme_account="MOCK",
                        result="passed",
                        concluded_at=datetime.now(timezone.utc),
                    )
                )
                await db.flush()
                db.add(
                    Credential(
                        id=credential_id,
                        user_id=user_id,
                        session_id=session_id,
                        tier="A8",
                        sd_jwt="x.y.z~",
                        status_index=index,
                        expires_at=datetime.now(timezone.utc) + timedelta(days=1),
                        status=status,
                    )
                )
                legacy.append((credential_id, index, status))

    # 此时 credential_status 还是空的（模拟只跑了 create_all 的老库）
    async with Session() as db:
        info = await hydrate_status_list(db)
        await db.commit()

    assert info["backfilled"] == 3
    assert info["allocated"] == 8, "游标必须推到 max(status_index)+1，不能是 0"
    assert info["credentials"] == 3

    bits = _bits()
    assert bits[0] == 0 and bits[7] == 0
    assert bits[3] == 1, "历史 revoked 的凭证必须回填为 INVALID"

    # 回填后按凭证 ID 撤销必须能命中（说明 credential_id 归一化正确）
    async with Session() as db:
        async with db.begin():
            revoked = await revoke_credential(db, str(legacy[0][0]))
    assert revoked == 0
    assert _bits()[0] == 1

    # 再次启动不应重复回填
    _boot(key)
    async with Session() as db:
        again = await hydrate_status_list(db)
        await db.commit()
    assert again["backfilled"] == 0
    assert again["allocated"] == 8

    await engine.dispose()
