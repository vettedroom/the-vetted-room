"""SQLite -> PostgreSQL 迁移脚本的自检。

迁移脚本最容易在两种情况下悄悄出错：
1. 新增了表但忘了加进 ``TABLE_ORDER`` —— 迁移"成功"了，但数据少一半；
2. 时区处理错了 —— 时间整体偏移 8 小时，凭证批量提前/延后过期。
两条都在这里守住。
"""

from __future__ import annotations

import importlib.util
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, insert
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import app.models  # noqa: F401  注册所有模型
from app.db.base import Base

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "migrate_sqlite_to_pg.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("migrate_sqlite_to_pg", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_table_order_covers_every_model():
    """新增模型必须同步加进 TABLE_ORDER，否则迁移会静默漏表。"""
    module = _load_module()
    declared = set(Base.metadata.tables)
    ordered = set(module.TABLE_ORDER)
    assert declared == ordered, f"迁移脚本缺少表：{sorted(declared - ordered)}；多余：{sorted(ordered - declared)}"


def test_naive_datetime_is_forced_to_utc():
    """SQLite 读回的是 naive datetime，必须按 UTC 补齐，否则整体偏移。"""
    module = _load_module()
    table = Base.metadata.tables["credentials"]
    naive = datetime(2026, 1, 2, 3, 4, 5)
    row = module._normalize_row(
        {"id": uuid.uuid4(), "created_at": naive, "expires_at": naive}, table
    )
    assert row["created_at"].tzinfo is timezone.utc
    assert row["expires_at"].utcoffset() == timedelta(0)
    assert row["created_at"].hour == 3, "不能改动时刻，只补时区"


def _seed(path: Path) -> dict:
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)

    invite_id, user_id = uuid.uuid4(), uuid.uuid4()
    session_id = uuid.uuid4()
    issued_id, revoked_id = uuid.uuid4(), uuid.uuid4()
    now = datetime.now(timezone.utc)

    with engine.begin() as conn:
        conn.execute(
            insert(Base.metadata.tables["invite_codes"]).values(
                id=invite_id,
                code="MIG-TEST-0001",
                inviter_id=uuid.uuid4(),
                max_uses=1,
                used_count=1,
                is_active=True,
                created_at=now,
            )
        )
        conn.execute(
            insert(Base.metadata.tables["users"]).values(
                id=user_id,
                email="mig@example.com",
                password_placeholder="x",
                invite_code_id=invite_id,
                passkey_sign_count=0,
                holder_public_jwk=json.dumps({"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}),
                short_bio="bio",
                created_at=now,
                updated_at=now,
            )
        )
        for sid, cid, index, status in (
            (session_id, issued_id, 0, "active"),
            (uuid.uuid4(), revoked_id, 3, "revoked"),
        ):
            conn.execute(
                insert(Base.metadata.tables["verification_sessions"]).values(
                    id=sid,
                    user_id=user_id,
                    target_tier="A8",
                    data_source="zktls_zkme",
                    zkme_account="MOCK",
                    result="passed",
                    proof_hash="h",
                    concluded_at=now,
                )
            )
            conn.execute(
                insert(Base.metadata.tables["credentials"]).values(
                    id=cid,
                    user_id=user_id,
                    session_id=sid,
                    tier="A8",
                    sd_jwt="a.b.c~",
                    status_index=index,
                    expires_at=now + timedelta(days=365),
                    status=status,
                    created_at=now,
                )
            )
            conn.execute(
                insert(Base.metadata.tables["credential_status"]).values(
                    status_index=index,
                    credential_id=str(cid),
                    state=1 if status == "revoked" else 0,
                    created_at=now,
                    updated_at=now,
                )
            )
        conn.execute(
            insert(Base.metadata.tables["status_list_state"]).values(
                id=1, next_index=4, size=65536, updated_at=now
            )
        )
    engine.dispose()
    return {"issued": issued_id, "revoked": revoked_id}


def test_migration_copies_rows_and_preserves_status(tmp_path):
    """端到端：搬完行数一致，撤销位与游标都不丢。"""
    module = _load_module()
    source = tmp_path / "src.db"
    target = tmp_path / "dst.db"
    ids = _seed(source)

    code = module.migrate(
        f"sqlite:///{source}", f"sqlite:///{target}", dry_run=False, batch=50, allow_non_empty=False
    )
    assert code == 0

    engine = create_engine(f"sqlite:///{target}")
    with engine.connect() as conn:
        rows = conn.execute(
            Base.metadata.tables["credential_status"].select().order_by("status_index")
        ).all()
        state = conn.execute(Base.metadata.tables["status_list_state"].select()).one()
        users = conn.execute(Base.metadata.tables["users"].select()).all()
    engine.dispose()

    assert len(users) == 1
    assert [r.state for r in rows] == [0, 1], "撤销位必须在迁移后保持"
    assert state.next_index == 4, "取号游标必须一起搬过去，否则新凭证会撞号"
    assert str(ids["revoked"]) in rows[1].credential_id


def test_migration_refuses_non_empty_target(tmp_path):
    """目标库已有数据时必须拒绝，避免重复导入把主键撞碎。"""
    module = _load_module()
    source = tmp_path / "src.db"
    target = tmp_path / "dst.db"
    _seed(source)
    _seed(target)  # 目标也预置一份，模拟"已经导过一次"

    code = module.migrate(
        f"sqlite:///{source}", f"sqlite:///{target}", dry_run=False, batch=50, allow_non_empty=False
    )
    assert code == 2


@pytest.mark.asyncio
async def test_migrated_database_hydrates_correctly(tmp_path):
    """迁移后的库能被应用直接接管：游标、撤销位、凭证数都对。"""
    module = _load_module()
    source = tmp_path / "src.db"
    target = tmp_path / "dst.db"
    _seed(source)
    assert module.migrate(
        f"sqlite:///{source}", f"sqlite:///{target}", dry_run=False, batch=50, allow_non_empty=False
    ) == 0

    from openvc.keys import P256SigningKey

    from app.crypto.credential_issuer import build_issuer_did
    from app.crypto.issuer_context import get_issuer_context
    from app.crypto.status_list import (
        configure_status_list,
        hydrate_status_list,
        reset_status_list,
    )

    engine = create_async_engine(f"sqlite+aiosqlite:///{target}")
    Session = async_sessionmaker(engine, expire_on_commit=False)
    key = P256SigningKey.generate("0")

    try:
        reset_status_list()
        configure_status_list(
            signing_key=key,
            issuer=build_issuer_did(key),
            uri="https://thevettedroom.com/status/1",
            size=65536,
        )
        async with Session() as db:
            info = await hydrate_status_list(db)
            await db.commit()
        assert info["durable"] is True
        assert info["allocated"] == 4
        assert info["credentials"] == 2
        assert info["backfilled"] == 0, "迁移已带状态行，不应再触发回填"
    finally:
        await engine.dispose()
        reset_status_list()
        get_issuer_context.cache_clear()
        try:
            get_issuer_context()
        except Exception:  # noqa: BLE001
            pass
