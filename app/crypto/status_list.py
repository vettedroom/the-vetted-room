"""IETF Token Status List 状态管理（安全关键文件）。

两种模式并存，读路径完全一致：

- **内存模式**：``configure_status_list`` + ``allocate_status_index``，
  进程内位图、不落库。仅供单元测试与离线脚本使用（不持久化，重启即归零）。
- **持久化模式（生产）**：``hydrate_status_list`` /
  ``allocate_status_index_persisted`` / ``revoke_status_index_persisted``，
  以 ``credential_status`` 表为唯一事实来源，进程内存只作读缓存。
  重启后由 ``hydrate_status_list`` 还原，已分配的索引不会被重复发放。

为什么读路径必须同步：openvc 的 ``verify_credential`` 是同步 API，
``make_status_resolver`` 返回的闭包会在验签过程中被同步调用，
没有机会 await 数据库，因此位图与已签名 token 必须常驻内存。

安全约束（不要绕过）：
- 取号必须在数据库里原子自增（UPDATE ... RETURNING），不可用 MAX(index)+1，
  否则并发签发会撞号，撤销一张即误伤另一张。
- 位图容量耗尽必须抛错，不允许静默回绕到 0。
- 本模块不记录任何凭证内容、会员身份或资产信息，只处理索引与位值。
"""

from __future__ import annotations

import uuid as _uuid
from typing import Any, Callable

from openvc.proof.vc_jwt import SigningKey
from openvc.status import (
    STATUS_INVALID,
    build_status_list_token,
    build_token_status_reference,
    new_status_list,
    set_status,
    verify_status_list_token,
)
from openvc.status.bitstring import StatusListError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.status_list import CredentialStatus, StatusListState

# openvc 约束：索引必须是 int、非 bool、非负，且严格小于 2^27。
MAX_STATUS_INDEX = 2**27

_BITS = 1
_DEFAULT_SIZE = 65536

# status_list_state 只允许一行，主键恒为 1。
_STATE_ROW_ID = 1

# 进程内单例状态（读缓存）
_STATE: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# 配置与发布
# ---------------------------------------------------------------------------


def configure_status_list(
    *, signing_key: SigningKey, issuer: str, uri: str, size: int = _DEFAULT_SIZE
) -> None:
    """初始化状态列表并发布首个 token。

    issuer 通常是 did:jwk，uri 是状态列表自身的 URL。

    重复调用是**幂等且非破坏性**的：当 uri 与 size 未变时只刷新签名密钥
    （支持密钥轮换与 issuer 自愈重建），已分配的索引与撤销位一律保留。
    这一点很关键——历史上 ``get_issuer_context()`` 的 lru_cache 被清空后
    重新初始化，会把位图连同撤销记录一起抹掉；落库之后的位图可以从数据库
    重建，但内存缓存也不应该被无谓地清空。
    """
    if not isinstance(uri, str) or not uri:
        raise StatusListError("status list uri must be a non-empty string")
    if not isinstance(issuer, str) or not issuer:
        raise StatusListError("status list issuer must be a non-empty string")
    if type(size) is not int or not 0 < size <= MAX_STATUS_INDEX:
        raise StatusListError("status list size must be an int in (0, 2^27]")

    same_shape = (
        bool(_STATE)
        and _STATE.get("uri") == uri
        and _STATE.get("size") == size
        and _STATE.get("bits") is not None
    )
    if same_shape:
        _STATE["signing_key"] = signing_key
        _STATE["issuer"] = issuer
        _publish()
        return

    _STATE.clear()
    _STATE.update(
        bits=new_status_list(size, bits=_BITS),
        signing_key=signing_key,
        issuer=issuer,
        uri=uri,
        token="",
        next_index=0,
        by_credential={},
        size=size,
        durable=False,
    )
    _publish()


def _publish() -> None:
    """用当前位图重新签发 status list token（撤销后必须调用）。"""
    _STATE["token"] = build_status_list_token(
        signing_key=_STATE["signing_key"],
        uri=_STATE["uri"],
        status_list=_STATE["bits"],
        bits=_BITS,
        issuer=_STATE["issuer"],
    )


def _require_configured() -> None:
    if not _STATE:
        raise StatusListError(
            "status list is not configured; call configure_status_list() first"
        )


def _require_memory_index(index: int) -> int:
    """校验索引参数（bool / float / 越界一律拒绝）。"""
    _require_configured()
    if type(index) is not int:
        raise StatusListError("status index must be an int (not bool/float)")
    if not 0 <= index < _STATE["size"]:
        raise StatusListError("status index out of range")
    return index


def normalize_credential_id(credential_id: str) -> str:
    """把凭证 ID 归一化为带横线的小写 UUID 形式（非 UUID 字符串原样保留）。

    必要性：SQLAlchemy 的 Uuid 列在 SQLite 里存的是 32 位无横线 hex，
    在 PostgreSQL 里存的是标准 UUID，两者 str() 出来不一样。
    状态表用同一个字面量做主键/唯一键，必须先把格式统一，
    否则「回填的历史行」和「新分配的行」对不上，撤销会查不到。
    """
    text = str(credential_id)
    try:
        return str(_uuid.UUID(text))
    except (ValueError, AttributeError, TypeError):
        return text


# ---------------------------------------------------------------------------
# 内存模式（测试 / 离线脚本）
# ---------------------------------------------------------------------------


def allocate_status_index(credential_id: str) -> int:
    """为指定凭证分配一个状态列表索引（0 <= index < MAX_STATUS_INDEX）。

    同一 credential_id 重复调用返回同一索引（幂等）。

    ⚠️ 只在内存模式下可用。持久化模式（``durable=True``）下会直接报错，
    避免出现「内存已取号、数据库没有记录」的错位——那种错位重启后
    会让新凭证复用旧索引。
    """
    _require_configured()
    if not isinstance(credential_id, str) or not credential_id:
        raise StatusListError("credential_id must be a non-empty string")
    if _STATE.get("durable"):
        raise StatusListError(
            "status list is database-backed; use allocate_status_index_persisted()"
        )
    credential_id = normalize_credential_id(credential_id)
    by_credential: dict[str, int] = _STATE["by_credential"]
    if credential_id in by_credential:
        return by_credential[credential_id]
    index = _STATE["next_index"]
    if type(index) is not int or index < 0 or index >= MAX_STATUS_INDEX:
        raise StatusListError("status index out of range")
    if index >= _STATE["size"]:
        raise StatusListError("status list capacity exhausted")
    by_credential[credential_id] = index
    _STATE["next_index"] = index + 1
    return index


def revoke_status_index(index: int) -> None:
    """撤销指定索引对应的凭证：翻转状态位为 INVALID 并重签 token。

    ⚠️ 内存模式专用；持久化模式请用 ``revoke_status_index_persisted``。
    """
    _require_memory_index(index)
    if _STATE.get("durable"):
        raise StatusListError(
            "status list is database-backed; use revoke_status_index_persisted()"
        )
    set_status(_STATE["bits"], index, STATUS_INVALID, bits=_BITS)
    _publish()


# ---------------------------------------------------------------------------
# 持久化模式（生产）
# ---------------------------------------------------------------------------


async def _ensure_state_row(db: AsyncSession) -> StatusListState:
    """取得（必要时创建）唯一的状态行；用 ON CONFLICT DO NOTHING 抗并发。"""
    row = (
        await db.execute(
            select(StatusListState).where(StatusListState.id == _STATE_ROW_ID)
        )
    ).scalar_one_or_none()
    if row is not None:
        return row

    bind = db.get_bind()
    dialect = getattr(bind, "dialect", None)
    name = getattr(dialect, "name", "")
    values = {
        "id": _STATE_ROW_ID,
        "next_index": int(_STATE.get("next_index") or 0),
        "size": int(_STATE["size"]),
    }
    if name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    elif name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
    else:  # pragma: no cover - 目前只支持这两类底座
        raise StatusListError(f"unsupported database dialect for status list: {name}")

    await db.execute(
        dialect_insert(StatusListState)
        .values(**values)
        .on_conflict_do_nothing(index_elements=["id"])
    )
    return (
        await db.execute(
            select(StatusListState).where(StatusListState.id == _STATE_ROW_ID)
        )
    ).scalar_one()


async def _backfill_missing_from_credentials(db: AsyncSession) -> int:
    """把 credentials 表里已有、但 credential_status 里还没有的索引补进来。

    为什么需要这一步：升级到本版本时，历史凭证的索引只存在 ``credentials``
    表里。若直接以空表启动，游标会从 0 重新开始，新凭证就会和旧凭证撞号
    （撤销新凭证会顺带废掉某张旧凭证）——这正是「落库」必须解决的隐患。

    幂等：已存在的索引跳过，因此每次启动都跑一遍是安全的。
    """
    from app.models.credential import Credential

    known = {
        int(index)
        for (index,) in (
            await db.execute(select(CredentialStatus.status_index))
        ).all()
    }
    known_ids = {
        cid
        for (cid,) in (await db.execute(select(CredentialStatus.credential_id))).all()
    }

    added = 0
    rows = (
        await db.execute(
            select(Credential.id, Credential.status_index, Credential.status)
        )
    ).all()
    for credential_id, index, status in rows:
        if type(index) is not int or index < 0 or index in known:
            continue
        canonical = normalize_credential_id(credential_id)
        if canonical in known_ids:
            continue
        db.add(
            CredentialStatus(
                status_index=index,
                credential_id=canonical,
                state=1 if status == "revoked" else 0,
            )
        )
        known.add(index)
        known_ids.add(canonical)
        added += 1
    if added:
        await db.flush()
    return added


async def hydrate_status_list(db: AsyncSession) -> dict[str, Any]:
    """从数据库把位图与索引分配还原到内存缓存（进程启动时调用一次）。

    必须在有请求进来之前执行；失败时调用方应保留内存模式作为降级，
    保证服务仍能启动（位图为空、仅影响撤销可见性）。

    首次在有历史数据的老库上启动时，会先把 ``credentials`` 里已有的索引
    回填进 ``credential_status``（见 ``_backfill_missing_from_credentials``），
    因此不依赖 alembic 也能安全升级——线上目前是 SQLite，走的是
    ``create_tables_sync.py`` 而不是迁移脚本。
    """
    _require_configured()
    size = _STATE["size"]

    state_row = await _ensure_state_row(db)
    backfilled = await _backfill_missing_from_credentials(db)
    rows = (
        await db.execute(
            select(
                CredentialStatus.credential_id,
                CredentialStatus.status_index,
                CredentialStatus.state,
            )
        )
    ).all()

    bits = new_status_list(size, bits=_BITS)
    by_credential: dict[str, int] = {}
    highest = -1
    skipped = 0
    for credential_id, index, state in rows:
        if type(index) is not int or not 0 <= index < size:
            # 容量被人为调小后可能遗留越界行：跳过而不是让整个服务起不来。
            skipped += 1
            continue
        by_credential[normalize_credential_id(credential_id)] = index
        if index > highest:
            highest = index
        if int(state) == STATUS_INVALID:
            set_status(bits, index, STATUS_INVALID, bits=_BITS)

    # 游标取「库里的值」与「实际最大索引+1」的较大者，双保险防撞号。
    next_index = max(int(state_row.next_index), highest + 1)
    if state_row.next_index != next_index or int(state_row.size) != size:
        state_row.next_index = next_index
        state_row.size = size

    _STATE["bits"] = bits
    _STATE["by_credential"] = by_credential
    _STATE["next_index"] = next_index
    _STATE["durable"] = True
    _publish()

    info = status_list_info()
    info["credentials"] = len(by_credential)
    info["skipped_out_of_range"] = skipped
    info["backfilled"] = backfilled
    return info


async def allocate_status_index_persisted(
    db: AsyncSession, credential_id: str
) -> int:
    """原子分配状态索引并落库；同一 credential_id 幂等返回同一索引。

    调用方需处在自己的事务里（签发凭证的事务）：索引行与凭证行同事务提交，
    事务回滚时索引也不会留下孤行。
    """
    _require_configured()
    if not isinstance(credential_id, str) or not credential_id:
        raise StatusListError("credential_id must be a non-empty string")
    credential_id = normalize_credential_id(credential_id)

    memory: dict[str, int] = _STATE["by_credential"]
    cached = memory.get(credential_id)
    if cached is not None:
        return cached

    existing = (
        await db.execute(
            select(CredentialStatus.status_index).where(
                CredentialStatus.credential_id == credential_id
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        memory[credential_id] = existing
        _STATE["next_index"] = max(_STATE["next_index"], existing + 1)
        return existing

    await _ensure_state_row(db)
    result = await db.execute(
        update(StatusListState)
        .where(StatusListState.id == _STATE_ROW_ID)
        .values(
            next_index=StatusListState.next_index + 1,
            updated_at=func.now(),
        )
        .returning(StatusListState.next_index)
        .execution_options(synchronize_session=False)
    )
    new_next = int(result.scalar_one())
    index = new_next - 1
    if index >= _STATE["size"]:
        raise StatusListError("status list capacity exhausted")

    db.add(
        CredentialStatus(status_index=index, credential_id=credential_id, state=0)
    )
    # flush 让唯一约束立刻生效：并发撞号时在这一步暴露，而不是 commit 时回滚整单。
    await db.flush()

    memory[credential_id] = index
    _STATE["next_index"] = max(_STATE["next_index"], new_next)
    return index


async def revoke_status_index_persisted(db: AsyncSession, index: int) -> None:
    """撤销指定索引：数据库置 INVALID + 内存翻位 + 重签 token。

    只改状态位，不动凭证行；凭证行的 status 由调用方（revoke_credential）同步。
    """
    _require_memory_index(index)
    result = await db.execute(
        update(CredentialStatus)
        .where(CredentialStatus.status_index == index)
        .values(state=STATUS_INVALID, updated_at=func.now())
        .execution_options(synchronize_session=False)
    )
    if result.rowcount == 0:
        raise StatusListError("status index not allocated")
    set_status(_STATE["bits"], index, STATUS_INVALID, bits=_BITS)
    _publish()


async def revoke_credential(db: AsyncSession, credential_id: str) -> int:
    """按凭证 ID 撤销：同步 credential_status 位与 credentials.status。

    返回被撤销的索引。找不到凭证时抛 StatusListError。
    """
    from app.models.credential import Credential  # 局部导入避免循环依赖

    key = normalize_credential_id(credential_id)
    index = (
        await db.execute(
            select(CredentialStatus.status_index).where(
                CredentialStatus.credential_id == key
            )
        )
    ).scalar_one_or_none()
    credential_uuid = None
    try:
        credential_uuid = _uuid.UUID(key)
    except (ValueError, AttributeError, TypeError):
        credential_uuid = None

    if index is None:
        if credential_uuid is not None:
            row = (
                await db.execute(
                    select(Credential.status_index).where(
                        Credential.id == credential_uuid
                    )
                )
            ).scalar_one_or_none()
            index = row
        if index is None:
            raise StatusListError("credential not found")

    await revoke_status_index_persisted(db, index)
    if credential_uuid is not None:
        await db.execute(
            update(Credential)
            .where(Credential.id == credential_uuid)
            .values(status="revoked")
            .execution_options(synchronize_session=False)
        )
    return index


# ---------------------------------------------------------------------------
# 读路径（同步，只读内存缓存）
# ---------------------------------------------------------------------------


def build_status_reference(
    index: int | str, index_or_none: int | None = None
) -> dict[str, Any]:
    """构建可放入凭证 claims 的 IETF status 引用。

    标准调用：build_status_reference(index)
    兼容调用：build_status_reference(uri, index)
        —— 历史上有代码误把 uri 当第一个位置参数传入。为兼容这种调用，
        当检测到两个参数时，把第一个当 uri 校验一致性后忽略，真正使用的
        uri 始终取自 _STATE["uri"]，保证与验签 resolver 的 uri 一致。
    """
    _require_configured()
    if index_or_none is None:
        effective_index: Any = index
    else:
        provided_uri = index
        effective_index = index_or_none
        if not isinstance(provided_uri, str) or provided_uri != _STATE["uri"]:
            raise StatusListError("status list uri mismatch")
    if type(effective_index) is not int or not 0 <= effective_index < _STATE["size"]:
        raise StatusListError("status index out of range")
    return build_token_status_reference(uri=_STATE["uri"], index=effective_index)


def status_list_token() -> str:
    """返回当前已签名的 IETF 状态列表 token（application/statuslist+jwt）。

    供 GET /status/1 对外发布；每次读取都拿最新值，撤销后立即可见。
    """
    _require_configured()
    return _STATE["token"]


def status_list_info() -> dict[str, Any]:
    """状态列表的公开元信息（不含签名密钥），用于对外说明与自检。"""
    _require_configured()
    return {
        "uri": _STATE["uri"],
        "issuer": _STATE["issuer"],
        "size": _STATE["size"],
        "bits": _BITS,
        "allocated": _STATE["next_index"],
        "durable": bool(_STATE.get("durable")),
    }


def make_status_resolver() -> Callable[[str], dict[str, Any]]:
    """返回供验签方使用的 resolver：按 uri 返回已验签的状态列表 claims。

    闭包每次读取最新 token，确保撤销后立即可见。
    """
    _require_configured()

    def resolve(uri: str) -> dict[str, Any]:
        _require_configured()
        if uri != _STATE["uri"]:
            raise StatusListError("unknown status list uri")
        return verify_status_list_token(
            _STATE["token"],
            public_key_jwk=_STATE["signing_key"].public_jwk(),
            expected_uri=uri,
        )

    return resolve


def reset_status_list() -> None:
    """清空进程内状态（仅供测试使用）。"""
    _STATE.clear()


__all__ = [
    "MAX_STATUS_INDEX",
    "allocate_status_index",
    "allocate_status_index_persisted",
    "build_status_reference",
    "configure_status_list",
    "hydrate_status_list",
    "make_status_resolver",
    "reset_status_list",
    "revoke_credential",
    "revoke_status_index",
    "revoke_status_index_persisted",
    "status_list_info",
    "status_list_token",
]
