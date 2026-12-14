"""create status list persistence tables

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-08

状态列表从进程内存迁到数据库：重启不再丢撤销记录、不再复用已发放的索引。

- status_list_state：单行（id=1），next_index 为原子自增游标。
- credential_status：一张凭证一行，state 即位图那一位（0=VALID, 1=INVALID）。

回填：把已有 credentials.status_index 全部导入 credential_status，
并把游标推到 max(status_index)+1，保证升级后旧凭证仍然可验、不会被撞号。
"""

from collections.abc import Sequence
import uuid as _uuid

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_DEFAULT_SIZE = 65536


def upgrade() -> None:
    op.create_table(
        "status_list_state",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("next_index", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("size", sa.Integer(), nullable=False, server_default=str(_DEFAULT_SIZE)),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("id = 1", name="ck_status_list_state_single_row"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "credential_status",
        sa.Column("status_index", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("credential_id", sa.String(length=64), nullable=False),
        sa.Column("state", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("state IN (0, 1)", name="ck_credential_status_state"),
        sa.CheckConstraint("status_index >= 0", name="ck_credential_status_index"),
        sa.PrimaryKeyConstraint("status_index"),
        sa.UniqueConstraint("credential_id", name="uq_credential_status_credential_id"),
    )

    # ---- 回填：已有凭证的状态位 ----
    # 注意：SQLite 的 Uuid 列存 32 位无横线 hex，PostgreSQL 存标准 UUID，
    # 两者 str() 形态不同。统一在 Python 侧归一化成带横线小写形态，
    # 与应用侧 status_list.normalize_credential_id() 完全一致，
    # 否则新分配的索引与回填的历史行对不上，撤销会查不到。
    conn = op.get_bind()
    rows = conn.execute(
        sa.text("SELECT id, status_index, status FROM credentials")
    ).fetchall()

    seen: set[int] = set()
    for cred_id, status_index, cred_status in rows:
        try:
            index = int(status_index)
        except (TypeError, ValueError):
            continue
        if index < 0 or index in seen:
            # 历史数据理论上不该重复；重复时保留先出现的一行，避免主键冲突。
            continue
        seen.add(index)
        try:
            canonical = str(_uuid.UUID(str(cred_id)))
        except (TypeError, ValueError, AttributeError):
            canonical = str(cred_id)
        conn.execute(
            sa.text(
                "INSERT INTO credential_status (status_index, credential_id, state)"
                " VALUES (:i, :c, :s)"
            ),
            {"i": index, "c": canonical, "s": 1 if cred_status == "revoked" else 0},
        )

    highest = max(seen) + 1 if seen else 0

    conn.execute(
        sa.text(
            "INSERT INTO status_list_state (id, next_index, size) VALUES (1, :n, :s)"
        ),
        {"n": int(highest), "s": _DEFAULT_SIZE},
    )


def downgrade() -> None:
    op.drop_table("credential_status")
    op.drop_table("status_list_state")
