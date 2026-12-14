"""create connections

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-02

红线：status 不含 declined，拒绝即写 closed。

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "connections",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("requester_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'closed')", name="ck_connections_status"
        ),
        sa.CheckConstraint(
            "requester_id <> target_id", name="ck_connections_no_self_request"
        ),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["users.id"], name="fk_connections_requester_id_users"
        ),
        sa.ForeignKeyConstraint(
            ["target_id"], ["users.id"], name="fk_connections_target_id_users"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_connections_target_status", "connections", ["target_id", "status"], unique=False
    )
    op.create_index(
        "ix_connections_requester_status",
        "connections",
        ["requester_id", "status"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_connections_requester_status", table_name="connections")
    op.drop_index("ix_connections_target_status", table_name="connections")
    op.drop_table("connections")
