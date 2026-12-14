"""create verification_sessions

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-01

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "verification_sessions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("target_tier", sa.String(length=10), nullable=False),
        sa.Column("data_source", sa.Text(), nullable=False),
        sa.Column("zkme_account", sa.Text(), nullable=False),
        sa.Column("result", sa.Text(), nullable=False, server_default="pending"),
        sa.Column("proof_hash", sa.Text(), nullable=True),
        sa.Column("concluded_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "target_tier IN ('A8', 'A9')",
            name="ck_verification_sessions_target_tier",
        ),
        sa.CheckConstraint(
            "data_source IN ('zktls_zkme')",
            name="ck_verification_sessions_data_source",
        ),
        sa.CheckConstraint(
            "result IN ('pending', 'passed', 'failed')",
            name="ck_verification_sessions_result",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_verification_sessions_user_id_users"
        ),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("verification_sessions")
