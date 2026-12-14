"""add Genesis Node flag and reserved avatar assets

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-11

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Default false: an existing member must be explicitly promoted by admin.
    op.add_column(
        "users",
        sa.Column(
            "is_genesis_node",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    # Reserved for the next consumer-facing frame/crest catalogue. String keys
    # only; no binary assets and no asset/amount data.
    op.add_column("users", sa.Column("avatar_frame", sa.String(length=64), nullable=True))
    op.add_column("users", sa.Column("family_crest", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "family_crest")
    op.drop_column("users", "avatar_frame")
    op.drop_column("users", "is_genesis_node")
