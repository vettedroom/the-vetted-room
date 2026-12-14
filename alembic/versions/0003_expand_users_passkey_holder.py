"""expand users with passkey and holder key fields

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-02

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("passkey_credential_id", sa.LargeBinary(), nullable=True))
    op.add_column("users", sa.Column("passkey_public_key", sa.LargeBinary(), nullable=True))
    op.add_column(
        "users",
        sa.Column(
            "passkey_sign_count",
            sa.Integer(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column("users", sa.Column("holder_public_jwk", sa.Text(), nullable=True))
    op.add_column("users", sa.Column("holder_private_key_enc", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "holder_private_key_enc")
    op.drop_column("users", "holder_public_jwk")
    op.drop_column("users", "passkey_sign_count")
    op.drop_column("users", "passkey_public_key")
    op.drop_column("users", "passkey_credential_id")
