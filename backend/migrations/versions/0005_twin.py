"""Digital twin snapshots and simulations."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "twin_snapshots",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("label", sa.String(256), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        sa.Column("model", JSONB(), nullable=False),
    )
    op.create_index(
        "ix_twin_snapshots_created_at", "twin_snapshots", ["created_at", "id"]
    )
    op.create_table(
        "twin_simulations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "snapshot_id",
            sa.Uuid(),
            sa.ForeignKey("twin_snapshots.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("engine_version", sa.String(32), nullable=False),
        sa.Column("request", JSONB(), nullable=False),
        sa.Column("result", JSONB(), nullable=False),
        sa.Column("result_hash", sa.String(64), nullable=False),
    )
    op.create_index(
        "ix_twin_simulations_created_at", "twin_simulations", ["created_at", "id"]
    )
    op.create_index(
        "ix_twin_simulations_snapshot", "twin_simulations", ["snapshot_id"]
    )


def downgrade() -> None:
    op.drop_table("twin_simulations")
    op.drop_table("twin_snapshots")
