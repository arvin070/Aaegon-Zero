"""Decoys, their history, and deception events in the graph."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)

_OLD = (
    "graphed_at IS NULL AND ((source = 'agent' AND analyzed_at IS NOT NULL "
    "AND kind IN ('process', 'network', 'file', 'authentication', 'heartbeat')) "
    "OR (source = 'detection' AND kind = 'detection'))"
)
_NEW = (
    "graphed_at IS NULL AND ((source = 'agent' AND analyzed_at IS NOT NULL "
    "AND kind IN ('process', 'network', 'file', 'authentication', 'heartbeat')) "
    "OR (source = 'detection' AND kind = 'detection') "
    "OR (source = 'deception' AND kind = 'deception'))"
)


def _replace_index(condition: str) -> None:
    op.drop_index("ix_events_ungraphed", table_name="events")
    op.create_index(
        "ix_events_ungraphed",
        "events",
        ["received_at", "event_time"],
        postgresql_where=sa.text(condition),
    )


def upgrade() -> None:
    _replace_index(_NEW)
    op.create_table(
        "decoys",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("template", sa.String(32), nullable=False),
        sa.Column("asset_id", sa.String(128), nullable=False),
        sa.Column("placement", sa.String(16), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("status_detail", sa.String(512), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("reasons", JSONB(), nullable=False),
        sa.Column("ttl_hours", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(64), unique=True),
        sa.Column("filename", sa.String(128), unique=True),
        sa.Column("content", sa.Text()),
        sa.Column("content_hash", sa.String(64)),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("updated_at", Timestamp, nullable=False),
        sa.Column("expires_at", Timestamp),
        sa.Column("deployed_at", Timestamp),
        sa.Column("closed_at", Timestamp),
    )
    op.create_index("ix_decoys_status", "decoys", ["status"])
    op.create_index(
        "uq_decoys_open_service",
        "decoys",
        ["template"],
        unique=True,
        postgresql_where=sa.text(
            "kind = 'service' AND status IN ('approved', 'active', 'retiring')"
        ),
    )
    op.create_table(
        "decoy_history",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "decoy_id",
            sa.String(64),
            sa.ForeignKey("decoys.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("time", Timestamp, nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("actor", sa.String(64), nullable=False),
        sa.Column("detail", sa.String(512), nullable=False),
    )
    op.create_index("ix_decoy_history_decoy", "decoy_history", ["decoy_id", "time"])


def downgrade() -> None:
    op.drop_table("decoy_history")
    op.drop_table("decoys")
    _replace_index(_OLD)
