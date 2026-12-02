"""Detection progress and feature windows."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("events", sa.Column("analyzed_at", Timestamp))
    op.create_index(
        "ix_events_unanalyzed",
        "events",
        ["received_at", "event_time"],
        postgresql_where=sa.text("analyzed_at IS NULL AND source = 'agent'"),
    )
    op.create_table(
        "feature_windows",
        sa.Column("asset_id", sa.String(128), primary_key=True),
        sa.Column("window_start", Timestamp, primary_key=True),
        sa.Column("feature_version", sa.String(16), nullable=False),
        sa.Column("features", postgresql.JSONB(), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column(
            "created_at", Timestamp, server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_feature_windows_created_at", "feature_windows", ["created_at"])


def downgrade() -> None:
    op.drop_table("feature_windows")
    op.drop_index("ix_events_unanalyzed", table_name="events")
    op.drop_column("events", "analyzed_at")
