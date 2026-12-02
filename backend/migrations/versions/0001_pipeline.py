"""Credentials, events and dead letters."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "credentials",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("asset_id", sa.String(128)),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column(
            "created_at", Timestamp, server_default=sa.func.now(), nullable=False
        ),
        sa.Column("revoked_at", Timestamp),
        sa.CheckConstraint(
            "(role = 'agent' AND asset_id IS NOT NULL) "
            "OR (role = 'operator' AND asset_id IS NULL)",
            name="ck_credentials_role_asset",
        ),
    )
    op.create_index(
        "uq_credentials_active_asset",
        "credentials",
        ["asset_id"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "events",
        sa.Column("asset_id", sa.String(128), primary_key=True),
        sa.Column("event_id", sa.Uuid(), primary_key=True),
        sa.Column("ingest_id", sa.String(48), nullable=False),
        sa.Column("schema_version", sa.String(16), nullable=False),
        sa.Column("correlation_id", sa.Uuid()),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("event_time", Timestamp, nullable=False),
        sa.Column("occurred_at", Timestamp, nullable=False),
        sa.Column("received_at", Timestamp, nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
    )
    op.create_index("ix_events_asset_time", "events", ["asset_id", "event_time"])
    op.create_index("ix_events_kind_time", "events", ["kind", "event_time"])
    op.create_index("ix_events_received_at", "events", ["received_at"])

    op.create_table(
        "dead_letters",
        sa.Column("ingest_id", sa.String(48), primary_key=True),
        sa.Column("reason", sa.String(128), nullable=False),
        sa.Column("event", sa.Text(), nullable=False),
        sa.Column("received_at", sa.Text(), nullable=False),
        sa.Column(
            "failed_at", Timestamp, server_default=sa.func.now(), nullable=False
        ),
        sa.Column("replayed_at", Timestamp),
    )
    op.create_index("ix_dead_letters_failed_at", "dead_letters", ["failed_at"])


def downgrade() -> None:
    op.drop_table("dead_letters")
    op.drop_table("events")
    op.drop_table("credentials")
