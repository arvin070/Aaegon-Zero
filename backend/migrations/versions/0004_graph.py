"""Knowledge graph and incidents."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column("events", sa.Column("graphed_at", Timestamp))
    op.create_index(
        "ix_events_ungraphed",
        "events",
        ["received_at", "event_time"],
        postgresql_where=sa.text(
            "graphed_at IS NULL AND ((source = 'agent' AND analyzed_at IS NOT NULL "
            "AND kind IN ('process', 'network', 'file', 'authentication', 'heartbeat')) "
            "OR (source = 'detection' AND kind = 'detection'))"
        ),
    )
    op.execute("CREATE SEQUENCE graph_revision")

    op.create_table(
        "graph_nodes",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("key", sa.Text(), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("label", sa.Text(), nullable=False),
        sa.Column("asset_id", sa.String(128)),
        sa.Column("first_seen", Timestamp, nullable=False),
        sa.Column("last_seen", Timestamp, nullable=False),
        sa.Column("attributes", JSONB(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_graph_nodes_last_seen", "graph_nodes", ["last_seen"])
    op.create_index("ix_graph_nodes_revision", "graph_nodes", ["revision"])

    op.create_table(
        "graph_edges",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("relation", sa.String(32), nullable=False),
        sa.Column("qualifier", sa.String(64), nullable=False),
        sa.Column("bucket", Timestamp, nullable=False),
        sa.Column("first_seen", Timestamp, nullable=False),
        sa.Column("last_seen", Timestamp, nullable=False),
        sa.Column("count", sa.BigInteger(), nullable=False),
        sa.Column("event_ids", JSONB(), nullable=False),
        sa.Column("revision", sa.BigInteger(), nullable=False),
    )
    op.create_index("ix_graph_edges_last_seen", "graph_edges", ["last_seen"])
    op.create_index("ix_graph_edges_revision", "graph_edges", ["revision"])

    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("factors", JSONB(), nullable=False),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        sa.Column("asset_ids", JSONB(), nullable=False),
        sa.Column("technique_ids", JSONB(), nullable=False),
        sa.Column("first_seen", Timestamp, nullable=False),
        sa.Column("last_seen", Timestamp, nullable=False),
        sa.Column("merged_into", sa.Uuid()),
        sa.Column("updated_at", Timestamp, nullable=False),
    )
    op.create_index("ix_incidents_last_seen", "incidents", ["last_seen", "id"])

    op.create_table(
        "incident_alerts",
        sa.Column("alert_id", sa.Uuid(), primary_key=True),
        sa.Column(
            "incident_id",
            sa.Uuid(),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("node_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.String(128), nullable=False),
        sa.Column("event_time", Timestamp, nullable=False),
        sa.Column("detector", sa.String(256), nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("technique_ids", JSONB(), nullable=False),
        sa.Column("entities", JSONB(), nullable=False),
        sa.Column("correlation_id", sa.Uuid()),
        sa.Column("linked_to", sa.Uuid()),
        sa.Column("link_score", sa.Float()),
        sa.Column("reasons", JSONB(), nullable=False),
    )
    op.create_index(
        "ix_incident_alerts_incident", "incident_alerts", ["incident_id", "event_time"]
    )
    op.create_index("ix_incident_alerts_time", "incident_alerts", ["event_time"])


def downgrade() -> None:
    op.drop_table("incident_alerts")
    op.drop_table("incidents")
    op.drop_table("graph_edges")
    op.drop_table("graph_nodes")
    op.execute("DROP SEQUENCE graph_revision")
    op.drop_index("ix_events_ungraphed", table_name="events")
    op.drop_column("events", "graphed_at")
