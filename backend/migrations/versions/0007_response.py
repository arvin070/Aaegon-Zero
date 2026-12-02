"""Containment actions, approvals, emergency stop and tamper-evident audit log."""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "response_actions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("asset_id", sa.String(128), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("target", JSONB(), nullable=False),
        sa.Column("duration_seconds", sa.Integer(), nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("detail", sa.String(512), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("proposed_by", sa.String(64), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("selection_score", sa.Float(), nullable=False),
        sa.Column("reasons", JSONB(), nullable=False),
        sa.Column("alert_id", sa.Uuid()),
        sa.Column("incident_id", sa.Uuid()),
        sa.Column("policy", JSONB(), nullable=False),
        sa.Column("required_approvals", sa.Integer(), nullable=False),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("updated_at", Timestamp, nullable=False),
        sa.Column("approved_at", Timestamp),
        sa.Column("command_valid_until", Timestamp),
        sa.Column("expires_at", Timestamp),
        sa.Column("closed_at", Timestamp),
    )
    op.create_index("ix_response_actions_status", "response_actions", ["status"])
    op.create_index(
        "ix_response_actions_created_at", "response_actions", ["created_at"]
    )

    op.create_table(
        "response_approvals",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "action_id",
            sa.Uuid(),
            sa.ForeignKey("response_actions.id"),
            nullable=False,
        ),
        sa.Column("credential_id", sa.Uuid(), nullable=False),
        sa.Column("record", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(64), nullable=False),
        sa.UniqueConstraint(
            "action_id", "credential_id", name="uq_response_approvals_credential"
        ),
    )

    op.create_table(
        "response_enforcers",
        sa.Column("asset_id", sa.String(128), primary_key=True),
        sa.Column("last_seen", Timestamp, nullable=False),
        sa.Column("mode", sa.String(16), nullable=False),
        sa.Column("boot_id", sa.Uuid(), nullable=False),
        sa.Column("ready", sa.Boolean(), nullable=False),
        sa.Column("detail", sa.String(512), nullable=False),
    )

    control = op.create_table(
        "response_control",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("emergency_stop", sa.Boolean(), nullable=False),
        sa.Column("epoch", sa.BigInteger(), nullable=False),
        sa.Column("changed_at", Timestamp, nullable=False),
        sa.Column("changed_by", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_response_control_single"),
    )
    op.bulk_insert(
        control,
        [
            {
                "id": 1,
                "emergency_stop": False,
                "epoch": 1,
                "changed_at": datetime.now(UTC),
                "changed_by": "system",
                "reason": "Initial state",
            }
        ],
    )

    op.create_table(
        "response_audit",
        sa.Column("seq", sa.BigInteger(), primary_key=True, autoincrement=False),
        sa.Column("record", sa.Text(), nullable=False),
        sa.Column("hash", sa.String(64), nullable=False),
    )
    # Prevents accidental changes. The signed chain reveals changes made by someone
    # with enough database access to remove these triggers.
    op.execute(
        """
        CREATE FUNCTION response_audit_append_only() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'response_audit is append-only';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER response_audit_no_change
        BEFORE UPDATE OR DELETE ON response_audit
        FOR EACH ROW EXECUTE FUNCTION response_audit_append_only()
        """
    )
    op.execute(
        """
        CREATE TRIGGER response_audit_no_truncate
        BEFORE TRUNCATE ON response_audit
        FOR EACH STATEMENT EXECUTE FUNCTION response_audit_append_only()
        """
    )


def downgrade() -> None:
    # This also permanently deletes the audit log.
    op.drop_table("response_audit")
    op.execute("DROP FUNCTION response_audit_append_only()")
    op.drop_table("response_control")
    op.drop_table("response_enforcers")
    op.drop_table("response_approvals")
    op.drop_table("response_actions")
