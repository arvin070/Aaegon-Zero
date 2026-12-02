"""User accounts and sessions, learning, recovery and incident reports."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

Timestamp = sa.DateTime(timezone=True)
_CHECK = "ck_credentials_role_asset"


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(256), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("disabled", sa.Boolean(), nullable=False),
        sa.Column("failed_logins", sa.Integer(), nullable=False),
        sa.Column("locked_until", Timestamp),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.CheckConstraint(
            "role IN ('viewer', 'analyst', 'responder', 'admin')", name="ck_users_role"
        ),
    )
    op.add_column(
        "credentials", sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id"))
    )
    op.add_column("credentials", sa.Column("expires_at", Timestamp))
    op.create_index("ix_credentials_user", "credentials", ["user_id"])
    op.drop_constraint(_CHECK, "credentials", type_="check")
    op.create_check_constraint(
        _CHECK,
        "credentials",
        "(role IN ('agent', 'application') AND asset_id IS NOT NULL "
        "AND user_id IS NULL) "
        "OR (role = 'operator' AND asset_id IS NULL AND user_id IS NULL) "
        "OR (role IN ('viewer', 'analyst', 'responder', 'admin') "
        "AND asset_id IS NULL AND user_id IS NOT NULL AND expires_at IS NOT NULL)",
    )

    op.create_table(
        "feedback",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("subject_type", sa.String(16), nullable=False),
        sa.Column("subject_id", sa.Uuid(), nullable=False),
        sa.Column("verdict", sa.String(16), nullable=False),
        sa.Column("note", sa.String(1024), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=False),
        sa.Column("created_at", Timestamp, nullable=False),
    )
    op.create_index(
        "ix_feedback_subject", "feedback", ["subject_type", "subject_id", "created_at"]
    )
    op.create_table(
        "drift_reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("result", JSONB(), nullable=False),
    )
    op.create_index("ix_drift_reports_created_at", "drift_reports", ["created_at"])
    op.create_table(
        "training_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("requested_by", sa.String(64), nullable=False),
        sa.Column("reason", sa.String(256), nullable=False),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("finished_at", Timestamp),
        sa.Column("provenance", JSONB(), nullable=False),
        sa.Column("results", JSONB(), nullable=False),
        sa.Column("error", sa.String(512), nullable=False),
    )
    op.create_index("ix_training_runs_created_at", "training_runs", ["created_at"])
    op.create_table(
        "model_promotions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("family", sa.String(16), nullable=False),
        sa.Column("name", sa.String(32), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("previous_version", sa.String(32)),
        sa.Column("manifest_hash", sa.String(64), nullable=False),
        sa.Column("actor", sa.Uuid(), nullable=False),
        sa.Column("reason", sa.String(512), nullable=False),
        sa.Column("created_at", Timestamp, nullable=False),
    )
    op.create_index(
        "ix_model_promotions_created_at", "model_promotions", ["created_at"]
    )
    op.create_table(
        "recovery_workflows",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("service", sa.String(32), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("problem", sa.String(512), nullable=False),
        sa.Column("steps", JSONB(), nullable=False),
        sa.Column("history", JSONB(), nullable=False),
        sa.Column("detected_at", Timestamp, nullable=False),
        sa.Column("resolved_at", Timestamp),
    )
    op.create_index(
        "uq_recovery_workflows_open",
        "recovery_workflows",
        ["service"],
        unique=True,
        postgresql_where=sa.text("resolved_at IS NULL"),
    )
    op.create_table(
        "incident_reports",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("incident_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("simulated", sa.Boolean(), nullable=False),
        sa.Column("created_at", Timestamp, nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("content", JSONB(), nullable=False),
        sa.Column("markdown", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
    )
    op.create_index(
        "ix_incident_reports_incident", "incident_reports", ["incident_id"]
    )


def downgrade() -> None:
    for table in (
        "incident_reports",
        "recovery_workflows",
        "model_promotions",
        "training_runs",
        "drift_reports",
        "feedback",
    ):
        op.drop_table(table)
    # User sessions cannot exist without their accounts.
    op.execute("DELETE FROM credentials WHERE user_id IS NOT NULL")
    op.drop_constraint(_CHECK, "credentials", type_="check")
    op.create_check_constraint(
        _CHECK,
        "credentials",
        "(role IN ('agent', 'application') AND asset_id IS NOT NULL) "
        "OR (role = 'operator' AND asset_id IS NULL)",
    )
    op.drop_index("ix_credentials_user", table_name="credentials")
    op.drop_column("credentials", "expires_at")
    op.drop_column("credentials", "user_id")
    op.drop_table("users")
