from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Sequence,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.database import Base

Timestamp = DateTime(timezone=True)

# Literal SQL, so PostgreSQL can always match queries to the partial index.
UNANALYZED = text("analyzed_at IS NULL AND source = 'agent'")
# The graph waits until detection has finished with an agent event. This keeps the two
# services from locking the same rows, and means evidence is ready before its alert.
UNGRAPHED = text(
    "graphed_at IS NULL AND ((source = 'agent' AND analyzed_at IS NOT NULL "
    "AND kind IN ('process', 'network', 'file', 'authentication', 'heartbeat')) "
    "OR (source = 'detection' AND kind = 'detection') "
    "OR (source = 'deception' AND kind = 'deception'))"
)

# Every graph write gets a higher revision, so mirrors can ask for only new changes.
GRAPH_REVISION = Sequence("graph_revision", metadata=Base.metadata)


class Role(StrEnum):
    AGENT = "agent"
    APPLICATION = "application"
    OPERATOR = "operator"  # API tokens for scripts.
    # User accounts, from least to most access.
    VIEWER = "viewer"
    ANALYST = "analyst"
    RESPONDER = "responder"
    ADMIN = "admin"


USER_ROLES = (Role.VIEWER, Role.ANALYST, Role.RESPONDER, Role.ADMIN)


class Credential(Base):
    """API token, stored only as a SHA-256 hash.

    Agent and application tokens each belong to one asset.
    """

    __tablename__ = "credentials"
    __table_args__ = (
        CheckConstraint(
            "(role IN ('agent', 'application') AND asset_id IS NOT NULL "
            "AND user_id IS NULL) "
            "OR (role = 'operator' AND asset_id IS NULL AND user_id IS NULL) "
            "OR (role IN ('viewer', 'analyst', 'responder', 'admin') "
            "AND asset_id IS NULL AND user_id IS NOT NULL AND expires_at IS NOT NULL)",
            name="ck_credentials_role_asset",
        ),
        Index(
            "uq_credentials_active_asset",
            "asset_id",
            unique=True,
            postgresql_where=text("revoked_at IS NULL"),
        ),
        Index("ix_credentials_user", "user_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    role: Mapped[str] = mapped_column(String(16))
    asset_id: Mapped[str | None] = mapped_column(String(128))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    revoked_at: Mapped[datetime | None] = mapped_column(Timestamp)
    # Set only for user sessions.
    user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime | None] = mapped_column(Timestamp)

    @property
    def actor_id(self) -> UUID:
        """Identify the person, so that two sessions never count as two people."""
        return self.user_id or self.id


class EventRecord(Base):
    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_asset_time", "asset_id", "event_time"),
        Index("ix_events_kind_time", "kind", "event_time"),
        Index("ix_events_received_at", "received_at"),
        Index(
            "ix_events_unanalyzed",
            "received_at",
            "event_time",
            postgresql_where=UNANALYZED,
        ),
        Index(
            "ix_events_ungraphed",
            "received_at",
            "event_time",
            postgresql_where=UNGRAPHED,
        ),
    )

    # Including the asset stops one agent from blocking another agent's event IDs.
    asset_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    # Queue entry that created the row; tells a retried entry from a duplicate event.
    ingest_id: Mapped[str] = mapped_column(String(48))
    schema_version: Mapped[str] = mapped_column(String(16))
    correlation_id: Mapped[UUID | None] = mapped_column(Uuid)
    source: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    event_time: Mapped[datetime] = mapped_column(Timestamp)
    occurred_at: Mapped[datetime] = mapped_column(Timestamp)
    received_at: Mapped[datetime] = mapped_column(Timestamp)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB)
    # Set by detection in the same transaction that saves any alerts.
    analyzed_at: Mapped[datetime | None] = mapped_column(Timestamp)
    # Set by the graph service in the same transaction as its graph changes.
    graphed_at: Mapped[datetime | None] = mapped_column(Timestamp)


class FeatureWindowRecord(Base):
    """One minute of activity on one asset, used for baselines and model training."""

    __tablename__ = "feature_windows"
    __table_args__ = (Index("ix_feature_windows_created_at", "created_at"),)

    asset_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(Timestamp, primary_key=True)
    feature_version: Mapped[str] = mapped_column(String(16))
    features: Mapped[dict[str, float]] = mapped_column(JSONB)
    risk_score: Mapped[float] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())


class DeadLetter(Base):
    """A queue entry that could not be processed, kept as text for replay."""

    __tablename__ = "dead_letters"
    __table_args__ = (Index("ix_dead_letters_failed_at", "failed_at"),)

    ingest_id: Mapped[str] = mapped_column(String(48), primary_key=True)
    reason: Mapped[str] = mapped_column(String(128))
    event: Mapped[str] = mapped_column(Text)
    received_at: Mapped[str] = mapped_column(Text)
    failed_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    replayed_at: Mapped[datetime | None] = mapped_column(Timestamp)


class GraphNodeRecord(Base):
    __tablename__ = "graph_nodes"
    __table_args__ = (
        Index("ix_graph_nodes_last_seen", "last_seen"),
        Index("ix_graph_nodes_revision", "revision"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    key: Mapped[str] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(16))
    label: Mapped[str] = mapped_column(Text)
    asset_id: Mapped[str | None] = mapped_column(String(128))
    first_seen: Mapped[datetime] = mapped_column(Timestamp)
    last_seen: Mapped[datetime] = mapped_column(Timestamp)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB)
    revision: Mapped[int] = mapped_column(BigInteger)


class GraphEdgeRecord(Base):
    """One relationship during one time bucket."""

    __tablename__ = "graph_edges"
    __table_args__ = (
        Index("ix_graph_edges_last_seen", "last_seen"),
        Index("ix_graph_edges_revision", "revision"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    target_id: Mapped[UUID] = mapped_column(Uuid)
    relation: Mapped[str] = mapped_column(String(32))
    qualifier: Mapped[str] = mapped_column(String(64))
    bucket: Mapped[datetime] = mapped_column(Timestamp)
    first_seen: Mapped[datetime] = mapped_column(Timestamp)
    last_seen: Mapped[datetime] = mapped_column(Timestamp)
    count: Mapped[int] = mapped_column(BigInteger)
    event_ids: Mapped[list[str]] = mapped_column(JSONB)
    revision: Mapped[int] = mapped_column(BigInteger)


class IncidentRecord(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_last_seen", "last_seen", "id"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16))
    risk_score: Mapped[float] = mapped_column(Float)
    factors: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    alert_count: Mapped[int]
    asset_ids: Mapped[list[str]] = mapped_column(JSONB)
    technique_ids: Mapped[list[str]] = mapped_column(JSONB)
    first_seen: Mapped[datetime] = mapped_column(Timestamp)
    last_seen: Mapped[datetime] = mapped_column(Timestamp)
    # Set when a later alert connects this incident to another one.
    merged_into: Mapped[UUID | None] = mapped_column(Uuid)
    updated_at: Mapped[datetime] = mapped_column(Timestamp)


class IncidentAlertRecord(Base):
    """An alert in an incident, with the facts needed to correlate it again."""

    __tablename__ = "incident_alerts"
    __table_args__ = (
        Index("ix_incident_alerts_incident", "incident_id", "event_time"),
        Index("ix_incident_alerts_time", "event_time"),
    )

    alert_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    incident_id: Mapped[UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE")
    )
    node_id: Mapped[UUID] = mapped_column(Uuid)
    asset_id: Mapped[str] = mapped_column(String(128))
    event_time: Mapped[datetime] = mapped_column(Timestamp)
    detector: Mapped[str] = mapped_column(String(256))
    title: Mapped[str] = mapped_column(String(256))
    risk_score: Mapped[float] = mapped_column(Float)
    technique_ids: Mapped[list[str]] = mapped_column(JSONB)
    # Maps each entity's node ID to its kind. Context-only entities are left out.
    entities: Mapped[dict[str, str]] = mapped_column(JSONB)
    correlation_id: Mapped[UUID | None] = mapped_column(Uuid)
    linked_to: Mapped[UUID | None] = mapped_column(Uuid)
    link_score: Mapped[float | None] = mapped_column(Float)
    reasons: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)


class TwinSnapshotRecord(Base):
    """A saved digital twin state. It is never changed after it is created."""

    __tablename__ = "twin_snapshots"
    __table_args__ = (Index("ix_twin_snapshots_created_at", "created_at", "id"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    created_by: Mapped[UUID] = mapped_column(Uuid)  # Credential ID.
    label: Mapped[str] = mapped_column(String(256))
    content_hash: Mapped[str] = mapped_column(String(64))
    model: Mapped[dict[str, Any]] = mapped_column(JSONB)


class TwinSimulationRecord(Base):
    """A saved simulation, with everything needed to run it again."""

    __tablename__ = "twin_simulations"
    __table_args__ = (
        Index("ix_twin_simulations_created_at", "created_at", "id"),
        Index("ix_twin_simulations_snapshot", "snapshot_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    snapshot_id: Mapped[UUID] = mapped_column(
        ForeignKey("twin_snapshots.id", ondelete="CASCADE")
    )
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    created_by: Mapped[UUID] = mapped_column(Uuid)  # Credential ID.
    engine_version: Mapped[str] = mapped_column(String(32))
    request: Mapped[dict[str, Any]] = mapped_column(JSONB)
    result: Mapped[dict[str, Any]] = mapped_column(JSONB)
    result_hash: Mapped[str] = mapped_column(String(64))


class DecoyRecord(Base):
    """A synthetic decoy. Its account name and file content are never real."""

    __tablename__ = "decoys"
    __table_args__ = (
        Index("ix_decoys_status", "status"),
        # Each type of service has one port, so only one can be open at a time.
        Index(
            "uq_decoys_open_service",
            "template",
            unique=True,
            postgresql_where=text(
                "kind = 'service' AND status IN ('approved', 'active', 'retiring')"
            ),
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    template: Mapped[str] = mapped_column(String(32))
    asset_id: Mapped[str] = mapped_column(String(128))
    placement: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(32))
    status_detail: Mapped[str] = mapped_column(String(512))
    risk_score: Mapped[float] = mapped_column(Float)
    reasons: Mapped[list[str]] = mapped_column(JSONB)
    ttl_hours: Mapped[int]
    username: Mapped[str | None] = mapped_column(String(64), unique=True)
    filename: Mapped[str | None] = mapped_column(String(128), unique=True)
    content: Mapped[str | None] = mapped_column(Text)
    content_hash: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    updated_at: Mapped[datetime] = mapped_column(Timestamp)
    expires_at: Mapped[datetime | None] = mapped_column(Timestamp)
    deployed_at: Mapped[datetime | None] = mapped_column(Timestamp)
    closed_at: Mapped[datetime | None] = mapped_column(Timestamp)


class DecoyHistoryRecord(Base):
    """Who changed a decoy's status, when and why."""

    __tablename__ = "decoy_history"
    __table_args__ = (Index("ix_decoy_history_decoy", "decoy_id", "time"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    decoy_id: Mapped[str] = mapped_column(ForeignKey("decoys.id", ondelete="CASCADE"))
    time: Mapped[datetime] = mapped_column(Timestamp)
    status: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(64))  # A credential ID or "system".
    detail: Mapped[str] = mapped_column(String(512))


class ResponseActionRecord(Base):
    __tablename__ = "response_actions"
    __table_args__ = (
        Index("ix_response_actions_status", "status"),
        Index("ix_response_actions_created_at", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(128))
    action: Mapped[str] = mapped_column(String(32))
    target: Mapped[dict[str, Any]] = mapped_column(JSONB)
    duration_seconds: Mapped[int]
    mode: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(32))
    detail: Mapped[str] = mapped_column(String(512))
    source: Mapped[str] = mapped_column(String(16))  # "engine" or "operator".
    proposed_by: Mapped[str] = mapped_column(String(64))
    risk_score: Mapped[float] = mapped_column(Float)
    selection_score: Mapped[float] = mapped_column(Float)
    reasons: Mapped[list[str]] = mapped_column(JSONB)
    alert_id: Mapped[UUID | None] = mapped_column(Uuid)
    incident_id: Mapped[UUID | None] = mapped_column(Uuid)
    policy: Mapped[dict[str, Any]] = mapped_column(JSONB)  # The latest decision.
    required_approvals: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    updated_at: Mapped[datetime] = mapped_column(Timestamp)
    approved_at: Mapped[datetime | None] = mapped_column(Timestamp)
    command_valid_until: Mapped[datetime | None] = mapped_column(Timestamp)
    expires_at: Mapped[datetime | None] = mapped_column(Timestamp)
    closed_at: Mapped[datetime | None] = mapped_column(Timestamp)


class ResponseApprovalRecord(Base):
    """A signed approval of one exact action. The signing key is not in the database."""

    __tablename__ = "response_approvals"
    __table_args__ = (
        UniqueConstraint(
            "action_id", "credential_id", name="uq_response_approvals_credential"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    action_id: Mapped[UUID] = mapped_column(ForeignKey("response_actions.id"))
    credential_id: Mapped[UUID] = mapped_column(Uuid)
    record: Mapped[str] = mapped_column(Text)  # The exact text that was signed.
    signature: Mapped[str] = mapped_column(String(64))


class ResponseEnforcerRecord(Base):
    """The last authenticated report from each device's enforcer."""

    __tablename__ = "response_enforcers"

    asset_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    last_seen: Mapped[datetime] = mapped_column(Timestamp)
    mode: Mapped[str] = mapped_column(String(16))
    boot_id: Mapped[UUID] = mapped_column(Uuid)
    ready: Mapped[bool]
    detail: Mapped[str] = mapped_column(String(512))


class ResponseControlRecord(Base):
    """The emergency stop. Each stop raises the epoch, which cancels all approvals."""

    __tablename__ = "response_control"
    __table_args__ = (CheckConstraint("id = 1", name="ck_response_control_single"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    emergency_stop: Mapped[bool]
    epoch: Mapped[int] = mapped_column(BigInteger)
    changed_at: Mapped[datetime] = mapped_column(Timestamp)
    changed_by: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(512))


class ResponseAuditRecord(Base):
    """One link in the signed audit chain. Records can only be added."""

    __tablename__ = "response_audit"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    # The exact text that was signed, because JSONB could reformat it.
    record: Mapped[str] = mapped_column(Text)
    hash: Mapped[str] = mapped_column(String(64))


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('viewer', 'analyst', 'responder', 'admin')", name="ck_users_role"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16))
    disabled: Mapped[bool] = mapped_column(default=False)
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None] = mapped_column(Timestamp)
    created_at: Mapped[datetime] = mapped_column(Timestamp)


class FeedbackRecord(Base):
    """One verdict. Each person's latest verdict on a subject replaces earlier ones."""

    __tablename__ = "feedback"
    __table_args__ = (
        Index("ix_feedback_subject", "subject_type", "subject_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    subject_type: Mapped[str] = mapped_column(String(16))  # "alert" or "incident".
    subject_id: Mapped[UUID] = mapped_column(Uuid)
    verdict: Mapped[str] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(String(1024))
    actor: Mapped[UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(Timestamp)


class DriftReportRecord(Base):
    __tablename__ = "drift_reports"
    __table_args__ = (Index("ix_drift_reports_created_at", "created_at"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    status: Mapped[str] = mapped_column(String(16))
    result: Mapped[dict[str, Any]] = mapped_column(JSONB)


class TrainingRunRecord(Base):
    """A retraining run, where its data came from, and the inactive models it made."""

    __tablename__ = "training_runs"
    __table_args__ = (Index("ix_training_runs_created_at", "created_at"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    status: Mapped[str] = mapped_column(String(16))
    requested_by: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    finished_at: Mapped[datetime | None] = mapped_column(Timestamp)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB)
    results: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    error: Mapped[str] = mapped_column(String(512))


class ModelPromotionRecord(Base):
    """Who approved a model version, and which version it replaced."""

    __tablename__ = "model_promotions"
    __table_args__ = (Index("ix_model_promotions_created_at", "created_at"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    family: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(32))
    previous_version: Mapped[str | None] = mapped_column(String(32))
    manifest_hash: Mapped[str] = mapped_column(String(64))
    actor: Mapped[UUID] = mapped_column(Uuid)
    reason: Mapped[str] = mapped_column(String(512))
    created_at: Mapped[datetime] = mapped_column(Timestamp)


class RecoveryWorkflowRecord(Base):
    __tablename__ = "recovery_workflows"
    __table_args__ = (
        Index(
            "uq_recovery_workflows_open",
            "service",
            unique=True,
            postgresql_where=text("resolved_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    service: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    problem: Mapped[str] = mapped_column(String(512))
    steps: Mapped[list[str]] = mapped_column(JSONB)
    history: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    detected_at: Mapped[datetime] = mapped_column(Timestamp)
    resolved_at: Mapped[datetime | None] = mapped_column(Timestamp)


class IncidentReportRecord(Base):
    __tablename__ = "incident_reports"
    __table_args__ = (Index("ix_incident_reports_incident", "incident_id"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(Uuid)
    title: Mapped[str] = mapped_column(String(256))
    severity: Mapped[str] = mapped_column(String(16))
    simulated: Mapped[bool]
    created_at: Mapped[datetime] = mapped_column(Timestamp)
    created_by: Mapped[str] = mapped_column(String(64))
    content: Mapped[dict[str, Any]] = mapped_column(JSONB)
    markdown: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
