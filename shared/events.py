"""Versioned event contracts exchanged between modules.

All string fields may hold attacker-controlled data. Treat them as data only:
never execute, evaluate, or interpolate them into commands.
"""

from enum import StrEnum
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    model_validator,
)

AssetId = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=256)]
LongText = Annotated[str, StringConstraints(max_length=8192)]
PathText = Annotated[str, StringConstraints(min_length=1, max_length=4096)]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
# MITRE ATT&CK (T...) or MITRE ATLAS (AML.T...) technique.
TechniqueId = Annotated[
    str, StringConstraints(pattern=r"^(AML\.)?T\d{4}(\.\d{3})?$")
]
Port = Annotated[int, Field(ge=0, le=65535)]
Pid = Annotated[int, Field(ge=0)]
Score = Annotated[float, Field(ge=0, le=1)]
EventIds = Annotated[tuple[UUID, ...], Field(max_length=256)]
TechniqueIds = Annotated[tuple[TechniqueId, ...], Field(max_length=64)]


class EventSource(StrEnum):
    AGENT = "agent"
    BACKEND = "backend"
    DETECTION = "detection"
    INTELLIGENCE = "intelligence"
    PREDICTION = "prediction"
    TWIN = "twin"
    DECEPTION = "deception"
    RESPONSE = "response"
    LEARNING = "learning"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatCategory(StrEnum):
    ANOMALY = "anomaly"
    RECONNAISSANCE = "reconnaissance"
    BRUTE_FORCE = "brute_force"
    DOS = "dos"
    EXPLOIT = "exploit"
    MALWARE = "malware"
    PERSISTENCE = "persistence"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    PROMPT_INJECTION = "prompt_injection"
    UNAUTHORIZED_AI_ACTION = "unauthorized_ai_action"
    MALICIOUS_AUTOMATION = "malicious_automation"
    DATA_LEAKAGE = "data_leakage"
    PHISHING = "phishing"
    MALICIOUS_CODE = "malicious_code"
    CREDENTIAL_THEFT = "credential_theft"


class ExecutionMode(StrEnum):
    DRY_RUN = "dry_run"
    ENFORCE = "enforce"


class ResponseAction(StrEnum):
    ALERT = "alert"
    BLOCK_ADDRESS = "block_address"
    ISOLATE_HOST = "isolate_host"
    SUSPEND_PROCESS = "suspend_process"
    RESTRICT_SESSION = "restrict_session"

    @property
    def disruptive(self) -> bool:
        # New actions count as disruptive unless explicitly exempted here.
        return self is not ResponseAction.ALERT


class ResponseStatus(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    SIMULATED = "simulated"
    EXECUTED = "executed"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        hide_input_in_errors=True,
        allow_inf_nan=False,  # JSON cannot represent them.
    )


class ProcessPayload(Contract):
    kind: Literal["process"] = "process"
    action: Literal["started", "stopped"]
    pid: Pid
    parent_pid: Pid | None = None
    executable: PathText
    command_line: LongText | None = None
    username: ShortText | None = None
    sha256: Sha256 | None = None
    # With the PID, these identify one exact process, even if the PID is reused.
    start_ticks: int | None = Field(default=None, ge=0)
    boot_id: UUID | None = None


class NetworkPayload(Contract):
    kind: Literal["network"] = "network"
    direction: Literal["inbound", "outbound"]
    protocol: Literal["tcp", "udp", "icmp"]
    source_ip: IPvAnyAddress
    source_port: Port | None = None
    destination_ip: IPvAnyAddress
    destination_port: Port | None = None
    pid: Pid | None = None
    # None means not measured.
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_received: int | None = Field(default=None, ge=0)


class FilePayload(Contract):
    kind: Literal["file"] = "file"
    action: Literal["created", "modified", "deleted", "renamed"]
    path: PathText
    previous_path: PathText | None = None
    pid: Pid | None = None
    sha256: Sha256 | None = None
    mode: int | None = Field(default=None, ge=0)
    uid: int | None = Field(default=None, ge=0)
    gid: int | None = Field(default=None, ge=0)
    size_bytes: int | None = Field(default=None, ge=0)


class AuthenticationPayload(Contract):
    kind: Literal["authentication"] = "authentication"
    outcome: Literal["success", "failure"]
    username: ShortText
    method: ShortText
    source_ip: IPvAnyAddress | None = None


class ProcessUsage(Contract):
    pid: Pid
    name: ShortText
    # 100 is one full CPU core, so multithreaded processes can exceed it.
    cpu_percent: float = Field(ge=0)
    memory_bytes: int = Field(ge=0)


class ResourcePayload(Contract):
    kind: Literal["resource"] = "resource"
    cpu_percent: float = Field(ge=0, le=100)
    memory_percent: float = Field(ge=0, le=100)
    memory_used_bytes: int = Field(ge=0)
    memory_total_bytes: int = Field(ge=0)
    load_1m: float = Field(ge=0)
    process_count: int = Field(ge=0)
    top_processes: Annotated[tuple[ProcessUsage, ...], Field(max_length=10)] = ()


class SystemLogPayload(Contract):
    kind: Literal["system_log"] = "system_log"
    identifier: ShortText
    unit: ShortText | None = None
    priority: int = Field(ge=0, le=7)
    message_id: ShortText | None = None
    # None means the source withheld the text for privacy.
    message: LongText | None = None


class HeartbeatPayload(Contract):
    kind: Literal["heartbeat"] = "heartbeat"
    agent_version: ShortText
    hostname: ShortText
    operating_system: ShortText
    kernel: ShortText
    architecture: ShortText
    boot_id: UUID
    uptime_seconds: int = Field(ge=0)
    buffered_events: int = Field(ge=0)
    dropped_events: int = Field(ge=0)


class RiskFactor(Contract):
    """One reason for a risk score. Contributions add up to about the total score."""

    name: ShortText
    contribution: float = Field(ge=0, le=100)
    detail: LongText


class AuthorshipEstimate(Contract):
    """Whether AI may have written the text. This is never evidence of harm."""

    status: Literal[
        "not_requested",
        "unavailable",
        "insufficient_text",
        "inconclusive",
        "likely_ai",
        "likely_human",
    ]
    # Raw model score, not a probability. None if no estimate was made.
    score: Score | None = None
    # Target rate for the true answer being among the possible answers. It holds only
    # for text similar to the evaluation data.
    coverage_target: Score | None = None


class AIScores(Contract):
    """Three independent scores. None of them is used to calculate another."""

    # Strength of evidence of harmful intent. 0 means none was found, not "safe".
    maliciousness: Score
    # How automated the activity looks; None if there is too little. This alone is not
    # evidence of harm.
    automation_likelihood: Score | None = None
    authorship: AuthorshipEstimate


class DetectionPayload(Contract):
    kind: Literal["detection"] = "detection"
    detector: ShortText
    detector_version: ShortText
    method: Literal["conventional", "ai"]
    title: ShortText
    description: LongText
    category: ThreatCategory
    # Strength of the evidence. This is not a calibrated probability.
    confidence: Score
    # 100 x category or rule impact x confidence. Severity comes from this score.
    risk_score: float = Field(ge=0, le=100)
    explanations: Annotated[tuple[RiskFactor, ...], Field(min_length=1, max_length=20)]
    ai_scores: AIScores | None = None
    evidence_event_ids: EventIds = ()
    technique_ids: TechniqueIds = ()


class PredictionFactor(Contract):
    name: ShortText
    # How this changed the prediction. "context" explains it without changing it.
    effect: Literal["raises", "lowers", "context"]
    detail: LongText


class PredictionPayload(Contract):
    """An estimate of what could happen. It must never trigger a response by itself."""

    kind: Literal["prediction"] = "prediction"
    target: Literal["next_stage", "asset_risk"]
    model: ShortText
    model_version: ShortText
    title: ShortText
    predicted_stage: ShortText | None = None
    predicted_technique_ids: TechniqueIds = ()
    # Model estimate and its range. Not checked against real outcomes unless stated.
    probability: Score
    probability_low: Score
    probability_high: Score
    # How much supporting data there is. This is not accuracy.
    confidence: Score
    # None if the estimate has no time limit.
    horizon_seconds: int | None = Field(default=None, gt=0)
    explanations: Annotated[
        tuple[PredictionFactor, ...], Field(min_length=1, max_length=20)
    ]
    evidence_event_ids: EventIds = ()

    @model_validator(mode="after")
    def check_range(self) -> Self:
        if not self.probability_low <= self.probability <= self.probability_high:
            raise ValueError("probability must be within its range")
        return self


class DecoyInteraction(StrEnum):
    CONTACT = "contact"
    LOGIN_ATTEMPT = "login_attempt"
    # Someone tried a decoy account's unique username.
    CREDENTIAL_USED = "credential_used"
    FILE_OPENED = "file_opened"
    FILE_CHANGED = "file_changed"
    FILE_REMOVED = "file_removed"


class DeceptionPayload(Contract):
    """Someone used a decoy. Submitted passwords, commands and data are never included."""

    kind: Literal["deception"] = "deception"
    decoy_id: AssetId
    decoy_kind: Literal["service", "file"]
    template: ShortText
    # Where this decoy was placed. The event's asset_id is where it was used.
    placed_on: AssetId
    interaction: DecoyInteraction
    # The decoy service that was contacted, if any.
    service: ShortText | None = None
    source_ip: IPvAnyAddress | None = None


class ResponsePayload(Contract):
    """A record of a response, for display and history only.

    It never authorizes anything. Devices accept only signed commands from the
    response service, which checks its own signed approvals first.
    """

    kind: Literal["response"] = "response"
    action_id: UUID = Field(default_factory=uuid4)
    action: ResponseAction
    target: PathText
    reason: LongText
    mode: ExecutionMode = ExecutionMode.DRY_RUN
    status: ResponseStatus = ResponseStatus.PROPOSED
    approval_id: UUID | None = None

    @model_validator(mode="after")
    def check_safety(self) -> Self:
        if self.status is ResponseStatus.EXECUTED and self.mode is not ExecutionMode.ENFORCE:
            raise ValueError("executed status requires enforce mode")
        if self.status is ResponseStatus.SIMULATED and self.mode is not ExecutionMode.DRY_RUN:
            raise ValueError("simulated status requires dry_run mode")
        if (
            self.mode is ExecutionMode.ENFORCE
            and self.action.disruptive
            and self.status
            in {ResponseStatus.APPROVED, ResponseStatus.EXECUTED, ResponseStatus.FAILED}
            and self.approval_id is None
        ):
            raise ValueError("disruptive enforcement requires approval_id")
        return self


EventPayload = Annotated[
    ProcessPayload
    | NetworkPayload
    | FilePayload
    | AuthenticationPayload
    | ResourcePayload
    | SystemLogPayload
    | HeartbeatPayload
    | DetectionPayload
    | PredictionPayload
    | DeceptionPayload
    | ResponsePayload,
    Field(discriminator="kind"),
]


class Event(Contract):
    """Envelope for all module events. It does not itself authorize asset_id."""

    schema_version: Literal["1.0"] = "1.0"
    event_id: UUID = Field(default_factory=uuid4)
    correlation_id: UUID | None = None
    asset_id: AssetId
    source: EventSource
    occurred_at: AwareDatetime
    severity: Severity = Severity.INFO
    payload: EventPayload


class NormalizedEvent(Contract):
    """A stored event, as published to downstream modules and live viewers."""

    event: Event
    # occurred_at, unless the device clock was too far ahead; then received_at.
    event_time: AwareDatetime
    received_at: AwareDatetime


MAX_BATCH_EVENTS = 500
MAX_BATCH_BYTES = 512 * 1024


class EventBatch(Contract):
    """Body of POST /api/v1/events. A 2xx response accepts the whole batch.

    Delivery is at least once, so receivers must deduplicate by event_id. They must
    also check that the authenticated caller owns asset_id and that it is authorized.
    """

    asset_id: AssetId
    events: Annotated[
        tuple[Event, ...], Field(min_length=1, max_length=MAX_BATCH_EVENTS)
    ]

    @model_validator(mode="after")
    def check_asset(self) -> Self:
        if any(event.asset_id != self.asset_id for event in self.events):
            raise ValueError("all events must belong to the batch asset_id")
        return self
