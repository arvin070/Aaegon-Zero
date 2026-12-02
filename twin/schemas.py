"""Simulation requests and results."""

from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from prediction.infrastructure import INTERNET, Criticality, Level
from prediction.schemas import Range
from shared.events import AssetId, Contract, Score, ShortText
from twin.actions import Action, Disruption
from twin.model import AssetTelemetry, Connection, StartPoint, TwinModel


class ScenarioStart(Contract):
    """A "what if" starting point. The attacker always has this access."""

    asset: AssetId  # An asset ID or "internet".
    level: Level | None = None

    @model_validator(mode="after")
    def check_level(self) -> Self:
        if (self.asset == INTERNET) != (self.level is None):
            raise ValueError('set level for every start except "internet"')
        return self


class Scenario(Contract):
    horizon_hours: int = Field(default=24, ge=1, le=168)
    runs: int = Field(default=1000, ge=200, le=5000)
    seed: int = Field(default=42, ge=0, le=2**31 - 1)
    # Replaces the twin's starting points. If empty, the twin's own are used.
    starts: Annotated[tuple[ScenarioStart, ...], Field(max_length=10)] = ()
    # What happens after an attacker is detected.
    response_delay_hours: float = Field(default=4, ge=0.1, le=72)
    response_effectiveness: Score = 0.8


class Strategy(Contract):
    name: ShortText
    actions: Annotated[tuple[Action, ...], Field(min_length=1, max_length=10)]


class GenerateOptions(Contract):
    """Search for useful defences automatically."""

    count: int = Field(default=5, ge=1, le=10)
    max_actions: int = Field(default=2, ge=1, le=3)
    max_disruption: float = Field(default=60, ge=0, le=100)


class SimulationRequest(Contract):
    # If not set, the twin's current state is saved as a new snapshot.
    snapshot_id: UUID | None = None
    scenario: Scenario = Scenario()
    strategies: Annotated[tuple[Strategy, ...], Field(max_length=10)] = ()
    generate: GenerateOptions | None = None
    # How much one point of disruption counts against one point of risk reduction.
    disruption_weight: float = Field(default=0.5, ge=0, le=2)

    @model_validator(mode="after")
    def check_names(self) -> Self:
        names = {strategy.name for strategy in self.strategies}
        if len(names) != len(self.strategies):
            raise ValueError("strategy names must be unique")
        return self


class AssetOutcome(Contract):
    asset_id: AssetId
    user_access: Score
    admin_access: Score


class Metrics(Contract):
    """Results by the end of the scenario, including any starting access."""

    # Expected impact from 0 to 100, including the combined effect of several assets.
    risk: Range
    expected_assets_reached: float
    # Chance of reaching at least one high or critical asset.
    key_asset_access: Score
    detection: Score
    decoy_contact: Score
    assets: tuple[AssetOutcome, ...]


class TimelinePoint(Contract):
    hour: float
    risk: float
    expected_assets_reached: float
    detection: Score


class ProgressEvent(Contract):
    hour: float
    type: Literal["start", "access", "detected", "decoy", "stopped"]
    asset_id: str | None
    level: Level | None
    detail: str


class StrategyResult(Contract):
    rank: int
    name: str
    generated: bool
    actions: tuple[Action, ...]
    # Risk that remains after the defences.
    residual_risk: Range
    # Points compared with no change. A negative value means more risk.
    risk_reduction: Range
    # Random error (one standard error) in the main risk_reduction value.
    simulation_error: float
    disruption: Disruption
    # Risk reduction - (disruption x disruption weight). No change scores 0.
    score: float
    # Whether the score is above 0, and risk falls at low, middle and high likelihoods
    # by more than random error.
    recommended: bool
    metrics: Metrics
    # Nothing is ever applied. A person must review and approve any real change.
    requires_approval: Literal[True] = True


class SimulationResult(Contract):
    engine_version: str
    baseline: Metrics
    timeline: tuple[TimelinePoint, ...]
    # One typical simulated run, not a forecast of what will happen.
    example_run: tuple[ProgressEvent, ...]
    # Recommended strategies first, then by score.
    strategies: tuple[StrategyResult, ...]
    # How many generated combinations were tried.
    combinations_tested: int
    # False if a limit stopped the search from trying every planned combination.
    complete: bool
    warnings: tuple[str, ...]


class SnapshotRequest(Contract):
    label: ShortText


class SnapshotView(Contract):
    id: UUID
    created_at: datetime
    label: str
    content_hash: str


class SnapshotDetail(SnapshotView):
    model: TwinModel


class SimulationView(Contract):
    id: UUID
    snapshot_id: UUID
    created_at: datetime
    request: SimulationRequest
    result: SimulationResult
    result_hash: str


class SimulationSummary(Contract):
    id: UUID
    snapshot_id: UUID
    created_at: datetime
    engine_version: str


class ReplayResult(Contract):
    simulation_id: UUID
    # Whether replaying it gave exactly the same result.
    matches: bool
    original_engine_version: str
    current_engine_version: str
    original_hash: str
    replay_hash: str
    result: SimulationResult


class TopologyNode(Contract):
    id: str
    kind: Literal["internet", "asset", "service", "identity"]
    label: str
    criticality: Criticality | None = None


class TopologyLink(Contract):
    source: str
    target: str
    kind: Literal[
        "hosts", "can_connect", "observed_connection", "signs_in", "has_access"
    ]
    detail: str = ""


class Topology(Contract):
    nodes: tuple[TopologyNode, ...]
    links: tuple[TopologyLink, ...]


class TwinState(Contract):
    synced_at: datetime
    sync_age_seconds: float
    # If true, new snapshots are refused until the twin syncs again.
    stale: bool
    metadata_version: str
    telemetry: tuple[AssetTelemetry, ...]
    starts: tuple[StartPoint, ...]
    # Connections that were seen but are missing from the metadata.
    undeclared_connections: tuple[Connection, ...]
    warnings: tuple[str, ...]
