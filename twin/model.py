"""The twin's state. It is immutable and can be saved as JSON for replay."""

import hashlib
from datetime import datetime
from typing import Literal, Self

from pydantic import AwareDatetime, Field, model_validator

from prediction.attack_graph import Estimate, State
from prediction.infrastructure import INTERNET, Endpoint, Infrastructure, Level
from prediction.paths import Start
from shared.events import AssetId, Contract, LongText, Score


class Connection(Contract):
    source: AssetId  # An asset ID or "internet".
    target: AssetId
    endpoint: Endpoint

    @property
    def key(self) -> tuple[str, str, str]:
        return self.source, self.target, self.endpoint


class AssetTelemetry(Contract):
    asset_id: AssetId
    # Whether the agent sent a heartbeat recently. Detection depends on this.
    monitored: bool
    last_seen: AwareDatetime | None
    active_alerts: int = Field(ge=0)


class StartPoint(Contract):
    """Where an attacker might already be."""

    asset: AssetId  # An asset ID or "internet".
    level: Level | None
    likelihood: Score
    low: Score
    high: Score
    confidence: Score
    reason: LongText

    @model_validator(mode="after")
    def check_start(self) -> Self:
        if (self.asset == INTERNET) != (self.level is None):
            raise ValueError("only the internet has no access level")
        if not self.low <= self.likelihood <= self.high:
            raise ValueError("likelihood must be within its range")
        return self

    @classmethod
    def build(cls, start: Start) -> Self:
        return cls(
            asset=start.state.asset,
            level=start.state.level,
            likelihood=start.estimate.value,
            low=start.estimate.low,
            high=start.estimate.high,
            confidence=start.quality,
            reason=start.reason,
        )

    def to_start(self) -> Start:
        return Start(
            state=State(self.asset, self.level),
            estimate=Estimate(self.likelihood, self.low, self.high),
            quality=self.confidence,
            reason=self.reason,
        )


class TwinModel(Contract):
    schema_version: Literal["1"] = "1"
    synced_at: AwareDatetime
    infrastructure: Infrastructure
    # Connections seen between listed assets. Sorted, so saved hashes stay the same.
    observed: tuple[Connection, ...]
    telemetry: tuple[AssetTelemetry, ...]
    starts: tuple[StartPoint, ...]
    warnings: tuple[str, ...]

    @property
    def asset_ids(self) -> set[str]:
        return {asset.id for asset in self.infrastructure.assets}

    def monitored_assets(self) -> frozenset[str]:
        return frozenset(item.asset_id for item in self.telemetry if item.monitored)

    def undeclared_connections(self) -> tuple[Connection, ...]:
        """Return connections that were seen but are missing from the metadata."""
        allowed = {
            (rule.source, rule.target, endpoint)
            for rule in self.infrastructure.reachability
            for endpoint in rule.endpoints
        }
        return tuple(
            connection
            for connection in self.observed
            if connection.key not in allowed
            and (connection.source, connection.target, "any") not in allowed
        )

    def age_seconds(self, now: datetime) -> float:
        return max(0.0, (now - self.synced_at).total_seconds())


def content_hash(content: Contract) -> str:
    """Hash validated content, so database JSON formatting cannot change the result."""
    return hashlib.sha256(content.model_dump_json().encode()).hexdigest()
