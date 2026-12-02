import asyncio
import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

from redis.asyncio import Redis

from backend.database import Database
from backend.pipeline.publish import publish_events, save_events
from backend.pipeline.streams import pause
from detection.models.registry import ModelRegistry
from detection.risk import severity_for
from prediction.config import PredictionSettings
from prediction.engine import Snapshot, build_snapshot
from prediction.gnn import NAME as GNN_NAME
from prediction.gnn import TemporalGNN
from prediction.infrastructure import Infrastructure
from prediction.next_stage import LoadedGNN
from prediction.schemas import AssetRisk, IncidentPrediction
from prediction.store import Incident, load_incidents, observed_connections
from shared.events import Event, EventSource, NormalizedEvent, PredictionPayload

logger = logging.getLogger(__name__)

# Record only predictions worth an operator's attention. The API returns all of them.
MIN_STAGE_PROBABILITY = 0.3
MIN_ASSET_RISK = 40.0

_NAMESPACE = UUID("b1a5c2f4-5c57-4c0b-a0c4-2f6b8e1d7a35")


class PredictionService:
    def __init__(
        self,
        settings: PredictionSettings,
        infrastructure: Infrastructure,
        database: Database,
        redis: Redis,
    ) -> None:
        self._settings = settings
        self._infrastructure = infrastructure
        self._database = database
        self._redis = redis
        self._registry = ModelRegistry(settings.prediction_model_dir)
        self._gnn: LoadedGNN | None = None
        # None until the first predictions are ready. After a failure, the previous
        # predictions stay available; generated_at shows how old they are.
        self.snapshot: Snapshot | None = None

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await asyncio.to_thread(self._refresh_gnn)
                await self._update()
            except Exception:
                logger.exception("prediction_failed")
            await pause(stop, self._settings.prediction_interval_seconds)

    def _refresh_gnn(self) -> None:
        """Load a newly activated GNN; if that fails, keep the current one."""
        try:
            version = self._registry.active_version(GNN_NAME)
            if version is None or (self._gnn and self._gnn.version == version):
                return
            directory, manifest = self._registry.verify(GNN_NAME, version)
            self._gnn = LoadedGNN(version, TemporalGNN.load(directory, manifest))
            logger.info("gnn_loaded", extra={"version": version})
        except Exception:
            logger.exception("gnn_load_failed")

    async def _update(self) -> None:
        now = datetime.now(UTC)
        settings = self._settings
        async with self._database.sessions() as session:
            incidents = await load_incidents(
                session, now - timedelta(hours=settings.correlation_hours)
            )
            observed = await observed_connections(
                session, now - timedelta(days=settings.prediction_connection_days)
            )
        authorized = [incident for incident in incidents if self._allowed(incident)]
        snapshot = await asyncio.to_thread(
            build_snapshot,
            self._infrastructure,
            authorized,
            observed,
            self._gnn,
            settings.prediction_internet_threat,
            settings.prediction_horizon_hours,
            now,
        )
        self.snapshot = snapshot

        events = [
            event
            for prediction in snapshot.incidents.values()
            if (event := self._stage_event(prediction, now))
        ]
        events += [
            self._asset_event(risk, snapshot, now)
            for risk in snapshot.assets
            if risk.risk_score >= MIN_ASSET_RISK
        ]
        if events:
            async with self._database.sessions.begin() as session:
                saved = await save_events(session, events)
            await publish_events(self._redis, saved)

    def _allowed(self, incident: Incident) -> bool:
        # Stop using stored data as soon as an asset is no longer authorized.
        return bool(incident.alerts) and all(
            self._settings.is_authorized(alert.asset_id) for alert in incident.alerts
        )

    @staticmethod
    def _event(
        key: str,
        asset_id: str,
        risk: float,
        payload: PredictionPayload,
        now: datetime,
        correlation_id: UUID | None = None,
    ) -> NormalizedEvent:
        event = Event(
            event_id=uuid5(_NAMESPACE, f"{asset_id}:{key}"),
            correlation_id=correlation_id,
            asset_id=asset_id,
            source=EventSource.PREDICTION,
            occurred_at=now,
            severity=severity_for(risk),
            payload=payload,
        )
        return NormalizedEvent(event=event, event_time=now, received_at=now)

    def _stage_event(
        self, prediction: IncidentPrediction, now: datetime
    ) -> NormalizedEvent | None:
        top = prediction.next_stages[0]
        if top.probability.value < MIN_STAGE_PROBABILITY:
            return None
        payload = PredictionPayload(
            target="next_stage",
            model=prediction.model,
            model_version=prediction.model_version,
            title=f"Possible next stage: {top.stage.value}",
            predicted_stage=top.stage.value,
            probability=top.probability.value,
            probability_low=top.probability.low,
            probability_high=top.probability.high,
            confidence=prediction.confidence,
            horizon_seconds=prediction.horizon_hours * 3600,
            explanations=prediction.explanations,
            evidence_event_ids=prediction.evidence_event_ids,
        )
        # Record again only if the observed stages, prediction or model changes.
        key = (
            f"stage:{prediction.incident_id}:{len(prediction.observed_stages)}:"
            f"{prediction.last_stage_at.isoformat()}:{top.stage.name}:"
            f"{prediction.model_version}"
        )
        return self._event(
            key,
            prediction.asset_id,
            prediction.incident_risk * top.probability.value,
            payload,
            now,
            prediction.incident_id,
        )

    def _asset_event(
        self, risk: AssetRisk, snapshot: Snapshot, now: datetime
    ) -> NormalizedEvent:
        payload = PredictionPayload(
            target="asset_risk",
            model="attack-graph",
            model_version=snapshot.infrastructure.version,
            title=f"Asset at risk: {risk.name}"[:256],
            probability=risk.user_access.value,
            probability_low=risk.user_access.low,
            probability_high=risk.user_access.high,
            confidence=risk.confidence,
            explanations=risk.explanations,
        )
        # Record at most once a day for each severity and metadata version.
        key = (
            f"asset:{risk.severity.value}:{snapshot.infrastructure.version}:"
            f"{now.date().isoformat()}"
        )
        return self._event(key, risk.asset_id, risk.risk_score, payload, now)
