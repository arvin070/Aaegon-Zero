"""Builds the graph and correlates alerts. Run only one copy.

Each batch saves its graph changes and incidents, and marks its events as graphed, in
one transaction. After any failure, the in-memory graph is rebuilt from PostgreSQL.
"""

import asyncio
import logging
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select, tuple_, update

from backend.database import Database
from backend.models import UNGRAPHED, EventRecord
from backend.pipeline.records import from_record
from backend.pipeline.retention import delete_in_batches
from backend.pipeline.streams import pause
from intelligence.config import IntelligenceSettings
from intelligence.correlation import AlertFacts
from intelligence.extractor import Extractor, effective_time
from intelligence.graph import ThreatGraph
from intelligence.model import Delta, Node, NodeKind, Relation
from intelligence.resolver import AddressResolver, ProcessIndex, add_asset
from intelligence.risk import NodeRisk, propagate
from intelligence.store import (
    correlate,
    expired,
    load_events,
    load_graph,
    save_delta,
)
from shared.events import DetectionPayload, NormalizedEvent

logger = logging.getLogger(__name__)

BATCH_SIZE = 500
POLL_SECONDS = 1
RESTART_DELAY_SECONDS = 5
PRUNE_SECONDS = 300
RETENTION_SECONDS = 3600
RISK_CACHE_SECONDS = 30
MAX_ENTITIES = 100
_CORRELATED_KINDS = frozenset(
    {NodeKind.PROCESS, NodeKind.FILE, NodeKind.IP, NodeKind.USER}
)
_SKIPPED_ERRORS = (ValidationError, ValueError, OverflowError)


class GraphService:
    def __init__(self, settings: IntelligenceSettings, database: Database) -> None:
        self._settings = settings
        self._database = database
        self._window = timedelta(hours=settings.graph_window_hours)
        self.correlation_window = timedelta(hours=settings.correlation_hours)
        # None while loading, or while rebuilding after a failure.
        self.graph: ThreatGraph | None = None
        self._processes = ProcessIndex()
        self._extractor = self._new_extractor()
        self._risks: dict[UUID, NodeRisk] = {}
        self._risks_expire = 0.0

    @property
    def window_start(self) -> datetime:
        return datetime.now(UTC) - self._window

    def risks(self, graph: ThreatGraph) -> dict[UUID, NodeRisk]:
        if time.monotonic() >= self._risks_expire:
            self._risks = propagate(graph, datetime.now(UTC))
            self._risks_expire = time.monotonic() + RISK_CACHE_SECONDS
        return self._risks

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                graph = await self._load()
                self.graph = graph
                await self._process(graph, stop)
            except Exception:
                logger.exception("graph_failed")
                self.graph = None
                await pause(stop, RESTART_DELAY_SECONDS)

    def _new_extractor(self) -> Extractor:
        return Extractor(
            self._processes, AddressResolver(self._settings.shared_networks)
        )

    async def _load(self) -> ThreatGraph:
        async with self._database.sessions() as session:
            nodes, edges = await load_graph(
                session, self.window_start, self._settings.graph_max_edges
            )
        graph = ThreatGraph()
        graph.load(nodes, edges)
        self._processes = ProcessIndex()
        self._processes.load(nodes)
        self._extractor = self._new_extractor()
        self._risks_expire = 0.0
        logger.info(
            "graph_ready", extra={"nodes": graph.node_count, "edges": graph.edge_count}
        )
        return graph

    async def _process(self, graph: ThreatGraph, stop: asyncio.Event) -> None:
        next_prune = time.monotonic() + PRUNE_SECONDS
        next_retention = 0.0
        while not stop.is_set():
            processed = await self._process_batch(graph)
            if time.monotonic() >= next_prune:
                graph.prune(self.window_start, self._settings.graph_max_edges)
                self._processes.prune(self.window_start)
                self._risks_expire = 0.0
                next_prune = time.monotonic() + PRUNE_SECONDS
            # Runs between batches, so it never competes with them for row locks.
            if time.monotonic() >= next_retention:
                days = timedelta(days=self._settings.graph_retention_days)
                for statement in expired(datetime.now(UTC) - days):
                    await delete_in_batches(self._database, statement, stop)
                next_retention = time.monotonic() + RETENTION_SECONDS
            if processed < BATCH_SIZE:
                await pause(stop, POLL_SECONDS)

    async def _process_batch(self, graph: ThreatGraph) -> int:
        async with self._database.sessions.begin() as session:
            records = (
                await session.scalars(
                    select(EventRecord)
                    .where(UNGRAPHED)
                    .order_by(EventRecord.received_at, EventRecord.event_time)
                    .limit(BATCH_SIZE)
                )
            ).all()
            if not records:
                return 0

            events = self._parse(records)
            telemetry = [
                e for e in events if not isinstance(e.event.payload, DetectionPayload)
            ]
            delta = Delta()
            for event in telemetry:
                self._extractor.register(event)
            for event in telemetry:
                try:
                    self._extractor.extract(event, delta)
                except _SKIPPED_ERRORS as error:
                    self._log_skipped(event.event.event_id, error)

            alerts: list[tuple[NormalizedEvent, DetectionPayload]] = [
                (event, event.event.payload)
                for event in events
                if isinstance(event.event.payload, DetectionPayload)
            ]
            evidence = await load_events(
                session,
                {
                    (alert.event.asset_id, event_id)
                    for alert, payload in alerts
                    for event_id in payload.evidence_event_ids
                },
            )
            facts = [
                found
                for alert, payload in alerts
                if (found := self._add_alert(delta, alert, payload, evidence))
            ]
            await save_delta(session, delta)
            # Correlation needs this batch in memory. If the transaction then fails,
            # the graph is rebuilt from the database.
            graph.apply(delta)
            for alert_facts in sorted(facts, key=lambda item: item.time):
                await correlate(session, graph, alert_facts, self.correlation_window)

            keys = [(record.asset_id, record.event_id) for record in records]
            await session.execute(
                update(EventRecord)
                .where(tuple_(EventRecord.asset_id, EventRecord.event_id).in_(keys))
                .values(graphed_at=datetime.now(UTC)),
                execution_options={"synchronize_session": False},
            )
        if facts:
            self._risks_expire = 0.0
        return len(records)

    def _parse(self, records: Sequence[EventRecord]) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for record in records:
            try:
                events.append(from_record(record))
            except _SKIPPED_ERRORS as error:
                self._log_skipped(record.event_id, error)
        return events

    @staticmethod
    def _log_skipped(event_id: UUID, error: Exception) -> None:
        # Skip an unusable event so that it cannot block later ones.
        logger.warning(
            "event_skipped",
            extra={"event_id": str(event_id), "error_type": type(error).__name__},
        )

    def _add_alert(
        self,
        delta: Delta,
        alert: NormalizedEvent,
        payload: DetectionPayload,
        evidence: dict[tuple[str, UUID], NormalizedEvent],
    ) -> AlertFacts | None:
        event = alert.event
        alert_time = effective_time(alert)
        if alert_time is None:
            return None
        node = delta.add_node(
            NodeKind.ALERT,
            f"{event.asset_id}:{event.event_id}",
            payload.title,
            event.asset_id,
            alert_time,
            {
                "event_id": str(event.event_id),
                "detector": payload.detector,
                "category": payload.category.value,
                "severity": event.severity.value,
                "risk_score": payload.risk_score,
                "confidence": payload.confidence,
                "technique_ids": list(payload.technique_ids),
            },
        )
        asset = add_asset(delta, event.asset_id, alert_time)
        delta.add_edge(node, Relation.RAISED_ON, asset, alert_time, event.event_id)

        # Rule evidence directly caused the alert. Other detectors attach a sample of
        # activity, which is too broad to link alerts.
        direct = payload.detector.startswith("rule:")
        relation = Relation.INVOLVES if direct else Relation.HAS_CONTEXT
        entities: dict[UUID, NodeKind] = {}
        for found in self._evidence_entities(event.asset_id, payload, evidence):
            entity = delta.touch(found, alert_time)
            entity.attributes = {**found.attributes, **entity.attributes}
            delta.add_edge(node, relation, entity, alert_time, event.event_id)
            is_root = found.kind is NodeKind.USER and found.label == "root"
            if direct and found.kind in _CORRELATED_KINDS and not is_root:
                entities[found.id] = found.kind
        return AlertFacts(
            alert_id=event.event_id,
            node_id=node.id,
            asset_id=event.asset_id,
            time=alert_time,
            detector=payload.detector,
            title=payload.title,
            risk=payload.risk_score,
            techniques=payload.technique_ids,
            entities=entities,
            correlation_id=event.correlation_id,
        )

    def _evidence_entities(
        self,
        asset_id: str,
        payload: DetectionPayload,
        evidence: dict[tuple[str, UUID], NormalizedEvent],
    ) -> list[Node]:
        # The evidence is already in the graph. This finds its entities again without
        # counting its relationships twice.
        scratch = Delta()
        found: dict[UUID, Node] = {}
        for event_id in payload.evidence_event_ids:
            event = evidence.get((asset_id, event_id))
            if event is None:
                continue
            try:
                entities = self._extractor.extract(event, scratch)
            except _SKIPPED_ERRORS as error:
                self._log_skipped(event_id, error)
                continue
            for entity in entities:
                found.setdefault(entity.id, entity)
            if len(found) >= MAX_ENTITIES:
                break
        return list(found.values())[:MAX_ENTITIES]
