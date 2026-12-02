"""Optional one-way copy of the graph to Neo4j.

PostgreSQL stays the main copy, and Neo4j problems never affect it. Neo4j stores the
last copied revision, so an empty Neo4j database is filled from the start.
"""

import asyncio
import json
import logging
import time
from datetime import UTC, datetime, timedelta
from itertools import batched
from typing import Any

from neo4j import AsyncDriver, AsyncGraphDatabase
from sqlalchemy import func, select

from backend.database import Database
from backend.models import GraphEdgeRecord, GraphNodeRecord
from backend.pipeline.streams import pause
from intelligence.config import IntelligenceSettings

logger = logging.getLogger(__name__)

POLL_SECONDS = 5
RETRY_SECONDS = 30
RETENTION_SECONDS = 3600
REVISIONS_PER_SYNC = 10
ROWS_PER_QUERY = 1000
DELETE_BATCH = 5000

# All values are query parameters, so event data can never change a query.
_SETUP = (
    "CREATE CONSTRAINT entity_id IF NOT EXISTS "
    "FOR (n:Entity) REQUIRE n.id IS UNIQUE",
    "CREATE CONSTRAINT sync_name IF NOT EXISTS "
    "FOR (s:SyncState) REQUIRE s.name IS UNIQUE",
)
_READ_CURSOR = "MATCH (s:SyncState {name: 'graph'}) RETURN s.revision AS revision"
_WRITE_CURSOR = "MERGE (s:SyncState {name: 'graph'}) SET s.revision = $revision"
_WRITE_NODES = (
    "UNWIND $rows AS row MERGE (n:Entity {id: row.id}) SET n += row.properties"
)
_WRITE_EDGES = (
    "UNWIND $rows AS row "
    "MATCH (a:Entity {id: row.source}), (b:Entity {id: row.target}) "
    "MERGE (a)-[r:RELATED {id: row.id}]->(b) SET r += row.properties"
)
_DELETE_EDGES = (
    "MATCH ()-[r:RELATED]->() WHERE r.last_seen < $cutoff "
    "WITH r LIMIT $limit DELETE r RETURN count(*) AS deleted"
)
_DELETE_NODES = (
    "MATCH (n:Entity) WHERE n.last_seen < $cutoff "
    "WITH n LIMIT $limit DETACH DELETE n RETURN count(*) AS deleted"
)


class Neo4jMirror:
    def __init__(self, settings: IntelligenceSettings, database: Database) -> None:
        self._settings = settings
        self._database = database

    async def run(self, stop: asyncio.Event) -> None:
        uri, password = self._settings.neo4j_uri, self._settings.neo4j_password
        if not uri or password is None:
            return
        while not stop.is_set():
            try:
                async with AsyncGraphDatabase.driver(
                    uri,
                    auth=(self._settings.neo4j_user, password.get_secret_value()),
                ) as driver:
                    for statement in _SETUP:
                        await self._query(driver, statement)
                    await self._sync(driver, stop)
            except Exception as error:
                # Log only the type, because the message could quote event data.
                logger.warning(
                    "neo4j_sync_failed", extra={"error_type": type(error).__name__}
                )
                await pause(stop, RETRY_SECONDS)

    @staticmethod
    async def _query(
        driver: AsyncDriver, query: str, **parameters: Any
    ) -> list[dict[str, Any]]:
        result = await driver.execute_query(
            query, parameters_=parameters, database_="neo4j"
        )
        return [record.data() for record in result.records]

    async def _sync(self, driver: AsyncDriver, stop: asyncio.Event) -> None:
        rows = await self._query(driver, _READ_CURSOR)
        cursor = int(rows[0]["revision"]) if rows else 0
        next_retention = 0.0
        while not stop.is_set():
            latest = await self._latest_revision()
            if latest < cursor:
                # This happens if PostgreSQL was reset or restored from a backup.
                logger.warning("neo4j_sync_restarted")
                cursor = 0
            if latest > cursor:
                upper = min(latest, cursor + REVISIONS_PER_SYNC)
                await self._copy(driver, cursor, upper)
                await self._query(driver, _WRITE_CURSOR, revision=upper)
                cursor = upper
            if time.monotonic() >= next_retention:
                await self._delete_expired(driver, stop)
                next_retention = time.monotonic() + RETENTION_SECONDS
            if cursor >= latest:
                await pause(stop, POLL_SECONDS)

    async def _latest_revision(self) -> int:
        async with self._database.sessions() as session:
            nodes = await session.scalar(select(func.max(GraphNodeRecord.revision)))
            edges = await session.scalar(select(func.max(GraphEdgeRecord.revision)))
        return max(nodes or 0, edges or 0)

    async def _copy(self, driver: AsyncDriver, lower: int, upper: int) -> None:
        # Only one service writes revisions, so they are always committed in order. If
        # a row changes while this runs, its newer revision is copied next time.
        async with self._database.sessions() as session:
            nodes = (
                await session.scalars(
                    select(GraphNodeRecord).where(
                        GraphNodeRecord.revision > lower,
                        GraphNodeRecord.revision <= upper,
                    )
                )
            ).all()
            edges = (
                await session.scalars(
                    select(GraphEdgeRecord).where(
                        GraphEdgeRecord.revision > lower,
                        GraphEdgeRecord.revision <= upper,
                    )
                )
            ).all()
            # An edge's nodes may already have moved to a newer revision, so always
            # copy them with the edge.
            copied = {node.id for node in nodes}
            missing = {
                node_id for edge in edges for node_id in (edge.source_id, edge.target_id)
            } - copied
            endpoints: list[GraphNodeRecord] = []
            for chunk in batched(missing, ROWS_PER_QUERY):
                endpoints += await session.scalars(
                    select(GraphNodeRecord).where(GraphNodeRecord.id.in_(chunk))
                )

        for node_chunk in batched([*nodes, *endpoints], ROWS_PER_QUERY):
            await self._query(
                driver, _WRITE_NODES, rows=[self._node_row(n) for n in node_chunk]
            )
        for edge_chunk in batched(edges, ROWS_PER_QUERY):
            await self._query(
                driver, _WRITE_EDGES, rows=[self._edge_row(e) for e in edge_chunk]
            )

    @staticmethod
    def _node_row(node: GraphNodeRecord) -> dict[str, Any]:
        return {
            "id": str(node.id),
            "properties": {
                "kind": node.kind,
                "label": node.label,
                "asset_id": node.asset_id,
                "first_seen": node.first_seen,
                "last_seen": node.last_seen,
                # Neo4j properties cannot hold nested data.
                "attributes": json.dumps(node.attributes),
            },
        }

    @staticmethod
    def _edge_row(edge: GraphEdgeRecord) -> dict[str, Any]:
        return {
            "id": str(edge.id),
            "source": str(edge.source_id),
            "target": str(edge.target_id),
            "properties": {
                "relation": edge.relation,
                "qualifier": edge.qualifier,
                "bucket": edge.bucket,
                "first_seen": edge.first_seen,
                "last_seen": edge.last_seen,
                "count": edge.count,
                "event_ids": edge.event_ids,
            },
        }

    async def _delete_expired(self, driver: AsyncDriver, stop: asyncio.Event) -> None:
        days = timedelta(days=self._settings.graph_retention_days)
        cutoff = datetime.now(UTC) - days
        for query in (_DELETE_EDGES, _DELETE_NODES):
            while not stop.is_set():
                rows = await self._query(
                    driver, query, cutoff=cutoff, limit=DELETE_BATCH
                )
                if not rows or rows[0]["deleted"] < DELETE_BATCH:
                    break
