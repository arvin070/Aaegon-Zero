from typing import Annotated, Self

from pydantic import Field, IPvAnyNetwork, SecretStr, model_validator

from backend.config import BackendSettings


class IntelligenceSettings(BackendSettings):
    # NetworkX holds this much recent history; PostgreSQL keeps the rest.
    graph_window_hours: Annotated[int, Field(ge=1, le=720)] = 24
    graph_max_edges: Annotated[int, Field(ge=1000, le=2_000_000)] = 200_000
    graph_retention_days: Annotated[int, Field(ge=1, le=3650)] = 30
    correlation_hours: Annotated[int, Field(ge=1, le=72)] = 6

    # Private networks where each address means the same machine to every device.
    # Other private addresses, such as Docker's, are kept separate for each device.
    shared_networks: tuple[IPvAnyNetwork, ...] = ()

    # The Neo4j mirror is off unless a URI is set.
    neo4j_uri: str | None = None
    neo4j_user: str = "neo4j"
    neo4j_password: SecretStr | None = None

    @model_validator(mode="after")
    def check_neo4j(self) -> Self:
        if self.neo4j_uri and self.neo4j_password is None:
            raise ValueError("AEGIS_NEO4J_PASSWORD is required with AEGIS_NEO4J_URI")
        return self
