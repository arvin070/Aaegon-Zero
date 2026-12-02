from typing import Annotated

from pydantic import Field, SecretStr

from shared.config import CoreSettings

Password = Annotated[SecretStr, Field(min_length=16)]
NetworkPort = Annotated[int, Field(ge=1, le=65535)]


class BackendSettings(CoreSettings):
    db_host: str = "127.0.0.1"
    db_port: NetworkPort = 5432
    db_name: str = "aegiszero"
    db_user: str = "aegiszero"
    db_password: Password

    redis_host: str = "127.0.0.1"
    redis_port: NetworkPort = 6379
    redis_password: Password

    # Ingestion returns 503 instead of queueing more than this many events.
    pipeline_max_queue: Annotated[int, Field(ge=500, le=200_000)] = 20_000
    pipeline_consumers: Annotated[int, Field(ge=1, le=8)] = 2
    pipeline_batch_size: Annotated[int, Field(ge=1, le=500)] = 200
    event_retention_days: Annotated[int, Field(ge=1, le=3650)] = 30
    dead_letter_retention_days: Annotated[int, Field(ge=1, le=3650)] = 30
