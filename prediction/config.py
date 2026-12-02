from pathlib import Path
from typing import Annotated

from pydantic import Field

from backend.config import BackendSettings


class PredictionSettings(BackendSettings):
    model_dir: Path = Path("models")
    infrastructure_file: Path = Path("config/infrastructure.toml")

    # The same setting the knowledge graph uses to decide if an incident is active.
    correlation_hours: Annotated[int, Field(ge=1, le=72)] = 6
    prediction_horizon_hours: Annotated[int, Field(ge=1, le=168)] = 24
    prediction_interval_seconds: Annotated[int, Field(ge=10, le=3600)] = 60
    # How far back to look for connections between assets.
    prediction_connection_days: Annotated[int, Field(ge=1, le=90)] = 7
    # Assumed chance that someone on the internet targets this infrastructure.
    prediction_internet_threat: Annotated[float, Field(ge=0, le=1)] = 0.3

    @property
    def prediction_model_dir(self) -> Path:
        return self.model_dir / "prediction"
