from typing import Annotated

from pydantic import Field

from prediction.config import PredictionSettings


class TwinSettings(PredictionSettings):
    twin_sync_seconds: Annotated[int, Field(ge=10, le=3600)] = 60
    twin_retention_days: Annotated[int, Field(ge=1, le=3650)] = 30
