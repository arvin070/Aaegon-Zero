from typing import Annotated

from pydantic import Field

from prediction.config import PredictionSettings


class LearningSettings(PredictionSettings):
    # How often to retrain the anomaly models. 0 turns off scheduled retraining.
    learning_retrain_hours: Annotated[int, Field(ge=0, le=2160)] = 168
    learning_days: Annotated[int, Field(ge=3, le=90)] = 14
    # False if the optional services (AI detection, twin and deception) are not used.
    optional_services: bool = True
