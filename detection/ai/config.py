from pathlib import Path
from typing import Literal

from detection.config import DetectionSettings


class AISettings(DetectionSettings):
    # "cuda" needs the GPU image. The CPU is used if no GPU is available.
    ai_device: Literal["cpu", "cuda"] = "cpu"
    ai_policy_file: Path = Path("config/ai-policy.toml")

    @property
    def ai_model_dir(self) -> Path:
        return self.model_dir / "ai"
