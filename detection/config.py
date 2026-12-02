from pathlib import Path

from backend.config import BackendSettings


class DetectionSettings(BackendSettings):
    model_dir: Path = Path("models")
