"""Retrains the anomaly models. Run by the service: python -m learning.training RUN_ID

This runs as a separate process, so its memory is freed when it finishes. It can save
new models but never activates them.
"""

import asyncio
import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import numpy as np

from backend.database import Database
from backend.models import TrainingRunRecord
from detection.features import FEATURE_VERSION, FEATURES, Vector
from detection.models import autoencoder, isolation_forest
from detection.models.autoencoder import AutoencoderModel
from detection.models.common import Matrix
from detection.models.isolation_forest import IsolationForestModel
from detection.models.registry import ModelRegistry
from learning.config import LearningSettings
from learning.dataset import Dataset, DatasetError, build_dataset
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

MAX_ALERT_RATE = 0.05
MIN_CANARY_RATE = 0.75

AnomalyModel = IsolationForestModel | AutoencoderModel
_TRAINERS: dict[str, Callable[[Matrix, Matrix], AnomalyModel]] = {
    isolation_forest.NAME: IsolationForestModel.train,
    autoencoder.NAME: AutoencoderModel.train,
}
_LOADERS: dict[str, Callable[..., AnomalyModel]] = {
    isolation_forest.NAME: IsolationForestModel.load,
    autoencoder.NAME: AutoencoderModel.load,
}

# Obvious attack patterns that a safe model must still flag. If poisoned data teaches
# it that these are normal, the model fails its checks. They are never trained on.
_CANARIES: tuple[dict[str, float], ...] = (
    {  # Password guessing
        "auth_failures": 300,
        "auth_failed_users": 20,
        "auth_failed_sources": 5,
        "auth_max_failures_per_source": 200,
    },
    {  # Outbound scanning
        "network_connections": 1500,
        "network_outbound": 1500,
        "network_remote_hosts": 800,
        "network_outbound_ports": 400,
        "network_max_ports_per_host": 200,
        "network_outbound_port_entropy": 8,
    },
    {  # Inbound flood
        "network_connections": 5000,
        "network_inbound": 5000,
        "network_remote_hosts": 2000,
        "network_max_per_host": 500,
    },
    {  # Many new processes
        "process_started": 2000,
        "process_stopped": 1800,
        "process_unique_names": 300,
        "process_root_started": 500,
        "process_shells_started": 800,
    },
)


def _canary_rows(windows: Matrix) -> Matrix:
    """Add each attack pattern to a typical window."""
    typical: Vector = np.median(windows, axis=0)
    rows = np.repeat(typical[None, :], len(_CANARIES), axis=0)
    for row, canary in zip(rows, _CANARIES, strict=True):
        for name, value in canary.items():
            row[FEATURES.index(name)] += value
    return rows


def _flagged(model: AnomalyModel, windows: Matrix) -> float:
    """Return the share of windows the model flags."""
    strengths = [model.threshold.strength(float(s)) for s in model.scores(windows)]
    return float(np.mean(np.array(strengths) >= 0.5))


def load_active(registry: ModelRegistry, name: str) -> AnomalyModel | None:
    version = registry.active_version(name)
    if version is None:
        return None
    directory, manifest = registry.verify(name, version)
    if (manifest.feature_version, manifest.features) != (FEATURE_VERSION, FEATURES):
        return None
    return _LOADERS[name](directory)


def alert_rate(model: AnomalyModel, windows: Matrix) -> float:
    return round(_flagged(model, windows), 4)


def train_candidates(
    registry: ModelRegistry, dataset: Dataset, run_id: UUID
) -> list[dict[str, Any]]:
    """Train, check and save inactive models."""
    windows = dataset.windows
    # Split by time, so thresholds and checks use newer data than training did.
    fit, calibration, test = np.split(
        windows, [int(len(windows) * 0.70), int(len(windows) * 0.85)]
    )
    canaries = _canary_rows(windows)
    results: list[dict[str, Any]] = []
    for name, train in _TRAINERS.items():
        model = train(fit, calibration)
        metrics = {
            "test_alert_rate": alert_rate(model, test),
            "canary_detection": alert_rate(model, canaries),
        }
        # A new model must not be worse than the current one at finding attacks.
        required = MIN_CANARY_RATE
        active = load_active(registry, name)
        if active is not None:
            metrics["active_canary_detection"] = alert_rate(active, canaries)
            metrics["active_test_alert_rate"] = alert_rate(active, test)
            required = max(required, metrics["active_canary_detection"])
        passed = (
            metrics["test_alert_rate"] <= MAX_ALERT_RATE
            and metrics["canary_detection"] >= required
        )
        version = registry.publish(
            name,
            model.save,
            feature_version=FEATURE_VERSION,
            features=FEATURES,
            metrics=metrics,
            training={
                "checks_passed": "yes" if passed else "no",
                "training_run": str(run_id),
                "dataset_sha256": dataset.provenance["sha256"],
                "fit_windows": len(fit),
                "calibration_windows": len(calibration),
                "test_windows": len(test),
            },
        )
        results.append(
            {
                "family": "detection",
                "name": name,
                "version": version,
                "checks_passed": passed,
                "metrics": metrics,
            }
        )
    return results


async def _run(run_id: UUID) -> None:
    settings = LearningSettings()
    configure_logging("learning-training", settings.log_level)
    database = Database(settings)
    status, error = "completed", ""
    provenance: dict[str, Any] = {}
    results: list[dict[str, Any]] = []
    try:
        async with database.sessions() as session:
            dataset = await build_dataset(
                session, settings.is_authorized, settings.learning_days, datetime.now(UTC)
            )
        provenance = dataset.provenance
        results = train_candidates(ModelRegistry(settings.model_dir), dataset, run_id)
    except DatasetError as problem:
        # This is a normal result that protects the models, not a fault.
        status, error = "refused", str(problem)
    except Exception as problem:
        logger.exception("training_failed")
        status, error = "failed", f"Training failed ({type(problem).__name__})"
    finally:
        async with database.sessions.begin() as session:
            run = await session.get(TrainingRunRecord, run_id)
            if run is not None:
                run.status = status
                run.error = error[:512]
                run.provenance = provenance
                run.results = results
                run.finished_at = datetime.now(UTC)
        await database.close()


if __name__ == "__main__":
    asyncio.run(_run(UUID(sys.argv[1])))
