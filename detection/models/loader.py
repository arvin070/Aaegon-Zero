import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from detection.features import (
    FEATURE_VERSION,
    FEATURES,
    NETWORK_FEATURES,
    Vector,
    to_vector,
)
from detection.models import autoencoder, classifier, isolation_forest
from detection.models.autoencoder import AutoencoderModel
from detection.models.classifier import ClassifierModel
from detection.models.isolation_forest import IsolationForestModel
from detection.models.registry import Manifest, ModelRegistry
from detection.risk import Signal

logger = logging.getLogger(__name__)

Model = IsolationForestModel | AutoencoderModel | ClassifierModel


@dataclass(frozen=True, slots=True)
class _Spec:
    features: tuple[str, ...]
    load: Callable[[Path, Manifest], Model]


_SPECS = {
    isolation_forest.NAME: _Spec(
        FEATURES, lambda path, _: IsolationForestModel.load(path)
    ),
    autoencoder.NAME: _Spec(FEATURES, lambda path, _: AutoencoderModel.load(path)),
    classifier.NAME: _Spec(
        NETWORK_FEATURES,
        lambda path, manifest: ClassifierModel.load(path, manifest.classes),
    ),
}
MODEL_NAMES = tuple(_SPECS)


class ModelSet:
    """The active models. Any that are missing or cannot be loaded are skipped."""

    def __init__(self, registry: ModelRegistry) -> None:
        self._registry = registry
        self._models: dict[str, tuple[str, Model]] = {}

    def refresh(self) -> None:
        """Load newly activated versions; if one fails, keep the current model."""
        for name, spec in _SPECS.items():
            try:
                version = self._registry.active_version(name)
                current = self._models.get(name)
                if version is None or (current and current[0] == version):
                    continue
                directory, manifest = self._registry.verify(name, version)
                if (manifest.feature_version, manifest.features) != (
                    FEATURE_VERSION,
                    spec.features,
                ):
                    raise ValueError("model uses different features")
                self._models[name] = (version, spec.load(directory, manifest))
                logger.info("model_loaded", extra={"model": name, "version": version})
            except Exception:
                logger.exception("model_load_failed", extra={"model": name})

    def signals(self, features: dict[str, float]) -> list[Signal]:
        vector: Vector = to_vector(features)
        signals: list[Signal] = []
        for name, (version, model) in self._models.items():
            try:
                signal = (
                    model.signal(features, version)
                    if isinstance(model, ClassifierModel)
                    else model.signal(vector, version)
                )
            except Exception:
                # One broken model must not stop the rules or other models.
                logger.exception("model_scoring_failed", extra={"model": name})
                continue
            if signal is not None:
                signals.append(signal)
        return signals
