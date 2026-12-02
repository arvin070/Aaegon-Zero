from dataclasses import dataclass
from pathlib import Path
from typing import Self

import numpy as np
from numpy.typing import NDArray

from detection.features import FEATURES, Vector, label

Matrix = NDArray[np.float64]
Arrays = dict[str, NDArray[np.generic]]

ARRAYS_FILE = "model.npz"
TOP_FEATURES = 5
_MIN_SCALE = 0.25
_MAX_SCALED = 10.0


def save_arrays(directory: Path, arrays: Arrays) -> None:
    np.savez_compressed(directory / ARRAYS_FILE, **arrays)


def load_arrays(directory: Path) -> Arrays:
    # allow_pickle=False means that loading a model file can never run code.
    with np.load(directory / ARRAYS_FILE, allow_pickle=False) as data:
        return {name: data[name] for name in data.files}


@dataclass(frozen=True, slots=True)
class Scaler:
    """Log-scales counts, then standardizes them."""

    mean: Vector
    scale: Vector

    @classmethod
    def fit(cls, values: Matrix) -> Self:
        logged = np.log1p(values)
        # The minimum scale keeps features that never changed in training usable.
        return cls(logged.mean(axis=0), np.maximum(logged.std(axis=0), _MIN_SCALE))

    def transform(self, values: NDArray[np.float64]) -> NDArray[np.float64]:
        scaled = (np.log1p(values) - self.mean) / self.scale
        return np.clip(scaled, -_MAX_SCALED, _MAX_SCALED)

    def typical(self) -> Vector:
        return np.expm1(self.mean)


@dataclass(frozen=True, slots=True)
class AnomalyThreshold:
    """Converts raw anomaly scores to strengths; 0.5 is the alert threshold."""

    median: float
    limit: float

    @classmethod
    def fit(cls, scores: Vector) -> Self:
        """Fit on normal windows that the model was not trained on."""
        median = float(np.median(scores))
        limit = float(np.quantile(scores, 0.995))
        return cls(median, max(limit, median + 1e-6))

    def strength(self, score: float) -> float:
        ratio = (score - self.median) / (self.limit - self.median)
        return min(1.0, max(0.0, 0.5 * ratio))


def explain(
    vector: Vector, scaler: Scaler, contributions: Vector
) -> tuple[str, tuple[str, ...]]:
    """Describe the features that contributed most to an anomaly score."""
    order = np.argsort(contributions)[::-1][:TOP_FEATURES]
    top = [int(i) for i in order if contributions[i] > 0]
    if not top:
        return "An unusual combination of features; no single one stands out", FEATURES
    total = float(contributions[contributions > 0].sum())
    typical = scaler.typical()
    detail = "; ".join(
        f"{label(FEATURES[i])} {vector[i]:g} (typically {typical[i]:.3g}, "
        f"{contributions[i] / total:.0%} of the explanation)"
        for i in top
    )
    return detail, tuple(FEATURES[i] for i in top)
