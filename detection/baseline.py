from collections import deque
from collections.abc import Iterable

import numpy as np

from detection.features import FEATURES, Vector, label
from detection.risk import Signal

BASELINE_VERSION = "1"
MAX_WINDOWS = 1440  # 24 hours of activity.
MIN_WINDOWS = 120  # Do not judge an asset until it has 2 hours of history.
THRESHOLD = 6.0
TOP_FEATURES = 5


class RollingBaseline:
    """Robust per-asset baseline that flags unusually high values.

    Medians stay reliable when some windows are unusual, so every window is included
    and lasting changes become normal. Slow, deliberate changes can also become normal.
    """

    def __init__(self, history: Iterable[Vector] = ()) -> None:
        self._windows: deque[Vector] = deque(history, maxlen=MAX_WINDOWS)

    def add(self, vector: Vector) -> None:
        self._windows.append(vector)

    def score(self, vector: Vector) -> Signal | None:
        if len(self._windows) < MIN_WINDOWS:
            return None
        history = np.stack(self._windows)
        median = np.median(history, axis=0)
        # Scaled to match a standard deviation for normally distributed data.
        deviation = 1.4826 * np.median(np.abs(history - median), axis=0)
        # Quiet features have zero deviation, so these minimums stop tiny changes firing.
        scale = np.maximum.reduce(
            [deviation, 0.1 * np.abs(median), np.ones_like(median)]
        )
        scores = (vector - median) / scale
        highest = history.max(axis=0)
        unusual = np.flatnonzero((scores >= THRESHOLD) & (vector > highest))
        if unusual.size == 0:
            return None

        top = sorted(unusual, key=lambda i: scores[i], reverse=True)[:TOP_FEATURES]
        detail = "; ".join(
            f"{label(FEATURES[i])} {vector[i]:g} "
            f"(median {median[i]:g}, previous maximum {highest[i]:g})"
            for i in top
        )
        return Signal(
            detector="baseline",
            version=BASELINE_VERSION,
            strength=min(1.0, float(scores[top[0]]) / (2 * THRESHOLD)),
            detail=f"Far above this device's recent activity: {detail}",
            features=tuple(FEATURES[i] for i in top),
        )
