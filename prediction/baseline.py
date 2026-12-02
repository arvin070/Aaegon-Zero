"""Baseline next-stage model.

It starts from the usual attack order and learns from stored incidents, using the last
two stages where there is enough data. Incident data can be wrong, so this reflects
what was detected, not confirmed attacks.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

import numpy as np

from detection.features import Vector
from prediction.sequences import (
    NO_STAGE_INDEX,
    OUTCOMES,
    StageSequence,
    transitions,
)

BASELINE_NAME = "stage-baseline"
BASELINE_VERSION = "1"
# How many observed transitions the starting assumptions are worth.
PRIOR_STRENGTH = 10.0
PAIR_PRIOR_STRENGTH = 5.0
# Timing starts as one transition every 6 hours.
PRIOR_GAPS = 1.0
PRIOR_HOURS = 6.0


@dataclass(frozen=True, slots=True)
class Forecast:
    # Dirichlet parameters: their proportions are the estimates, and a higher total
    # means less uncertainty.
    alpha: Vector
    support: int  # Matching transitions seen so far.


@dataclass(frozen=True, slots=True)
class Timing:
    """Time until the next stage, if there is one, as a Lomax distribution.

    This is the result of learning a steady rate from a limited number of gaps.
    """

    shape: float
    scale: float  # Hours.
    support: int

    def still_waiting(self, hours: float) -> float:
        """Return the chance that the next stage takes longer than this."""
        return (self.scale / (self.scale + hours)) ** self.shape


def _prior(current: int) -> Vector:
    weights = np.empty(len(OUTCOMES), dtype=np.float64)
    for outcome in range(len(OUTCOMES)):
        if outcome == NO_STAGE_INDEX:
            weights[outcome] = 0.6
        elif outcome > current:
            weights[outcome] = np.exp(-(outcome - current - 1) / 3)
        else:
            weights[outcome] = 0.1  # Attackers sometimes return to earlier stages.
    # The current stage cannot be next, because repeats are combined.
    weights[current] = 0.0
    return PRIOR_STRENGTH * weights / weights.sum()


class StageBaseline:
    def __init__(self, sequences: Iterable[StageSequence] = ()) -> None:
        size = len(OUTCOMES)
        self._single = np.zeros((size, size))
        self._pairs = np.zeros((size, size, size))
        self._gap_counts = np.zeros(size)
        self._gap_hours = np.zeros(size)
        self.sequence_count = 0
        for sequence in sequences:
            found = transitions(sequence)
            self.sequence_count += bool(found)
            for item in found:
                current = item.history[-1]
                self._single[current, item.outcome] += 1
                if len(item.history) > 1:
                    self._pairs[item.history[-2], current, item.outcome] += 1
                if item.gap is not None:
                    self._gap_counts[current] += 1
                    self._gap_hours[current] += item.gap.total_seconds() / 3600

    def forecast(self, history: Sequence[int]) -> Forecast:
        current = history[-1]
        alpha = _prior(current) + self._single[current]
        support = int(self._single[current].sum())
        if len(history) > 1:
            pair = self._pairs[history[-2], current]
            # With little data for the pair, rely mostly on the single-stage estimate.
            if pair.sum() > 0:
                alpha = PAIR_PRIOR_STRENGTH * alpha / alpha.sum() + pair
                support = int(pair.sum())
        return Forecast(alpha, support)

    def probabilities(self, history: Sequence[int]) -> Vector:
        alpha = self.forecast(history).alpha
        return alpha / alpha.sum()

    def timing(self, current: int) -> Timing:
        return Timing(
            shape=PRIOR_GAPS + float(self._gap_counts[current]),
            scale=PRIOR_HOURS + float(self._gap_hours[current]),
            support=int(self._gap_counts[current]),
        )
