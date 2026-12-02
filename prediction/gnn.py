"""Optional temporal graph neural network. It runs on NumPy, without PyTorch.

Each stage in an incident is a node. Nodes receive messages only from earlier stages,
through three types of link: the previous stage, the same asset, or a shared entity.
The model learns how quickly each type of link fades over time.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Self

import numpy as np
from numpy.typing import NDArray

from detection.features import Vector
from detection.models.common import Arrays, load_arrays, save_arrays
from detection.models.registry import Manifest
from prediction.sequences import OUTCOMES, DetectorType, StageStep

NAME = "temporal_gnn"
FORMAT_VERSION = "1"
MAX_NODES = 32
HIDDEN = 24
LAYERS = 2
RELATIONS = 3
BLOCKED = -1e9

TACTIC_COUNT = len(OUTCOMES) - 1
FEATURE_COUNT = TACTIC_COUNT + len(DetectorType) + 3
FEATURE_NAMES = (
    *(f"tactic:{outcome}" for outcome in OUTCOMES[:-1]),
    *(f"detector:{detector.name.lower()}" for detector in DetectorType),
    "risk",
    "time_since_previous",
    "position",
)

Array = NDArray[np.float64]


@dataclass(frozen=True, slots=True)
class GraphInput:
    features: Array  # nodes x features
    links: Array  # relations x nodes x nodes: 1 where a node has that link to another
    hours: Array  # nodes x nodes: hours between the two nodes
    current: NDArray[np.int64]  # Each node's own stage, which cannot be next.


def encode(steps: Sequence[StageStep]) -> GraphInput:
    recent = steps[-MAX_NODES:]
    offset = len(steps) - len(recent)
    size = len(recent)
    features = np.zeros((size, FEATURE_COUNT))
    links = np.zeros((RELATIONS, size, size))
    hours = np.zeros((size, size))

    for row, step in enumerate(recent):
        position = offset + row
        waited = (
            (step.time - steps[position - 1].time).total_seconds() / 3600
            if position
            else 0.0
        )
        features[row, step.index] = 1
        features[row, TACTIC_COUNT + step.detector] = 1
        features[row, -3:] = (
            step.risk / 100,
            np.log1p(waited) / 5,
            min(position, 10) / 10,
        )
        # Links only go back in time, so a prediction never uses later stages.
        for column, earlier in enumerate(recent[:row]):
            hours[row, column] = (step.time - earlier.time).total_seconds() / 3600
            links[0, row, column] = column == row - 1
            links[1, row, column] = earlier.asset_id == step.asset_id
            links[2, row, column] = not earlier.entities.isdisjoint(step.entities)
    return GraphInput(
        features, links, hours, np.array([s.index for s in recent], dtype=np.int64)
    )


@dataclass(frozen=True, slots=True)
class TemporalGNN:
    """The calculation here must match prediction.gnn_train exactly."""

    arrays: Arrays
    blend_weight: float

    def probabilities(self, steps: Sequence[StageStep]) -> Vector:
        data = encode(steps)
        hidden: Array = data.features
        counts = np.maximum(data.links.sum(axis=2, keepdims=True), 1)
        for layer in range(LAYERS):
            decay = np.logaddexp(0, self.arrays[f"decay_{layer}"])[:, None, None]
            weights = data.links * np.exp(-decay * data.hours) / counts
            messages = np.einsum(
                "rij,jf,rfh->ih", weights, hidden, self.arrays[f"relation_{layer}"]
            )
            own = hidden @ self.arrays[f"self_{layer}"]
            hidden = np.tanh(own + messages + self.arrays[f"bias_{layer}"])
        logits = hidden[-1] @ self.arrays["output"] + self.arrays["output_bias"]
        logits[data.current[-1]] = BLOCKED
        if not np.isfinite(logits).all():
            raise ValueError("model returned invalid values")
        exponent = np.exp(logits - logits.max())
        return exponent / exponent.sum()

    def save(self, directory: Path) -> None:
        save_arrays(directory, self.arrays)

    @classmethod
    def load(cls, directory: Path, manifest: Manifest) -> Self:
        if (manifest.feature_version, manifest.features, manifest.classes) != (
            FORMAT_VERSION,
            FEATURE_NAMES,
            OUTCOMES,
        ):
            raise ValueError("model uses different features or outcomes")
        arrays = load_arrays(directory)
        expected: dict[str, tuple[int, ...]] = {
            "output": (HIDDEN, len(OUTCOMES)),
            "output_bias": (len(OUTCOMES),),
        }
        for layer in range(LAYERS):
            size = HIDDEN if layer else FEATURE_COUNT
            expected[f"self_{layer}"] = (size, HIDDEN)
            expected[f"relation_{layer}"] = (RELATIONS, size, HIDDEN)
            expected[f"bias_{layer}"] = (HIDDEN,)
            expected[f"decay_{layer}"] = (RELATIONS,)
        if {name: array.shape for name, array in arrays.items()} != expected:
            raise ValueError("model arrays have the wrong names or shapes")
        blend_weight = manifest.metrics["blend_weight"]
        if not 0 <= blend_weight <= 1:
            raise ValueError("invalid blend weight")
        return cls(arrays, blend_weight)
