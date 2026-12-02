"""Isolation Forest: trained by scikit-learn, then stored and scored as plain arrays."""

from dataclasses import dataclass
from pathlib import Path
from typing import Self

import numpy as np
from numpy.typing import NDArray

from detection.features import Vector
from detection.models.common import (
    AnomalyThreshold,
    Matrix,
    Scaler,
    explain,
    load_arrays,
    save_arrays,
)
from detection.risk import Signal

NAME = "isolation_forest"


def _average_path(samples: int) -> float:
    """Average path length of an unsuccessful search in a binary search tree."""
    if samples <= 1:
        return 0.0
    if samples == 2:
        return 1.0
    return 2.0 * (np.log(samples - 1.0) + np.euler_gamma) - 2.0 * (samples - 1.0) / samples


@dataclass(frozen=True, slots=True)
class IsolationForestModel:
    scaler: Scaler
    threshold: AnomalyThreshold
    roots: NDArray[np.int64]
    # Nodes from every tree, with child indices into these arrays; leaves use -1.
    left: NDArray[np.int64]
    right: NDArray[np.int64]
    feature: NDArray[np.int64]
    split: NDArray[np.float64]
    # For leaves: depth plus the expected extra depth for the samples they hold.
    path: NDArray[np.float64]
    normalizer: float

    @classmethod
    def train(cls, fit: Matrix, calibration: Matrix) -> Self:
        from sklearn.ensemble import IsolationForest

        scaler = Scaler.fit(fit)
        forest = IsolationForest(
            n_estimators=100, max_samples=min(256, len(fit)), random_state=42, n_jobs=1
        ).fit(scaler.transform(fit))

        roots, left, right, feature, split, path = [], [], [], [], [], []
        offset = 0
        for estimator in forest.estimators_:
            tree = estimator.tree_
            leaf = tree.children_left == -1
            depth = np.zeros(tree.node_count)
            # scikit-learn stores every parent before its children.
            for node in np.flatnonzero(~leaf):
                depth[tree.children_left[node]] = depth[node] + 1
                depth[tree.children_right[node]] = depth[node] + 1
            extra = np.array([_average_path(int(n)) for n in tree.n_node_samples])
            roots.append(offset)
            left.append(np.where(leaf, -1, tree.children_left + offset))
            right.append(np.where(leaf, -1, tree.children_right + offset))
            feature.append(tree.feature)
            split.append(tree.threshold)
            path.append(depth + extra)
            offset += tree.node_count

        def build(threshold: AnomalyThreshold) -> Self:
            return cls(
                scaler=scaler,
                threshold=threshold,
                roots=np.array(roots, dtype=np.int64),
                left=np.concatenate(left).astype(np.int64),
                right=np.concatenate(right).astype(np.int64),
                feature=np.concatenate(feature).astype(np.int64),
                split=np.concatenate(split).astype(np.float64),
                path=np.concatenate(path),
                normalizer=_average_path(int(forest.max_samples_)),
            )

        scores = build(AnomalyThreshold(0.0, 1.0)).scores(calibration)
        return build(AnomalyThreshold.fit(scores))

    def scores(self, values: Matrix) -> Vector:
        """Return anomaly scores from 0 to 1; higher is more unusual."""
        return self._score_scaled(self.scaler.transform(values))

    def _score_scaled(self, scaled: Matrix) -> Vector:
        # scikit-learn compares float32 inputs with float64 split values.
        inputs = scaled.astype(np.float32)
        rows = np.arange(len(inputs))[:, None]
        nodes = np.tile(self.roots, (len(inputs), 1))
        while True:
            internal = self.left[nodes] >= 0
            if not internal.any():
                break
            # Leaves have a negative feature index; np.where ignores their result.
            go_left = inputs[rows, self.feature[nodes]] <= self.split[nodes]
            children = np.where(go_left, self.left[nodes], self.right[nodes])
            nodes = np.where(internal, children, nodes)
        mean_path = self.path[nodes].mean(axis=1)
        return np.exp2(-mean_path / self.normalizer)

    def signal(self, vector: Vector, version: str) -> Signal | None:
        scaled = self.scaler.transform(vector[None, :])
        score = float(self._score_scaled(scaled)[0])
        strength = self.threshold.strength(score)
        if strength < 0.5:
            return None
        # A feature contributes the drop in score when it is set to its typical value.
        variants = np.repeat(scaled, vector.size, axis=0)
        np.fill_diagonal(variants, 0.0)
        contributions = np.maximum(0.0, score - self._score_scaled(variants))
        detail, features = explain(vector, self.scaler, contributions)
        return Signal(
            detector=NAME,
            version=version,
            strength=strength,
            detail=(
                f"Anomaly score {score:.3f} (threshold {self.threshold.limit:.3f}): {detail}"
            ),
            features=features,
        )

    def save(self, directory: Path) -> None:
        save_arrays(
            directory,
            {
                "mean": self.scaler.mean,
                "scale": self.scaler.scale,
                "threshold": np.array([self.threshold.median, self.threshold.limit]),
                "roots": self.roots,
                "left": self.left,
                "right": self.right,
                "feature": self.feature,
                "split": self.split,
                "path": self.path,
                "normalizer": np.array([self.normalizer]),
            },
        )

    @classmethod
    def load(cls, directory: Path) -> Self:
        data = load_arrays(directory)
        median, limit = data["threshold"]
        return cls(
            scaler=Scaler(data["mean"], data["scale"]),
            threshold=AnomalyThreshold(float(median), float(limit)),
            roots=data["roots"],
            left=data["left"],
            right=data["right"],
            feature=data["feature"],
            split=data["split"],
            path=data["path"],
            normalizer=float(data["normalizer"][0]),
        )
