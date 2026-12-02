"""Small autoencoder: trained by scikit-learn, then stored and run with NumPy."""

from dataclasses import dataclass
from pathlib import Path
from typing import Self

import numpy as np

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

NAME = "autoencoder"
HIDDEN_LAYERS = (16, 6, 16)


@dataclass(frozen=True, slots=True)
class AutoencoderModel:
    scaler: Scaler
    threshold: AnomalyThreshold
    weights: tuple[Matrix, ...]
    biases: tuple[Vector, ...]

    @classmethod
    def train(cls, fit: Matrix, calibration: Matrix) -> Self:
        from sklearn.neural_network import MLPRegressor

        scaler = Scaler.fit(fit)
        inputs = scaler.transform(fit)
        # Learning to rebuild the input through a narrow layer captures normal patterns.
        network = MLPRegressor(
            hidden_layer_sizes=HIDDEN_LAYERS,
            activation="tanh",
            early_stopping=True,
            max_iter=500,
            random_state=42,
        ).fit(inputs, inputs)
        weights = tuple(np.asarray(w, dtype=np.float64) for w in network.coefs_)
        biases = tuple(np.asarray(b, dtype=np.float64) for b in network.intercepts_)

        draft = cls(scaler, AnomalyThreshold(0.0, 1.0), weights, biases)
        threshold = AnomalyThreshold.fit(draft.scores(calibration))
        return cls(scaler, threshold, weights, biases)

    def _errors(self, values: Matrix) -> Matrix:
        inputs = self.scaler.transform(values)
        output = inputs
        last = len(self.weights) - 1
        for index, (weight, bias) in enumerate(
            zip(self.weights, self.biases, strict=True)
        ):
            output = output @ weight + bias
            if index < last:
                output = np.tanh(output)
        return (inputs - output) ** 2

    def scores(self, values: Matrix) -> Vector:
        """Return the mean squared reconstruction error of each row."""
        return self._errors(values).mean(axis=1)

    def signal(self, vector: Vector, version: str) -> Signal | None:
        errors = self._errors(vector[None, :])[0]
        score = float(errors.mean())
        strength = self.threshold.strength(score)
        if strength < 0.5:
            return None
        detail, features = explain(vector, self.scaler, errors)
        return Signal(
            detector=NAME,
            version=version,
            strength=strength,
            detail=(
                f"Reconstruction error {score:.3f} "
                f"(threshold {self.threshold.limit:.3f}): {detail}"
            ),
            features=features,
        )

    def save(self, directory: Path) -> None:
        arrays = {
            "mean": self.scaler.mean,
            "scale": self.scaler.scale,
            "threshold": np.array([self.threshold.median, self.threshold.limit]),
        }
        for index, (weight, bias) in enumerate(
            zip(self.weights, self.biases, strict=True)
        ):
            arrays[f"weight_{index}"] = weight
            arrays[f"bias_{index}"] = bias
        save_arrays(directory, arrays)

    @classmethod
    def load(cls, directory: Path) -> Self:
        data = load_arrays(directory)
        median, limit = data["threshold"]
        layers = range(len(HIDDEN_LAYERS) + 1)
        return cls(
            scaler=Scaler(data["mean"], data["scale"]),
            threshold=AnomalyThreshold(float(median), float(limit)),
            weights=tuple(data[f"weight_{index}"] for index in layers),
            biases=tuple(data[f"bias_{index}"] for index in layers),
        )
