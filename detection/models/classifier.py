"""XGBoost threat classifier for one-minute connection patterns."""

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Self

import numpy as np
import xgboost as xgb
from numpy.typing import NDArray

from detection.features import NETWORK_FEATURES, label
from detection.models.common import TOP_FEATURES, Matrix
from detection.risk import Signal
from shared.events import ThreatCategory

NAME = "classifier"
BENIGN = "benign"
MODEL_FILE = "model.json"
MIN_CONNECTIONS = 5
MIN_THREAT_SCORE = 0.8
TRAINING_THREADS = 4

Labels = NDArray[np.int64]


@dataclass(frozen=True, slots=True)
class LabelledData:
    features: Matrix
    labels: Labels


@dataclass(frozen=True, slots=True)
class ClassifierModel:
    booster: xgb.Booster
    classes: tuple[str, ...]

    @classmethod
    def train(
        cls, fit: LabelledData, validation: LabelledData, classes: Sequence[str]
    ) -> Self:
        """Train with early stopping on the validation data.

        Measure final quality on separate test data, never on the validation data.
        """
        counts = np.bincount(fit.labels, minlength=len(classes))
        # Square-root weighting helps rare classes without letting them dominate.
        class_weights = np.sqrt(counts.max() / np.maximum(counts, 1))

        def matrix(data: LabelledData) -> xgb.DMatrix:
            return xgb.DMatrix(
                data.features,
                label=data.labels,
                weight=class_weights[data.labels],
                feature_names=list(NETWORK_FEATURES),
            )

        booster = xgb.train(
            {
                "objective": "multi:softprob",
                "num_class": len(classes),
                "eval_metric": "mlogloss",
                "tree_method": "hist",
                "max_depth": 5,
                "eta": 0.1,
                "subsample": 0.8,
                "colsample_bytree": 0.8,
                "min_child_weight": 5,
                "nthread": TRAINING_THREADS,
                "seed": 42,
            },
            matrix(fit),
            num_boost_round=300,
            evals=[(matrix(validation), "validation")],
            early_stopping_rounds=20,
            verbose_eval=False,
        )
        return cls(booster[: booster.best_iteration + 1], tuple(classes))

    def predict(self, values: Matrix) -> Matrix:
        return self.booster.predict(
            xgb.DMatrix(values, feature_names=list(NETWORK_FEATURES))
        )

    def signal(self, features: dict[str, float], version: str) -> Signal | None:
        if features["network_connections"] < MIN_CONNECTIONS:
            return None  # Too little traffic to classify.
        values = np.array([[features[name] for name in NETWORK_FEATURES]])
        scores = self.predict(values)[0]
        benign = self.classes.index(BENIGN)
        threat_score = float(1.0 - scores[benign])
        if threat_score < MIN_THREAT_SCORE:
            return None
        threats = [i for i in range(len(self.classes)) if i != benign]
        best = max(threats, key=lambda i: scores[i])

        # SHAP values for the predicted class; the last column is the bias term.
        contributions = self.booster.predict(
            xgb.DMatrix(values, feature_names=list(NETWORK_FEATURES)),
            pred_contribs=True,
        )[0, best, :-1]
        order = np.argsort(contributions)[::-1][:TOP_FEATURES]
        top = [NETWORK_FEATURES[i] for i in order if contributions[i] > 0]
        reasons = "; ".join(f"{label(name)} {features[name]:g}" for name in top)
        return Signal(
            detector=NAME,
            version=version,
            strength=min(1.0, threat_score),
            detail=(
                f"Connections resemble {self.classes[best]} in the training data "
                f"(threat score {threat_score:.2f}). Strongest factors: "
                f"{reasons or 'a combination of features'}"
            ),
            features=tuple(top) or NETWORK_FEATURES,
            category=ThreatCategory(self.classes[best]),
        )

    def save(self, directory: Path) -> None:
        self.booster.save_model(directory / MODEL_FILE)

    @classmethod
    def load(cls, directory: Path, classes: Sequence[str]) -> Self:
        if BENIGN not in classes or len(set(classes)) != len(classes):
            raise ValueError("classifier classes are invalid")
        for name in classes:
            if name != BENIGN:
                ThreatCategory(name)  # Raises ValueError for an unknown category.
        booster = xgb.Booster()
        booster.load_model(directory / MODEL_FILE)
        booster.set_param({"nthread": 1})
        return cls(booster, tuple(classes))


def evaluate(model: ClassifierModel, test: LabelledData) -> dict[str, float]:
    """Return macro F1 over the classes in the test data, and per-class results."""
    predicted = model.predict(test.features).argmax(axis=1)
    metrics: dict[str, float] = {}
    f1_scores: list[float] = []
    for index, name in enumerate(model.classes):
        actual = test.labels == index
        if not actual.any():
            continue
        chosen = predicted == index
        hits = int((actual & chosen).sum())
        precision = hits / max(1, int(chosen.sum()))
        recall = hits / int(actual.sum())
        f1 = 2 * precision * recall / max(1e-12, precision + recall)
        f1_scores.append(f1)
        metrics[f"{name}_precision"] = round(precision, 4)
        metrics[f"{name}_recall"] = round(recall, 4)
        metrics[f"{name}_f1"] = round(f1, 4)

    benign = model.classes.index(BENIGN)
    benign_rows = test.labels == benign
    if benign_rows.any():
        # This ignores the live score threshold, so live rates will differ.
        false_alarms = float((predicted[benign_rows] != benign).mean())
        metrics["false_positive_rate"] = round(false_alarms, 4)
    metrics["macro_f1"] = round(float(np.mean(f1_scores)), 4)
    metrics["tested_classes"] = float(len(f1_scores))
    return metrics
