"""Check metadata, and evaluate or train models. Run with: python -m prediction.manage

Evaluation uses stored incidents, which come from detections and may be wrong. Results
show how well a model predicts those incidents, not confirmed attacks.
"""

import argparse
import asyncio
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

import numpy as np

from backend.database import Database
from detection.features import Vector
from detection.models.registry import ModelRegistry
from prediction.baseline import StageBaseline
from prediction.config import PredictionSettings
from prediction.gnn import FEATURE_NAMES, FORMAT_VERSION, MAX_NODES
from prediction.gnn import NAME as GNN_NAME
from prediction.infrastructure import load_infrastructure
from prediction.sequences import OUTCOMES, StageSequence, StageStep, transitions
from prediction.store import load_incidents
from shared.logs import configure_logging

MIN_EVALUATION_SEQUENCES = 30
MIN_GNN_SEQUENCES = 200
MIN_GNN_TEST_TRANSITIONS = 50
BLEND_WEIGHTS = (0.25, 0.5, 0.75, 1.0)
# The GNN must reduce the baseline's log loss by at least 2% on the test data.
MAX_LOSS_RATIO = 0.98

Predictor = Callable[[Sequence[StageStep]], Vector]


@dataclass(frozen=True, slots=True)
class _Metrics:
    log_loss: float
    brier: float
    top_1: float
    top_3: float
    transitions: int


def _load_sequences(settings: PredictionSettings) -> list[StageSequence]:
    async def load() -> list[StageSequence]:
        database = Database(settings)
        try:
            active_since = datetime.now(UTC) - timedelta(
                hours=settings.correlation_hours
            )
            async with database.sessions() as session:
                incidents = await load_incidents(session, active_since)
        finally:
            await database.close()
        return [
            incident.sequence
            for incident in incidents
            if transitions(incident.sequence)
            and all(
                settings.is_authorized(alert.asset_id) for alert in incident.alerts
            )
        ]

    return asyncio.run(load())  # Already oldest first.


def _evaluate(sequences: Sequence[StageSequence], predict: Predictor) -> _Metrics:
    losses: list[float] = []
    briers: list[float] = []
    ranks: list[int] = []
    for sequence in sequences:
        for item in transitions(sequence):
            probabilities = predict(sequence.steps[: len(item.history)])
            losses.append(-float(np.log(max(probabilities[item.outcome], 1e-9))))
            actual = np.zeros(len(OUTCOMES))
            actual[item.outcome] = 1
            briers.append(float(((probabilities - actual) ** 2).sum()))
            ranks.append(int((probabilities > probabilities[item.outcome]).sum()))
    if not losses:
        raise SystemExit("The evaluation data has no stage transitions.")
    return _Metrics(
        log_loss=float(np.mean(losses)),
        brier=float(np.mean(briers)),
        top_1=float(np.mean([rank < 1 for rank in ranks])),
        top_3=float(np.mean([rank < 3 for rank in ranks])),
        transitions=len(losses),
    )


def _baseline_predictor(sequences: Sequence[StageSequence]) -> Predictor:
    baseline = StageBaseline(sequences)
    return lambda steps: baseline.probabilities([step.index for step in steps])


def _blend(baseline: Predictor, gnn: Predictor, weight: float) -> Predictor:
    return lambda steps: weight * gnn(steps) + (1 - weight) * baseline(steps)


def _print(name: str, metrics: _Metrics) -> None:
    print(
        f"{name}: log loss {metrics.log_loss:.4f}, Brier score {metrics.brier:.4f}, "
        f"top-1 {metrics.top_1:.1%}, top-3 {metrics.top_3:.1%} "
        f"({metrics.transitions} transitions)"
    )


def _check_metadata(settings: PredictionSettings) -> None:
    try:
        found = load_infrastructure(
            settings.infrastructure_file, settings.is_authorized
        )
    except (OSError, ValueError) as error:
        raise SystemExit(f"Invalid infrastructure metadata: {error}") from None
    print(
        f"Valid: version {found.version}, {len(found.assets)} assets, "
        f"{len(found.reachability)} connection rules, "
        f"{len(found.identities)} accounts."
    )
    today = datetime.now(UTC).date()
    if found.is_stale(today):
        print(f"Last reviewed {found.review_age_days(today)} days ago. Review it soon.")


def _evaluate_baseline(settings: PredictionSettings) -> None:
    sequences = _load_sequences(settings)
    if len(sequences) < MIN_EVALUATION_SEQUENCES:
        raise SystemExit(
            f"Need {MIN_EVALUATION_SEQUENCES} incidents with stage data, but found "
            f"{len(sequences)}."
        )
    # Always test on newer incidents than the ones used for learning.
    split = int(len(sequences) * 0.7)
    train, test = sequences[:split], sequences[split:]
    _print("Built-in order only", _evaluate(test, _baseline_predictor([])))
    _print("Baseline", _evaluate(test, _baseline_predictor(train)))
    print("Lower log loss and Brier scores are better; higher top-1 and top-3 are better.")
    print("This does not evaluate infrastructure adjustments, timing or attack paths.")


def _train_gnn(settings: PredictionSettings, registry: ModelRegistry) -> None:
    try:
        from prediction.gnn_train import train
    except ImportError:
        raise SystemExit(
            "PyTorch is not installed. Use the prediction-trainer image."
        ) from None

    # Cut long sequences to the steps the GNN can use, so every result covers the
    # same data.
    sequences = [
        replace(sequence, steps=sequence.steps[-MAX_NODES:])
        for sequence in _load_sequences(settings)
    ]
    if len(sequences) < MIN_GNN_SEQUENCES:
        raise SystemExit(
            f"Need {MIN_GNN_SEQUENCES} incidents with stage data, but found "
            f"{len(sequences)}. Keep using the baseline."
        )
    first, second = int(len(sequences) * 0.70), int(len(sequences) * 0.85)
    fit = sequences[:first]
    validation = sequences[first:second]
    test = sequences[second:]

    model = train(fit, validation)
    baseline = _baseline_predictor(fit)
    # Choose the blend on validation data, so that the test data stays unseen.
    weight = min(
        BLEND_WEIGHTS,
        key=lambda item: _evaluate(
            validation, _blend(baseline, model.probabilities, item)
        ).log_loss,
    )
    model = replace(model, blend_weight=weight)
    baseline_metrics = _evaluate(test, baseline)
    gnn_metrics = _evaluate(test, _blend(baseline, model.probabilities, weight))
    _print("Baseline", baseline_metrics)
    _print(f"Baseline + GNN (GNN weight {weight:g})", gnn_metrics)

    passed = (
        "yes"
        if gnn_metrics.transitions >= MIN_GNN_TEST_TRANSITIONS
        and gnn_metrics.log_loss <= baseline_metrics.log_loss * MAX_LOSS_RATIO
        else "no"
    )
    version = registry.publish(
        GNN_NAME,
        model.save,
        feature_version=FORMAT_VERSION,
        features=FEATURE_NAMES,
        classes=OUTCOMES,
        metrics={
            "blend_weight": weight,
            "test_log_loss": gnn_metrics.log_loss,
            "test_brier": gnn_metrics.brier,
            "test_top_1": gnn_metrics.top_1,
            "test_top_3": gnn_metrics.top_3,
            "baseline_test_log_loss": baseline_metrics.log_loss,
        },
        training={
            "checks_passed": passed,
            "fit_sequences": len(fit),
            "validation_sequences": len(validation),
            "test_sequences": len(test),
            "test_transitions": gnn_metrics.transitions,
        },
    )
    print(
        f"Saved {GNN_NAME} {version} as inactive. Checks passed: {passed}. "
        "An administrator must approve it on the dashboard's Models page."
    )


def main() -> None:
    parser = argparse.ArgumentParser(prog="prediction.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-metadata", help="check the infrastructure file")
    commands.add_parser("evaluate", help="test the baseline on newer stored incidents")
    commands.add_parser(
        "train-gnn", help="train the GNN, compare it with the baseline and save it as inactive"
    )
    commands.add_parser("list-models")
    arguments = parser.parse_args()

    settings = PredictionSettings()
    configure_logging("prediction-manage", settings.log_level)
    registry = ModelRegistry(settings.prediction_model_dir)
    match arguments.command:
        case "check-metadata":
            _check_metadata(settings)
        case "evaluate":
            _evaluate_baseline(settings)
        case "train-gnn":
            _train_gnn(settings, registry)
        case "list-models":
            active = registry.active_version(GNN_NAME)
            for manifest in registry.manifests():
                state = "active" if manifest.version == active else "-"
                print(manifest.name, manifest.version, state, manifest.metrics)


if __name__ == "__main__":
    main()
