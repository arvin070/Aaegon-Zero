"""Train the threat classifier, and list models. Run: python -m detection.manage

New models stay inactive until an administrator approves them. Anomaly models are
retrained by the learning service.
"""

import argparse
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

import numpy as np

from detection.config import DetectionSettings
from detection.datasets import DatasetError, LabelledWindow, Split, load_windows
from detection.features import (
    FEATURE_VERSION,
    NETWORK_FEATURES,
    to_vector,
)
from detection.models import classifier
from detection.models.classifier import (
    BENIGN,
    MIN_CONNECTIONS,
    ClassifierModel,
    LabelledData,
    evaluate,
)
from detection.models.loader import MODEL_NAMES
from detection.models.registry import ModelRegistry
from shared.logs import configure_logging

MIN_CLASS_WINDOWS = 20

def _select(
    windows: Sequence[LabelledWindow], split: Split, classes: Sequence[str]
) -> LabelledData:
    chosen = [w for w in windows if w.split == split and w.label in classes]
    if not chosen:
        raise SystemExit(f"The {split} split is empty. Use more of the dataset.")
    return LabelledData(
        np.stack([to_vector(w.features, NETWORK_FEATURES) for w in chosen]),
        np.array([classes.index(w.label) for w in chosen], dtype=np.int64),
    )


def _train_classifier(
    registry: ModelRegistry, cic: Path | None, unsw: Path | None, min_macro_f1: float
) -> None:
    if cic is None and unsw is None:
        raise SystemExit("Provide --cic, --unsw or both.")
    try:
        windows = load_windows(cic, unsw, MIN_CONNECTIONS)
    except (DatasetError, OSError) as error:
        raise SystemExit(str(error)) from None

    counts = Counter(w.label for w in windows if w.split == "train")
    classes = tuple(
        sorted(name for name, n in counts.items() if n >= MIN_CLASS_WINDOWS)
    )
    if BENIGN not in classes or len(classes) < 2:
        raise SystemExit(
            f"Need {MIN_CLASS_WINDOWS} or more training windows for benign traffic "
            f"and at least one attack type. Found: {dict(counts)}"
        )
    if skipped := sorted({w.label for w in windows} - set(classes)):
        print(f"Skipped classes with too little training data: {', '.join(skipped)}")

    train, validation, test = (
        _select(windows, split, classes) for split in ("train", "validation", "test")
    )
    model = ClassifierModel.train(train, validation, classes)
    metrics = evaluate(model, test)
    passed = (
        "yes"
        if metrics["macro_f1"] >= min_macro_f1
        and int(metrics["tested_classes"]) == len(classes)
        else "no"
    )
    version = registry.publish(
        classifier.NAME,
        model.save,
        feature_version=FEATURE_VERSION,
        features=NETWORK_FEATURES,
        classes=classes,
        metrics=metrics,
        training={
            "checks_passed": passed,
            "cic_ids2017": "yes" if cic else "no",
            "unsw_nb15": "yes" if unsw else "no",
            "train_windows": len(train.labels),
            "validation_windows": len(validation.labels),
            "test_windows": len(test.labels),
        },
    )
    for name, value in metrics.items():
        print(f"{name}: {value:g}")

    print(
        f"Saved {classifier.NAME} {version} as inactive. Checks passed: {passed}. "
        "An administrator must approve it on the dashboard's Models page."
    )
    print("These results are for the datasets. Expect different results on live data.")


def _list_models(registry: ModelRegistry) -> None:
    active = {name: registry.active_version(name) for name in MODEL_NAMES}
    for manifest in registry.manifests():
        state = "active" if active.get(manifest.name) == manifest.version else "-"
        compatible = (
            "compatible"
            if manifest.feature_version == FEATURE_VERSION
            else "incompatible"
        )
        print(manifest.name, manifest.version, state, compatible, manifest.metrics)


def _ratio(value: str) -> float:
    ratio = float(value)
    if not 0 <= ratio <= 1:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return ratio


def main() -> None:
    parser = argparse.ArgumentParser(prog="detection.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    threat = commands.add_parser(
        "train-classifier", help="train XGBoost on public datasets"
    )
    threat.add_argument("--cic", type=Path, help="GeneratedLabelledFlows CSV directory")
    threat.add_argument("--unsw", type=Path, help="UNSW-NB15_1-4.csv directory")
    threat.add_argument("--min-macro-f1", type=_ratio, default=0.6)
    commands.add_parser("list-models")
    arguments = parser.parse_args()

    settings = DetectionSettings()
    configure_logging("detection-manage", settings.log_level)
    registry = ModelRegistry(settings.model_dir)
    match arguments.command:
        case "train-classifier":
            _train_classifier(
                registry, arguments.cic, arguments.unsw, arguments.min_macro_f1
            )
        case "list-models":
            _list_models(registry)


if __name__ == "__main__":
    main()
