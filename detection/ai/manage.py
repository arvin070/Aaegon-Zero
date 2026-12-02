"""Import and manage transformer models. Run with: python -m detection.ai.manage

The evaluation file has one JSON object per line: {"text": "...", "label": "..."}. Use
data that the model was not trained on and that resembles your real content.
"""

import argparse
import hashlib
import json
import math
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from detection.ai.config import AISettings
from detection.ai.transformer import (
    CONFORMAL_ERROR,
    FEATURES,
    FORMAT_VERSION,
    MIN_AUTHORSHIP_WORDS,
    MODEL_FILE,
    TOKENIZER_FILE,
    Calibration,
    Task,
    TransformerModel,
    conformal_limit,
)
from detection.models.registry import ModelRegistry
from shared.ai import MAX_TEXT_LENGTH
from shared.logs import configure_logging

MAX_EXAMPLES = 20_000
MIN_PER_LABEL = 50  # In each half of the evaluation data, for each side.
TARGET_FALSE_POSITIVES = 0.01
MAX_FALSE_POSITIVES = 0.05
MIN_RECALL = 0.7
MIN_COVERAGE = 0.85


@dataclass(frozen=True, slots=True)
class _Example:
    text: str
    positive: bool

    @property
    def for_calibration(self) -> bool:
        # Hashing the text keeps exact duplicates in the same half.
        return hashlib.sha256(self.text.encode()).digest()[0] < 128


@dataclass(frozen=True, slots=True)
class _Scores:
    positive: list[float]
    negative: list[float]


def _read_examples(
    path: Path, labels: Sequence[str], positive: str, task: Task
) -> list[_Example]:
    examples: list[_Example] = []
    with path.open(encoding="utf-8") as file:
        for number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            if len(examples) >= MAX_EXAMPLES:
                raise SystemExit(f"Use {MAX_EXAMPLES} examples or fewer.")
            # Errors give the line number but never quote the text.
            try:
                item = json.loads(line)
                text, label = item["text"], item["label"]
            except (ValueError, KeyError, TypeError):
                raise SystemExit(
                    f"Line {number} needs a JSON object with text and label."
                ) from None
            if not isinstance(text, str) or not 0 < len(text) <= MAX_TEXT_LENGTH:
                raise SystemExit(f"Line {number} has missing or overlong text.")
            if label not in labels:
                raise SystemExit(f"Line {number} has an unknown label.")
            # The service makes no estimate for shorter text, so do not evaluate it.
            if (
                task is Task.AI_AUTHORSHIP
                and len(text.split()) < MIN_AUTHORSHIP_WORDS
            ):
                continue
            examples.append(_Example(text, label == positive))
    return examples


def _score(
    model: TransformerModel, examples: Sequence[_Example], *, average: bool
) -> _Scores:
    scores = _Scores([], [])
    for example in examples:
        score = model.predict(example.text, average=average).score
        (scores.positive if example.positive else scores.negative).append(score)
    if min(len(scores.positive), len(scores.negative)) < MIN_PER_LABEL:
        raise SystemExit(
            f"Each half of the data needs {MIN_PER_LABEL} positive and "
            f"{MIN_PER_LABEL} negative examples. Found {len(scores.positive)} and "
            f"{len(scores.negative)} in one half. Aim for at least 150 of each overall."
        )
    return scores


def _threshold(negative: Sequence[float]) -> float:
    """Return the lowest threshold that meets the false positive target."""
    allowed = math.floor(len(negative) * TARGET_FALSE_POSITIVES)
    boundary = sorted(negative, reverse=True)[allowed]
    # Scores at or above the threshold are flagged, so go just above the boundary.
    return min(1.0, math.nextafter(boundary, 2.0))


def _rate(values: Sequence[bool]) -> float:
    return round(sum(values) / len(values), 4)


def _evaluate(
    task: Task, calibration: Calibration, test: _Scores
) -> tuple[dict[str, float], bool]:
    """Return metrics from unseen examples, and whether they are good enough."""
    if task is Task.AI_AUTHORSHIP:
        positive = [calibration.labels(score) for score in test.positive]
        negative = [calibration.labels(score) for score in test.negative]
        covered = [p for p, _ in positive] + [n for _, n in negative]
        metrics = {
            "coverage": _rate(covered),
            # Human text wrongly labelled as likely AI: the most harmful mistake.
            "false_ai_rate": _rate([result == (True, False) for result in negative]),
            "decisive_rate": _rate([p != n for p, n in positive + negative]),
        }
        return metrics, (
            metrics["coverage"] >= MIN_COVERAGE
            and metrics["false_ai_rate"] <= MAX_FALSE_POSITIVES
        )
    metrics = {
        "recall": _rate([s >= calibration.threshold for s in test.positive]),
        "false_positive_rate": _rate(
            [s >= calibration.threshold for s in test.negative]
        ),
    }
    return metrics, (
        metrics["recall"] >= MIN_RECALL
        and metrics["false_positive_rate"] <= MAX_FALSE_POSITIVES
    )


def _import(registry: ModelRegistry, arguments: argparse.Namespace) -> None:
    task = Task(arguments.task)
    labels = tuple(label.strip() for label in arguments.labels.split(","))
    positive: str = arguments.positive
    if len(labels) < 2 or len(set(labels)) != len(labels) or positive not in labels:
        raise SystemExit("List each label once, in order, including --positive.")
    if task is Task.AI_AUTHORSHIP and len(labels) != 2:
        raise SystemExit("Authorship models need exactly two labels: human and AI.")

    def open_model(calibration: Calibration) -> TransformerModel:
        return TransformerModel.open(
            arguments.model,
            arguments.tokenizer,
            labels,
            positive,
            arguments.max_tokens,
            calibration,
        )

    examples = _read_examples(arguments.evaluation, labels, positive, task)
    model = open_model(Calibration())
    average = task is Task.AI_AUTHORSHIP
    fit = _score(model, [e for e in examples if e.for_calibration], average=average)
    test = _score(
        model, [e for e in examples if not e.for_calibration], average=average
    )
    calibration = Calibration(
        threshold=_threshold(fit.negative),
        positive_limit=conformal_limit([1 - score for score in fit.positive]),
        negative_limit=conformal_limit(fit.negative),
    )
    metrics, passed = _evaluate(task, calibration, test)

    def save(directory: Path) -> None:
        shutil.copyfile(arguments.model, directory / MODEL_FILE)
        shutil.copyfile(arguments.tokenizer, directory / TOKENIZER_FILE)

    version = registry.publish(
        task.value,
        save,
        feature_version=FORMAT_VERSION,
        features=FEATURES,
        classes=labels,
        metrics={
            **metrics,
            "threshold": calibration.threshold,
            "positive_limit": calibration.positive_limit,
            "negative_limit": calibration.negative_limit,
            "conformal_error": CONFORMAL_ERROR,
        },
        training={
            "checks_passed": "yes" if passed else "no",
            "positive_label": positive,
            "max_tokens": arguments.max_tokens,
            "calibration_examples": len(fit.positive) + len(fit.negative),
            "test_examples": len(test.positive) + len(test.negative),
        },
    )
    for name, value in metrics.items():
        print(f"{name}: {value:g}")
    print(
        f"Saved {task.value} {version} as inactive. Checks passed: "
        f"{'yes' if passed else 'no'}. An administrator must approve it on the "
        "dashboard's Models page."
    )
    print("These results apply only to content similar to your evaluation data.")


def _max_tokens(value: str) -> int:
    tokens = int(value)
    if not 32 <= tokens <= 512:
        raise argparse.ArgumentTypeError("must be between 32 and 512")
    return tokens


def main() -> None:
    tasks = [task.value for task in Task]
    parser = argparse.ArgumentParser(prog="detection.ai.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    importer = commands.add_parser(
        "import", help="evaluate a local ONNX model and save it as inactive"
    )
    importer.add_argument("task", choices=tasks)
    importer.add_argument(
        "--model", type=Path, required=True, help="one self-contained ONNX file"
    )
    importer.add_argument(
        "--tokenizer", type=Path, required=True, help="matching tokenizer.json"
    )
    importer.add_argument(
        "--labels", required=True, help="comma-separated, in the model's output order"
    )
    importer.add_argument(
        "--positive", required=True, help="label for injection, phishing or AI text"
    )
    importer.add_argument("--evaluation", type=Path, required=True)
    importer.add_argument("--max-tokens", type=_max_tokens, default=512)
    commands.add_parser("list-models")
    arguments = parser.parse_args()

    settings = AISettings()
    configure_logging("ai-manage", settings.log_level)
    registry = ModelRegistry(settings.ai_model_dir)
    match arguments.command:
        case "import":
            _import(registry, arguments)
        case "list-models":
            for manifest in registry.manifests():
                active = registry.active_version(manifest.name) == manifest.version
                state = "active" if active else "-"
                print(manifest.name, manifest.version, state, manifest.metrics)


if __name__ == "__main__":
    main()
