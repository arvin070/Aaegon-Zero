"""Small transformer classifiers, run locally with ONNX Runtime.

The service only uses local model files. Import models only from sources you trust:
native code reads them, and checksums only show that they have not changed since.
"""

import logging
import math
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Self

import numpy as np
import onnxruntime as ort
from numpy.typing import NDArray
from tokenizers import Tokenizer

from detection.models.registry import Manifest, ModelRegistry

logger = logging.getLogger(__name__)
# Compose also turns this off, before the library loads.
ort.disable_telemetry_events()

FORMAT_VERSION = "onnx-1"
FEATURES = ("text",)
MODEL_FILE = "model.onnx"
TOKENIZER_FILE = "tokenizer.json"
MAX_CHUNKS = 16
CHUNK_OVERLAP = 64
THREADS = 2
# Below this length, authorship estimates are too unreliable to give.
MIN_AUTHORSHIP_WORDS = 100
CONFORMAL_ERROR = 0.1

_INPUTS = frozenset({"input_ids", "attention_mask", "token_type_ids"})


class Task(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    PHISHING = "phishing"
    AI_AUTHORSHIP = "ai_authorship"


@dataclass(frozen=True, slots=True)
class Prediction:
    score: float  # Model output for the positive label. Not a calibrated probability.
    complete: bool


@dataclass(frozen=True, slots=True)
class Calibration:
    """Values chosen using labelled evaluation data."""

    threshold: float = 1.0
    # Largest allowed (1 - score of the true label) for each label.
    positive_limit: float = 1.0
    negative_limit: float = 1.0

    def labels(self, score: float) -> tuple[bool, bool]:
        """Return whether the positive and negative labels are possible answers."""
        return 1 - score <= self.positive_limit, score <= self.negative_limit


def conformal_limit(errors: Sequence[float]) -> float:
    """Split-conformal limit: the true label is included at about 1 - CONFORMAL_ERROR.

    This assumes new text is similar to the evaluation data.
    """
    rank = math.ceil((len(errors) + 1) * (1 - CONFORMAL_ERROR))
    return sorted(errors)[rank - 1] if rank <= len(errors) else 1.0


def _providers(device: str) -> list[str | tuple[str, dict[str, int]]]:
    if device == "cuda" and "CUDAExecutionProvider" in ort.get_available_providers():
        # Loads the CUDA libraries installed with ONNX Runtime.
        ort.preload_dlls()
        # Leaves most of a 4 GB card, such as an RTX 3050, for other uses.
        limit = {"gpu_mem_limit": 1536 * 1024 * 1024}
        return [("CUDAExecutionProvider", limit), "CPUExecutionProvider"]
    return ["CPUExecutionProvider"]


class TransformerModel:
    def __init__(
        self,
        session: ort.InferenceSession,
        tokenizer: Tokenizer,
        labels: Sequence[str],
        positive: str,
        calibration: Calibration,
    ) -> None:
        self._session = session
        self._tokenizer = tokenizer
        self._label_count = len(labels)
        self._positive = list(labels).index(positive)
        self._inputs = [model_input.name for model_input in session.get_inputs()]
        unknown = set(self._inputs) - _INPUTS
        if unknown or "input_ids" not in self._inputs:
            raise ValueError("unsupported model inputs")
        self.calibration = calibration

    @classmethod
    def open(
        cls,
        model: Path,
        tokenizer: Path,
        labels: Sequence[str],
        positive: str,
        max_tokens: int,
        calibration: Calibration,
        device: str = "cpu",
    ) -> Self:
        options = ort.SessionOptions()
        options.intra_op_num_threads = THREADS
        options.inter_op_num_threads = 1
        session = ort.InferenceSession(
            str(model), sess_options=options, providers=_providers(device)
        )
        loaded = Tokenizer.from_file(str(tokenizer))
        loaded.no_padding()
        loaded.enable_truncation(max_tokens, stride=min(CHUNK_OVERLAP, max_tokens // 4))
        return cls(session, loaded, labels, positive, calibration)

    def predict(self, text: str, *, average: bool) -> Prediction:
        """Score overlapping chunks, returning the highest score or the average.

        The highest score stops harmless padding from hiding one harmful section.
        """
        first = self._tokenizer.encode(text)
        chunks = [first, *first.overflowing]
        complete = len(chunks) <= MAX_CHUNKS
        if not complete:
            # Spread the limit across the text instead of checking only the start.
            indexes = np.linspace(0, len(chunks) - 1, MAX_CHUNKS).round().astype(int)
            chunks = [chunks[index] for index in indexes]

        scores: list[float] = []
        for chunk in chunks:
            values = {
                "input_ids": chunk.ids,
                "attention_mask": chunk.attention_mask,
                "token_type_ids": chunk.type_ids,
            }
            feed = {
                name: np.array([values[name]], dtype=np.int64) for name in self._inputs
            }
            logits: NDArray[np.float64] = np.asarray(
                self._session.run(None, feed)[0], dtype=np.float64
            )
            if logits.shape != (1, self._label_count) or not np.isfinite(logits).all():
                raise ValueError("unexpected model output")
            exponent = np.exp(logits[0] - logits[0].max())
            scores.append(float(exponent[self._positive] / exponent.sum()))
        score = sum(scores) / len(scores) if average else max(scores)
        return Prediction(min(1.0, max(0.0, score)), complete)


def load(
    directory: Path, manifest: Manifest, device: str = "cpu"
) -> TransformerModel:
    if (manifest.feature_version, manifest.features) != (FORMAT_VERSION, FEATURES):
        raise ValueError("unsupported model format")
    return TransformerModel.open(
        directory / MODEL_FILE,
        directory / TOKENIZER_FILE,
        manifest.classes,
        str(manifest.training["positive_label"]),
        int(manifest.training["max_tokens"]),
        Calibration(
            threshold=manifest.metrics["threshold"],
            positive_limit=manifest.metrics["positive_limit"],
            negative_limit=manifest.metrics["negative_limit"],
        ),
        device,
    )


class TransformerSet:
    """The active model for each task. Every task is optional."""

    def __init__(self, registry: ModelRegistry, device: str = "cpu") -> None:
        self._registry = registry
        self._device = device
        self._models: dict[Task, tuple[str, TransformerModel]] = {}
        self._failed: set[Task] = set()

    def refresh(self) -> None:
        """Load newly activated versions; if one fails, keep the current model."""
        for task in Task:
            try:
                version = self._registry.active_version(task.value)
                current = self._models.get(task)
                if version is not None and (current is None or current[0] != version):
                    directory, manifest = self._registry.verify(task.value, version)
                    self._models[task] = (
                        version,
                        load(directory, manifest, self._device),
                    )
                    logger.info(
                        "transformer_loaded",
                        extra={"task": task.value, "version": version},
                    )
                self._failed.discard(task)
            except Exception:
                self._failed.add(task)
                logger.exception("transformer_load_failed", extra={"task": task.value})

    def get(self, task: Task) -> tuple[str, TransformerModel] | None:
        return self._models.get(task)

    def failed(self, task: Task) -> bool:
        """Whether an activated model could not be loaded."""
        return task in self._failed
