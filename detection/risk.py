"""Explainable risk scoring: risk = 100 x impact x confidence."""

from collections.abc import Sequence
from dataclasses import dataclass

from shared.events import RiskFactor, Severity, ThreatCategory

# How much each detector is trusted when its signal is at full strength. These are
# hand-set weights, not measured accuracy.
RELIABILITY = {
    "baseline": 0.6,
    "isolation_forest": 0.5,
    "autoencoder": 0.5,
    "classifier": 0.7,
}
# Anomaly detectors look at the same data, so agreement between them is weak extra
# evidence. Each one after the strongest adds only this much.
AGREEMENT = 0.1
ANOMALY_DETECTORS = frozenset({"baseline", "isolation_forest", "autoencoder"})

IMPACT = {
    ThreatCategory.ANOMALY: 0.6,
    ThreatCategory.RECONNAISSANCE: 0.5,
    ThreatCategory.BRUTE_FORCE: 0.7,
    ThreatCategory.DOS: 0.8,
    ThreatCategory.EXPLOIT: 0.9,
    ThreatCategory.MALWARE: 0.95,
    ThreatCategory.PERSISTENCE: 0.8,
    ThreatCategory.PRIVILEGE_ESCALATION: 0.9,
    ThreatCategory.PROMPT_INJECTION: 0.8,
    ThreatCategory.UNAUTHORIZED_AI_ACTION: 0.85,
    ThreatCategory.MALICIOUS_AUTOMATION: 0.75,
    ThreatCategory.DATA_LEAKAGE: 0.85,
    ThreatCategory.PHISHING: 0.8,
    ThreatCategory.MALICIOUS_CODE: 0.9,
    ThreatCategory.CREDENTIAL_THEFT: 0.95,
}

_SEVERITY_LEVELS = (
    (85.0, Severity.CRITICAL),
    (65.0, Severity.HIGH),
    (40.0, Severity.MEDIUM),
    (20.0, Severity.LOW),
)
MIN_ALERT_RISK = 20.0


def severity_for(risk: float) -> Severity:
    return next(
        (severity for minimum, severity in _SEVERITY_LEVELS if risk >= minimum),
        Severity.INFO,
    )


@dataclass(frozen=True, slots=True)
class Signal:
    """A detector that fired on a window."""

    detector: str
    version: str
    strength: float  # 0 to 1; anomaly detectors fire at 0.5.
    detail: str
    features: tuple[str, ...]  # The features that contributed most, strongest first.
    category: ThreatCategory = ThreatCategory.ANOMALY


@dataclass(frozen=True, slots=True)
class Assessment:
    category: ThreatCategory
    confidence: float
    risk: float
    factors: tuple[RiskFactor, ...]
    signals: tuple[Signal, ...]


def combine(weights: Sequence[float]) -> tuple[float, list[float]]:
    """Return combined confidence and how much each piece of evidence adds to it.

    Each one claims a share of the remaining doubt, so the total never exceeds 1.
    """
    doubt = 1.0
    shares: list[float] = []
    for weight in weights:
        share = doubt * weight
        doubt -= share
        shares.append(share)
    return 1.0 - doubt, shares


def assess(signals: Sequence[Signal]) -> Assessment | None:
    """Combine signals, recording how many risk points each one adds."""
    if not signals:
        return None
    weighted = sorted(
        ((signal, RELIABILITY[signal.detector] * signal.strength) for signal in signals),
        key=lambda pair: pair[1],
        reverse=True,
    )
    category = next(
        (
            signal.category
            for signal, _ in weighted
            if signal.category is not ThreatCategory.ANOMALY
        ),
        ThreatCategory.ANOMALY,
    )
    impact = IMPACT[category]

    anomaly_seen = False
    weights: list[float] = []
    for signal, weight in weighted:
        if signal.detector in ANOMALY_DETECTORS:
            if anomaly_seen:
                weight = min(weight, AGREEMENT)
            anomaly_seen = True
        weights.append(weight)
    confidence, shares = combine(weights)
    return Assessment(
        category=category,
        confidence=round(confidence, 4),
        risk=round(100 * impact * confidence, 2),
        factors=tuple(
            RiskFactor(
                name=signal.detector,
                contribution=round(100 * impact * share, 2),
                detail=signal.detail[:1024],
            )
            for (signal, _), share in zip(weighted, shares, strict=True)
        ),
        signals=tuple(signal for signal, _ in weighted),
    )
