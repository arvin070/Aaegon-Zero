"""Turns each incident's alerts into a timed sequence of attack stages."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import IntEnum
from uuid import UUID

from intelligence import mitre
from intelligence.correlation import AlertFacts
from intelligence.mitre import Tactic

MAX_STEP_ALERTS = 10

# What can happen next: a different tactic, or no further stage.
NO_STAGE = "none"
OUTCOMES: tuple[str, ...] = (*(tactic.value for tactic in Tactic), NO_STAGE)
OUTCOME_INDEX = {outcome: index for index, outcome in enumerate(OUTCOMES)}
NO_STAGE_INDEX = OUTCOME_INDEX[NO_STAGE]


class DetectorType(IntEnum):
    RULE = 0
    BEHAVIOURAL = 1
    AI = 2


@dataclass(frozen=True, slots=True)
class StageStep:
    """Consecutive alerts at the same stage, combined."""

    tactic: Tactic
    time: datetime  # When the stage started.
    asset_id: str
    risk: float
    detector: DetectorType
    entities: frozenset[UUID]
    alert_ids: tuple[UUID, ...]

    @property
    def index(self) -> int:
        return OUTCOME_INDEX[self.tactic.value]


@dataclass(frozen=True, slots=True)
class StageSequence:
    incident_id: UUID
    steps: tuple[StageStep, ...]
    # Whether the incident is inactive. An active incident may still get another stage,
    # so it is never counted as having no next stage.
    ended: bool


@dataclass(frozen=True, slots=True)
class Transition:
    history: tuple[int, ...]  # Stage indexes up to this point.
    outcome: int
    gap: timedelta | None  # None if there was no next stage.


def _detector_type(detector: str) -> DetectorType:
    if detector.startswith("rule:"):
        return DetectorType.RULE
    return DetectorType.AI if detector.startswith("ai:") else DetectorType.BEHAVIOURAL


def build_sequence(
    incident_id: UUID, alerts: Sequence[AlertFacts], *, ended: bool
) -> StageSequence:
    """Build the sequence. Alerts without a known MITRE technique are left out."""
    steps: list[StageStep] = []
    for alert in sorted(alerts, key=lambda item: (item.time, item.alert_id)):
        previous = steps[-1] if steps else None
        tactic = mitre.choose_tactic(
            alert.techniques, previous.tactic if previous else None
        )
        if tactic is None:
            continue
        entities = frozenset(alert.entities)
        if previous is not None and previous.tactic is tactic:
            steps[-1] = StageStep(
                tactic=tactic,
                time=previous.time,
                asset_id=alert.asset_id,
                risk=max(previous.risk, alert.risk),
                detector=previous.detector,
                entities=previous.entities | entities,
                alert_ids=(*previous.alert_ids, alert.alert_id)[-MAX_STEP_ALERTS:],
            )
            continue
        steps.append(
            StageStep(
                tactic=tactic,
                time=alert.time,
                asset_id=alert.asset_id,
                risk=alert.risk,
                detector=_detector_type(alert.detector),
                entities=entities,
                alert_ids=(alert.alert_id,),
            )
        )
    return StageSequence(incident_id, tuple(steps), ended)


def transitions(sequence: StageSequence) -> list[Transition]:
    indexes = tuple(step.index for step in sequence.steps)
    results = [
        Transition(
            history=indexes[: position + 1],
            outcome=later.index,
            gap=later.time - earlier.time,
        )
        for position, (earlier, later) in enumerate(
            zip(sequence.steps, sequence.steps[1:], strict=False)
        )
    ]
    if sequence.ended and indexes:
        results.append(Transition(indexes, NO_STAGE_INDEX, None))
    return results
