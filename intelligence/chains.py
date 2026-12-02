"""Attack-chain reconstruction.

Steps are in time order, and only clearly related steps are linked. A chain is a
possible explanation for an analyst to check, not proof of what happened.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta

from intelligence import mitre
from intelligence.correlation import AlertFacts, Link, link, possible_path
from intelligence.graph import ThreatGraph
from intelligence.mitre import Tactic
from intelligence.model import Edge

MAX_STEPS = 50
MAX_LOOKBACK = 10


@dataclass(frozen=True, slots=True)
class Step:
    alert: AlertFacts  # The first alert in a run of repeats.
    repeats: int
    tactic: Tactic | None
    link: Link | None
    path: tuple[Edge, ...]


@dataclass(frozen=True, slots=True)
class Chain:
    steps: tuple[Step, ...]
    tactics: tuple[Tactic, ...]
    truncated: bool


def _collapse(alerts: Sequence[AlertFacts]) -> list[tuple[AlertFacts, int]]:
    """Combine consecutive repeats of one detection about the same things."""
    groups: list[tuple[AlertFacts, int]] = []
    for alert in sorted(alerts, key=lambda item: (item.time, item.alert_id)):
        if groups:
            previous, repeats = groups[-1]
            if (previous.asset_id, previous.detector, previous.entities) == (
                alert.asset_id,
                alert.detector,
                alert.entities,
            ):
                groups[-1] = (previous, repeats + 1)
                continue
        groups.append((alert, 1))
    return groups


def reconstruct(
    graph: ThreatGraph, alerts: Sequence[AlertFacts], window: timedelta
) -> Chain:
    groups = _collapse(alerts)
    truncated = len(groups) > MAX_STEPS
    if truncated:
        # Keep the highest risks, then put them back in time order.
        groups = sorted(groups, key=lambda group: group[0].risk, reverse=True)
        groups = sorted(
            groups[:MAX_STEPS], key=lambda group: (group[0].time, group[0].alert_id)
        )

    steps: list[Step] = []
    tactic: Tactic | None = None
    for alert, repeats in groups:
        best: Link | None = None
        source: AlertFacts | None = None
        for earlier in steps[-MAX_LOOKBACK:]:
            candidate = link(graph, earlier.alert, alert, window)
            # On a tie, use the most recent step.
            if candidate and (best is None or candidate.score >= best.score):
                best, source = candidate, earlier.alert
        path = possible_path(graph, source, alert) if source else None
        chosen = mitre.choose_tactic(alert.techniques, tactic)
        tactic = chosen or tactic
        steps.append(Step(alert, repeats, chosen, best, tuple(path or ())))

    ordered = dict.fromkeys(step.tactic for step in steps if step.tactic)
    return Chain(tuple(steps), tuple(ordered), truncated)
