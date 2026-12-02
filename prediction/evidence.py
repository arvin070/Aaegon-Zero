"""Finds where an attacker might already be, based on active incidents.

Weights are hand-set. They estimate how strongly an alert suggests that an attacker has
access, rather than only tried to get it.
"""

from collections.abc import Iterable
from datetime import datetime, timedelta

from intelligence import mitre
from intelligence.correlation import AlertFacts
from intelligence.mitre import Tactic
from prediction.attack_graph import INTERNET_STATE, Estimate, State
from prediction.infrastructure import INTERNET, Infrastructure, Level
from prediction.paths import Start

HALF_LIFE = timedelta(hours=24)
MIN_LIKELIHOOD = 0.02
ALERT_UNCERTAINTY = 0.4
INTERNET_UNCERTAINTY = 0.5

DECOY_SERVICE_DETECTORS = "rule:DECOY-1"
NO_TECHNIQUE_WEIGHT = 0.2
TACTIC_WEIGHTS = {
    Tactic.RECONNAISSANCE: 0.1,
    Tactic.CREDENTIAL_ACCESS: 0.2,  # Often failed sign-ins.
    Tactic.DISCOVERY: 0.2,  # Often someone else scanning the device.
    Tactic.DEFENSE_EVASION: 0.6,
    Tactic.INITIAL_ACCESS: 0.7,
    Tactic.EXECUTION: 0.7,
    Tactic.COMMAND_AND_CONTROL: 0.7,
    Tactic.EXFILTRATION: 0.7,
    Tactic.PERSISTENCE: 0.8,
    Tactic.PRIVILEGE_ESCALATION: 0.8,
    Tactic.LATERAL_MOVEMENT: 0.8,
    Tactic.IMPACT: 0.6,
}
# Detections for these techniques involve changes that already need admin access.
ADMIN_TECHNIQUES = frozenset(
    {"T1053.003", "T1098", "T1543.002", "T1548.001", "T1556", "T1574.006"}
)


def find_starts(
    alerts: Iterable[AlertFacts],
    infrastructure: Infrastructure,
    internet_threat: float,
    now: datetime,
) -> list[Start]:
    """Return possible starting points, keeping the strongest for each state."""
    best: dict[State, Start] = {}
    for alert in alerts:
        if infrastructure.asset(alert.asset_id) is None:
            continue
        # Contacting a decoy service is evidence about the visitor. It does not suggest
        # that the device hosting the decoy is compromised.
        if alert.detector.startswith(DECOY_SERVICE_DETECTORS):
            continue
        weight = max(
            (TACTIC_WEIGHTS[tactic] for tactic in mitre.tactics(alert.techniques)),
            default=NO_TECHNIQUE_WEIGHT,
        )
        age = max(timedelta(0), now - alert.time)
        likelihood = alert.risk / 100 * weight * 0.5 ** (age / HALF_LIFE)
        if likelihood < MIN_LIKELIHOOD:
            continue
        level = (
            Level.ADMIN if ADMIN_TECHNIQUES & set(alert.techniques) else Level.USER
        )
        state = State(alert.asset_id, level)
        current = best.get(state)
        if current is None or likelihood > current.estimate.value:
            best[state] = Start(
                state=state,
                estimate=Estimate.build(likelihood, ALERT_UNCERTAINTY),
                quality=1 - ALERT_UNCERTAINTY,
                reason=f"Active alert: {alert.title}",
            )

    starts = list(best.values())
    exposed = any(rule.source == INTERNET for rule in infrastructure.reachability)
    if exposed and internet_threat > 0:
        starts.append(
            Start(
                state=INTERNET_STATE,
                estimate=Estimate.build(internet_threat, INTERNET_UNCERTAINTY),
                quality=1 - INTERNET_UNCERTAINTY,
                reason=(
                    "Assumed chance of an attack from the internet "
                    "(AEGIS_PREDICTION_INTERNET_THREAT)"
                ),
            )
        )
    return starts
