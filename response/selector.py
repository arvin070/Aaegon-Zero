"""Suggests responses based on risk, expected benefit and disruption.

This only makes suggestions and never authorizes anything. Predictions are never used.
All weights are hand-set priorities, not measured results.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from uuid import UUID

from pydantic import ValidationError

from intelligence import mitre
from prediction.infrastructure import Criticality
from prediction.paths import IMPACT
from shared.events import (
    AuthenticationPayload,
    Contract,
    DeceptionPayload,
    DetectionPayload,
    NetworkPayload,
    NormalizedEvent,
    ProcessPayload,
    ResponseAction,
    ThreatCategory,
)
from shared.response import (
    AddressTarget,
    HostTarget,
    ProcessTarget,
    SessionTarget,
)

MIN_SCORE = 10.0
MAX_PER_ALERT = 2
# Too many possible targets means that none of them is clearly responsible.
MAX_TARGETS = 3
MIN_ISOLATION_RISK = 85.0
MIN_ISOLATION_TACTICS = 2
DISRUPTION_WEIGHT = 0.5

# Expected share of the risk that the action reduces.
EFFECT = {
    ResponseAction.BLOCK_ADDRESS: 0.6,
    ResponseAction.RESTRICT_SESSION: 0.8,
    ResponseAction.SUSPEND_PROCESS: 0.8,
    ResponseAction.ISOLATE_HOST: 0.95,
}
# Disruption on a critical asset, from 0 to 100.
DISRUPTION = {
    ResponseAction.BLOCK_ADDRESS: 15.0,
    ResponseAction.RESTRICT_SESSION: 30.0,
    ResponseAction.SUSPEND_PROCESS: 40.0,
    ResponseAction.ISOLATE_HOST: 100.0,
}

_ADDRESS_CATEGORIES = frozenset(
    {
        ThreatCategory.BRUTE_FORCE,
        ThreatCategory.CREDENTIAL_THEFT,
        ThreatCategory.DOS,
        ThreatCategory.EXPLOIT,
        ThreatCategory.MALWARE,
        ThreatCategory.RECONNAISSANCE,
    }
)
_PROCESS_CATEGORIES = frozenset(
    {
        ThreatCategory.EXPLOIT,
        ThreatCategory.MALWARE,
        ThreatCategory.RECONNAISSANCE,
    }
)


@dataclass(frozen=True, slots=True)
class IncidentFacts:
    id: UUID
    risk: float
    techniques: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Candidate:
    action: ResponseAction
    target: Contract
    risk: float
    score: float
    reasons: tuple[str, ...]


def _addresses(
    evidence: Iterable[NormalizedEvent],
) -> set[IPv4Address | IPv6Address]:
    found: set[IPv4Address | IPv6Address] = set()
    for event in evidence:
        match event.event.payload:
            case NetworkPayload() as payload:
                found.add(
                    payload.source_ip
                    if payload.direction == "inbound"
                    else payload.destination_ip
                )
            case AuthenticationPayload() | DeceptionPayload() as payload:
                if payload.source_ip is not None:
                    found.add(payload.source_ip)
    return {
        address
        for address in found
        if not (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
        )
    }


def _targets(
    payload: DetectionPayload, evidence: Sequence[NormalizedEvent]
) -> list[tuple[ResponseAction, Contract, str]]:
    found: list[tuple[ResponseAction, Contract, str]] = []
    addresses = _addresses(evidence)
    if payload.category in _ADDRESS_CATEGORIES and 0 < len(addresses) <= MAX_TARGETS:
        found += [
            (
                ResponseAction.BLOCK_ADDRESS,
                AddressTarget(address=address),
                f"{address} is in the alert's direct evidence",
            )
            for address in addresses
        ]

    processes: dict[tuple[int, int], tuple[ProcessTarget, str]] = {}
    sessions: dict[tuple[str, str], SessionTarget] = {}
    for event in evidence:
        item = event.event.payload
        try:
            if (
                isinstance(item, ProcessPayload)
                and item.action == "started"
                and payload.category in _PROCESS_CATEGORIES
                and item.start_ticks is not None
                and item.boot_id is not None
            ):
                target = ProcessTarget(
                    pid=item.pid, start_ticks=item.start_ticks, boot_id=item.boot_id
                )
                name = item.executable.rsplit("/", 1)[-1][:64]
                processes[(item.pid, item.start_ticks)] = (target, name)
            elif (
                isinstance(item, AuthenticationPayload)
                and item.outcome == "success"
                and item.method.startswith("ssh:")
                and item.source_ip is not None
            ):
                sessions[(item.username, str(item.source_ip))] = SessionTarget(
                    username=item.username, source_ip=item.source_ip
                )
        except ValidationError:
            continue  # This evidence does not identify a safe, exact target.
    if len(processes) <= MAX_TARGETS:
        found += [
            (
                ResponseAction.SUSPEND_PROCESS,
                target,
                f"Process {target.pid} ({name}) is in the alert's direct evidence",
            )
            for target, name in processes.values()
        ]
    if len(sessions) <= MAX_TARGETS:
        found += [
            (
                ResponseAction.RESTRICT_SESSION,
                target,
                "A suspicious remote login is in the alert's direct evidence",
            )
            for target in sessions.values()
        ]
    return found


def select(
    payload: DetectionPayload,
    evidence: Sequence[NormalizedEvent],
    incident: IncidentFacts | None,
    criticality: Criticality | None,
) -> list[Candidate]:
    """Return the best suggestions for an alert, highest score first."""
    risk = payload.risk_score
    options: list[tuple[ResponseAction, Contract, float, str]] = []
    # Other detectors attach a sample of activity, which is too broad to pick a target.
    if payload.detector.startswith("rule:"):
        options = [
            (action, target, risk, reason)
            for action, target, reason in _targets(payload, evidence)
        ]
    if (
        incident is not None
        and incident.risk >= MIN_ISOLATION_RISK
        and len(mitre.tactics(incident.techniques)) >= MIN_ISOLATION_TACTICS
    ):
        options.append(
            (
                ResponseAction.ISOLATE_HOST,
                HostTarget(),
                incident.risk,
                f"A linked incident has risk {incident.risk:g} and several possible "
                "attack stages",
            )
        )

    # Treat an unlisted asset as critical, because its importance is unknown.
    impact = IMPACT[criticality] if criticality else 1.0
    candidates: list[Candidate] = []
    for action, target, action_risk, reason in options:
        benefit = action_risk * EFFECT[action]
        disruption = DISRUPTION[action] * impact
        score = round(benefit - DISRUPTION_WEIGHT * disruption, 2)
        if score < MIN_SCORE:
            continue
        candidates.append(
            Candidate(
                action=action,
                target=target,
                risk=action_risk,
                score=score,
                reasons=(
                    f"{payload.title} ({payload.detector}, risk {risk:g})",
                    reason,
                    f"Expected benefit {benefit:.1f}, estimated disruption "
                    f"{disruption:.1f}",
                ),
            )
        )
    candidates.sort(key=lambda item: (-item.score, item.action.value))
    return candidates[:MAX_PER_ALERT]
