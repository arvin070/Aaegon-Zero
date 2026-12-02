"""Builds the attack graph: who could gain which access, and how.

Step likelihoods are hand-set planning estimates based on severity and exploitation
data. They are not measured success rates.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from prediction.infrastructure import (
    INTERNET,
    Asset,
    Infrastructure,
    Level,
    Vulnerability,
)

MAX_STEPS = 5000

CREDENTIAL_THEFT = 0.5  # An attacker with admin access uses an account found there.
LOCAL_PRIVILEGE = 0.3  # An attacker uses an account's local admin rights.
STOLEN_CREDENTIALS = 0.1  # Credentials stolen elsewhere are used from the internet.
MFA_FACTOR = 0.3
MITIGATED_FACTOR = 0.3


class StepKind(StrEnum):
    EXPLOIT = "exploit"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CREDENTIAL_USE = "credential_use"
    IMPLIED = "implied"  # Admin access includes user access.


@dataclass(frozen=True, slots=True)
class State:
    """Access to an asset. The internet has no access level."""

    asset: str
    level: Level | None


INTERNET_STATE = State(INTERNET, None)


@dataclass(frozen=True, slots=True)
class Estimate:
    value: float
    low: float
    high: float

    @classmethod
    def build(cls, value: float, uncertainty: float) -> "Estimate":
        value = min(0.99, max(0.01, value))
        return cls(
            value=value,
            low=max(0.005, value * (1 - uncertainty)),
            high=min(0.995, value + (1 - value) * uncertainty),
        )


CERTAIN = Estimate(1.0, 1.0, 1.0)


@dataclass(frozen=True, slots=True)
class Step:
    source: State
    target: State
    kind: StepKind
    estimate: Estimate
    quality: float  # How well the metadata supports this step, from 0 to 1.
    reference: str  # What to fix, such as a vulnerability or an account's access.
    reasons: tuple[str, ...]
    # The same details in a structured form, so that defences can target them.
    endpoint: str | None = None
    vulnerability: str | None = None
    identity: str | None = None


@dataclass(frozen=True, slots=True)
class AttackGraph:
    steps: tuple[Step, ...]
    truncated: bool

    def has_privilege_escalation(self, assets: Iterable[str]) -> bool:
        wanted = set(assets)
        return any(
            step.source.asset in wanted
            and step.source.asset == step.target.asset
            and step.target.level is Level.ADMIN
            for step in self.steps
        )

    def has_lateral_movement(self, assets: Iterable[str]) -> bool:
        wanted = set(assets)
        return any(
            step.source.asset in wanted and step.source.asset != step.target.asset
            for step in self.steps
        )


class _Reach:
    """Which sources can connect to a service, and how that is known."""

    def __init__(
        self, infrastructure: Infrastructure, observed: Iterable[tuple[str, str, str]]
    ) -> None:
        self._declared: defaultdict[str, set[tuple[str, str]]] = defaultdict(set)
        self._observed: defaultdict[tuple[str, str], set[str]] = defaultdict(set)
        for rule in infrastructure.reachability:
            for endpoint in rule.endpoints:
                self._declared[rule.target].add((endpoint, rule.source))
        for source, target, endpoint in observed:
            # Use only assets that are in the authorized metadata.
            if infrastructure.asset(source) and infrastructure.asset(target):
                self._observed[(target, endpoint)].add(source)

    def sources(self, target: str, endpoint: str) -> dict[str, bool]:
        """Map each source to whether it was only observed, not listed."""
        sources = dict.fromkeys(self._observed[(target, endpoint)], True)
        for allowed, source in self._declared[target]:
            if allowed in ("any", endpoint):
                sources[source] = False
        sources.pop(target, None)
        return sources


def exploit_likelihood(vulnerability: Vulnerability) -> tuple[float, list[str]]:
    """Return a planning estimate and the reasons for it."""
    value = 0.4 * vulnerability.cvss / 10
    reasons = [f"CVSS score {vulnerability.cvss:g}"]
    if vulnerability.epss is not None:
        # EPSS covers exploitation anywhere, not success against this system, so it
        # only raises the estimate.
        value = max(value, 0.1 + 0.8 * vulnerability.epss)
        reasons.append(f"EPSS {vulnerability.epss:.1%}")
    if vulnerability.known_exploited:
        value = max(value, 0.8)
        reasons.append("Attackers are known to use it")
    if vulnerability.mitigated:
        value *= MITIGATED_FACTOR
        reasons.append("Another control reduces the risk")
    return value, reasons


class _Builder:
    def __init__(
        self,
        infrastructure: Infrastructure,
        observed: Iterable[tuple[str, str, str]],
        today: date,
    ) -> None:
        self._infrastructure = infrastructure
        self._reach = _Reach(infrastructure, observed)
        self._age = infrastructure.review_age_days(today)
        self._stale = infrastructure.is_stale(today)
        self._steps: list[Step] = []

    def build(self) -> AttackGraph:
        for asset in self._infrastructure.assets:
            for vulnerability in asset.vulnerabilities:
                self._add_vulnerability(asset, vulnerability)
        self._add_identities()
        # If there are too many steps, keep the most likely ones.
        self._steps.sort(key=lambda step: step.estimate.value, reverse=True)
        implied = tuple(
            Step(
                source=State(asset.id, Level.ADMIN),
                target=State(asset.id, Level.USER),
                kind=StepKind.IMPLIED,
                estimate=CERTAIN,
                quality=1.0,
                reference="access level",
                reasons=("Admin access includes user access",),
            )
            for asset in self._infrastructure.assets
        )
        return AttackGraph(
            steps=(*implied, *self._steps[:MAX_STEPS]),
            truncated=len(self._steps) > MAX_STEPS,
        )

    def _add(
        self,
        source: State,
        target: State,
        kind: StepKind,
        likelihood: float,
        uncertainty: float,
        reference: str,
        reasons: Iterable[str],
        *,
        observed_only: bool = False,
        endpoint: str | None = None,
        vulnerability: str | None = None,
        identity: str | None = None,
    ) -> None:
        details = list(reasons)
        if observed_only:
            uncertainty += 0.1
            details.append("This connection was seen, but is not in the metadata")
        if self._stale:
            uncertainty += 0.2
            details.append(f"The metadata was last reviewed {self._age} days ago")
        self._steps.append(
            Step(
                source=source,
                target=target,
                kind=kind,
                estimate=Estimate.build(likelihood, uncertainty),
                quality=round(1 - uncertainty, 4),
                reference=reference,
                reasons=tuple(details),
                endpoint=endpoint,
                vulnerability=vulnerability,
                identity=identity,
            )
        )

    @staticmethod
    def _entry_state(source: str) -> State:
        return INTERNET_STATE if source == INTERNET else State(source, Level.USER)

    def _add_vulnerability(self, asset: Asset, vulnerability: Vulnerability) -> None:
        likelihood, reasons = exploit_likelihood(vulnerability)
        has_exploit_data = (
            vulnerability.epss is not None or vulnerability.known_exploited
        )
        uncertainty = 0.15 if has_exploit_data else 0.3
        reference = f"{vulnerability.id} on {asset.id}"

        if vulnerability.service is None:
            self._add(
                State(asset.id, Level.USER),
                State(asset.id, Level.ADMIN),
                StepKind.PRIVILEGE_ESCALATION,
                likelihood,
                uncertainty,
                reference,
                reasons,
                vulnerability=vulnerability.id,
            )
            return
        endpoint = asset.endpoint(vulnerability.service)
        if endpoint is None:
            return  # Already rejected when the metadata is loaded.
        for source, observed_only in self._reach.sources(asset.id, endpoint).items():
            self._add(
                self._entry_state(source),
                State(asset.id, vulnerability.grants),
                StepKind.EXPLOIT,
                likelihood,
                uncertainty,
                reference,
                [*reasons, f"{source} can reach {endpoint}"],
                observed_only=observed_only,
                endpoint=endpoint,
                vulnerability=vulnerability.id,
            )

    def _add_identities(self) -> None:
        for identity in self._infrastructure.identities:
            factor = MFA_FACTOR if identity.mfa else 1.0
            mfa = "MFA makes this harder" if identity.mfa else "MFA is not required"
            for grant in identity.grants:
                target = State(grant.asset, grant.level)
                reference = f"{identity.id} access to {grant.asset}"
                if grant.service is None:
                    # Local rights help only if the account is used on that asset.
                    if grant.asset in identity.sessions and grant.level is Level.ADMIN:
                        self._add(
                            State(grant.asset, Level.USER),
                            target,
                            StepKind.PRIVILEGE_ESCALATION,
                            LOCAL_PRIVILEGE * factor,
                            0.3,
                            reference,
                            [f"{identity.id} has local admin rights", mfa],
                            identity=identity.id,
                        )
                    continue

                asset = self._infrastructure.asset(grant.asset)
                endpoint = asset.endpoint(grant.service) if asset else None
                if endpoint is None:
                    continue
                sources = self._reach.sources(grant.asset, endpoint)
                for source, observed_only in sources.items():
                    if source == INTERNET:
                        start, likelihood = INTERNET_STATE, STOLEN_CREDENTIALS
                        origin = "Credentials could be stolen elsewhere"
                    elif source in identity.sessions:
                        start, likelihood = State(source, Level.ADMIN), CREDENTIAL_THEFT
                        origin = f"{identity.id} is used on {source}"
                    else:
                        continue
                    self._add(
                        start,
                        target,
                        StepKind.CREDENTIAL_USE,
                        likelihood * factor,
                        0.3,
                        reference,
                        [origin, mfa, f"{source} can reach {endpoint}"],
                        observed_only=observed_only,
                        endpoint=endpoint,
                        identity=identity.id,
                    )


def build_attack_graph(
    infrastructure: Infrastructure,
    observed: Iterable[tuple[str, str, str]],
    today: date,
) -> AttackGraph:
    """Build the graph. Observed connections are (source, target, endpoint)."""
    return _Builder(infrastructure, observed, today).build()
