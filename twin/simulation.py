"""Abstract attack simulation. Attack steps are only probabilities and delays.

Each run decides which steps would succeed, how long they would take, when the attacker
would be detected, and whether the response would stop them. All delays, detection rates
and decoy rates are hand-set assumptions, not measurements.
"""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from typing import Literal

import numpy as np
from numpy.typing import NDArray

from prediction.attack_graph import (
    AttackGraph,
    State,
    Step,
    StepKind,
    build_attack_graph,
)
from prediction.infrastructure import (
    INTERNET,
    Criticality,
    Infrastructure,
    Level,
)
from prediction.paths import IMPACT, USER_IMPACT, Start
from prediction.schemas import Range
from twin.actions import PlaceDecoy, TwinCase
from twin.schemas import (
    AssetOutcome,
    Metrics,
    ProgressEvent,
    Scenario,
    TimelinePoint,
)

Floats = NDArray[np.float32]
Booleans = NDArray[np.bool_]
Bound = Literal["value", "low", "high"]
BOUNDS: tuple[Bound, ...] = ("value", "low", "high")

TIMELINE_POINTS = 9
# Average hours for each type of step.
STEP_HOURS = {
    StepKind.EXPLOIT: 4.0,
    StepKind.PRIVILEGE_ESCALATION: 2.0,
    StepKind.CREDENTIAL_USE: 1.0,
}
# Chance of noticing an attacker after they first reach an asset.
MONITORED_DETECTION = 0.35
UNMONITORED_DETECTION = 0.05
DETECTION_HOURS = 1.0
DECOY_CONTACT = {"credential": 0.5, "service": 0.4}
DECOY_HOURS = 2.0


class Draws:
    """Repeatable random numbers, based on what each one is used for.

    The same step gets the same numbers in every strategy. Differences between
    strategies then come from the defences, not from chance.
    """

    def __init__(self, seed: int, runs: int) -> None:
        self._seed = seed
        self.runs = runs
        self._cache: dict[str, Floats] = {}

    def uniform(self, key: str) -> Floats:
        values = self._cache.get(key)
        if values is None:
            digest = hashlib.sha256(key.encode()).digest()
            generator = np.random.default_rng(
                [self._seed, int.from_bytes(digest[:8], "big")]
            )
            values = generator.random(self.runs, dtype=np.float32)
            self._cache[key] = values
        return values

    def hours(self, key: str, mean: float) -> Floats:
        """Draw exponential delays with the given average."""
        delays = -mean * np.log1p(-self.uniform(f"{key}:hours"))
        return delays.astype(np.float32)


@dataclass(frozen=True, slots=True)
class PreparedCase:
    infrastructure: Infrastructure
    graph: AttackGraph
    decoys: tuple[PlaceDecoy, ...]
    # Assets an attacker could use to reach each service decoy.
    decoy_sources: dict[str, tuple[str, ...]]
    monitored: frozenset[str]
    starts: tuple[Start, ...]


@dataclass(frozen=True, slots=True)
class _Move:
    step: Step
    hours: Floats  # Infinity in runs where the step fails.


@dataclass(frozen=True, slots=True)
class Outcome:
    case: PreparedCase
    horizon: float
    moves: tuple[_Move, ...]
    states: dict[State, int]
    arrivals: Floats  # states x runs: hour of arrival, or infinity
    detected_at: Floats  # Includes decoys.
    decoy_at: Floats
    stopped_at: Floats

    def reached(self, state: State, hour: float | None = None) -> Booleans:
        end = np.minimum(self.stopped_at, self.horizon if hour is None else hour)
        return self.arrivals[self.states[state]] <= end

    def detected(self, hour: float | None = None) -> Booleans:
        # Ending the attack cannot hide a detection that already happened.
        return self.detected_at <= (self.horizon if hour is None else hour)

    def risk(self, hour: float | None = None) -> NDArray[np.float64]:
        """Return the impact from 0 to 100 in each run."""
        safe = np.ones(self.arrivals.shape[1])
        for asset in self.case.infrastructure.assets:
            impact = IMPACT[asset.criticality]
            user = self.reached(State(asset.id, Level.USER), hour)
            admin = self.reached(State(asset.id, Level.ADMIN), hour)
            safe *= 1 - np.where(admin, impact, np.where(user, impact * USER_IMPACT, 0))
        return 100 * (1 - safe)

    def assets_reached(self, hour: float | None = None) -> float:
        # Admin access includes user access, so user access covers both.
        return float(
            sum(
                self.reached(State(asset.id, Level.USER), hour).mean()
                for asset in self.case.infrastructure.assets
            )
        )


def prepare_case(
    case: TwinCase,
    starts: Sequence[Start],
    monitored: frozenset[str],
    as_of: date,
) -> PreparedCase:
    sources: dict[str, set[str]] = {
        decoy.asset: set() for decoy in case.decoys if decoy.decoy == "service"
    }
    links = [(r.source, r.target) for r in case.infrastructure.reachability]
    links += [(source, target) for source, target, _ in case.observed]
    for source, target in links:
        # Internet scans would reach an exposed decoy all the time, which would not
        # show that an attacker is inside. Only count sources inside the network.
        if target in sources and source != INTERNET:
            sources[target].add(source)
    return PreparedCase(
        infrastructure=case.infrastructure,
        # Sorting keeps the results the same each time.
        graph=build_attack_graph(case.infrastructure, sorted(case.observed), as_of),
        decoys=case.decoys,
        decoy_sources={key: tuple(sorted(value)) for key, value in sources.items()},
        monitored=monitored,
        starts=tuple(starts),
    )


def _state_key(state: State) -> str:
    return f"{state.asset}/{state.level.value if state.level else 'none'}"


def _step_key(step: Step) -> str:
    # Leaves out details that a defence can change, such as likelihood.
    return (
        f"step:{step.kind.value}:{step.reference}:{step.endpoint}:"
        f"{_state_key(step.source)}:{_state_key(step.target)}"
    )


def simulate(
    case: PreparedCase, scenario: Scenario, draws: Draws, bound: Bound
) -> Outcome:
    runs = draws.runs
    all_states = [
        State(asset.id, level) for asset in case.infrastructure.assets for level in Level
    ]
    all_states += [start.state for start in case.starts]
    all_states += [s for step in case.graph.steps for s in (step.source, step.target)]
    states = {state: index for index, state in enumerate(dict.fromkeys(all_states))}

    arrivals = np.full((len(states), runs), np.inf, dtype=np.float32)
    for start in case.starts:
        present = draws.uniform(f"start:{_state_key(start.state)}") < getattr(
            start.estimate, bound
        )
        arrivals[states[start.state], present] = 0
    starting = arrivals == 0

    moves: list[_Move] = []
    for step in case.graph.steps:
        if step.kind is StepKind.IMPLIED:
            hours = np.zeros(runs, dtype=np.float32)
        else:
            key = _step_key(step)
            succeeds = draws.uniform(f"{key}:success") < getattr(step.estimate, bound)
            delay = draws.hours(key, STEP_HOURS[step.kind])
            hours = np.where(succeeds, delay, np.float32(np.inf))
        moves.append(_Move(step, hours))

    # Find the earliest arrival at every state, as in a shortest-path search.
    for _ in range(len(states)):
        changed = False
        for move in moves:
            candidate = arrivals[states[move.step.source]] + move.hours
            target = arrivals[states[move.step.target]]
            if (candidate < target).any():
                np.minimum(target, candidate, out=target)
                changed = True
        if not changed:
            break

    detected_at = np.full(runs, np.inf, dtype=np.float32)
    for asset in case.infrastructure.assets:
        indexes = [states[State(asset.id, level)] for level in Level]
        rate = (
            MONITORED_DETECTION
            if asset.id in case.monitored
            else UNMONITORED_DETECTION
        )
        key = f"detection:{asset.id}"
        noticed = draws.uniform(key) < rate
        # Starting access does not trigger detection. An existing alert does not prove
        # that a response is under way.
        noticed &= ~starting[indexes].any(axis=0)
        at = arrivals[indexes].min(axis=0) + draws.hours(key, DETECTION_HOURS)
        detected_at = np.minimum(detected_at, np.where(noticed, at, np.inf))

    decoy_at = np.full(runs, np.inf, dtype=np.float32)
    for decoy in case.decoys:
        if decoy.decoy == "credential":
            nearby = [State(decoy.asset, Level.ADMIN)]
        else:
            nearby = [
                State(source, Level.USER) for source in case.decoy_sources[decoy.asset]
            ]
        if not nearby:
            continue
        key = f"decoy:{decoy.decoy}:{decoy.asset}"
        contacted = draws.uniform(key) < DECOY_CONTACT[decoy.decoy]
        first = arrivals[[states[state] for state in nearby]].min(axis=0)
        at = first + draws.hours(key, DECOY_HOURS)
        decoy_at = np.minimum(decoy_at, np.where(contacted, at, np.inf))
    detected_at = np.minimum(detected_at, decoy_at).astype(np.float32)

    responds = draws.uniform("response") < scenario.response_effectiveness
    stopped_at = np.where(
        responds, detected_at + scenario.response_delay_hours, np.inf
    ).astype(np.float32)
    # An attacker who has been stopped cannot contact a decoy later.
    decoy_at = np.where(decoy_at <= stopped_at, decoy_at, np.inf).astype(np.float32)
    return Outcome(
        case=case,
        horizon=float(scenario.horizon_hours),
        moves=tuple(moves),
        states=states,
        arrivals=arrivals,
        detected_at=detected_at,
        decoy_at=decoy_at,
        stopped_at=stopped_at,
    )


def round_result(value: float) -> float:
    """Round a value that can be negative.

    Adding 0.0 turns -0.0 into 0.0. PostgreSQL does the same when it saves JSON, so
    otherwise the saved result would no longer match its hash.
    """
    return round(value, 4) + 0.0


def make_range(values: Sequence[float]) -> Range:
    """Build a range from the value, low and high simulations, in that order.

    Detection depends on what the attacker does, so more likely attack steps can
    sometimes lower the risk. The range therefore uses the lowest and highest results.
    """
    rounded = [round_result(value) for value in values]
    return Range(value=rounded[0], low=min(rounded), high=max(rounded))


def summarize(outcomes: Sequence[Outcome]) -> Metrics:
    """Summarize the value, low and high simulations, in that order."""
    main = outcomes[0]
    assets = main.case.infrastructure.assets
    key_access = np.zeros(main.arrivals.shape[1], dtype=bool)
    for asset in assets:
        if asset.criticality in (Criticality.HIGH, Criticality.CRITICAL):
            key_access |= main.reached(State(asset.id, Level.USER))
    return Metrics(
        risk=make_range([float(outcome.risk().mean()) for outcome in outcomes]),
        expected_assets_reached=round(main.assets_reached(), 4),
        key_asset_access=round(float(key_access.mean()), 4),
        detection=round(float(main.detected().mean()), 4),
        decoy_contact=round(float((main.decoy_at <= main.horizon).mean()), 4),
        assets=tuple(
            AssetOutcome(
                asset_id=asset.id,
                user_access=round(
                    float(main.reached(State(asset.id, Level.USER)).mean()), 4
                ),
                admin_access=round(
                    float(main.reached(State(asset.id, Level.ADMIN)).mean()), 4
                ),
            )
            for asset in assets
        ),
    )


def timeline(outcome: Outcome) -> tuple[TimelinePoint, ...]:
    return tuple(
        TimelinePoint(
            hour=round(float(hour), 2),
            risk=round(float(outcome.risk(float(hour)).mean()), 4),
            expected_assets_reached=round(outcome.assets_reached(float(hour)), 4),
            detection=round(float(outcome.detected(float(hour)).mean()), 4),
        )
        for hour in np.linspace(0, outcome.horizon, TIMELINE_POINTS)
    )


def example_run(outcome: Outcome) -> tuple[ProgressEvent, ...]:
    """Describe the run closest to the median risk where the attacker gained access."""
    end = np.minimum(outcome.stopped_at, outcome.horizon)
    progressed = ((outcome.arrivals > 0) & (outcome.arrivals <= end)).any(axis=0)
    candidates = np.flatnonzero(progressed)
    if candidates.size == 0:
        return ()
    risks = outcome.risk()[candidates]
    run = int(candidates[np.abs(risks - np.median(risks)).argmin()])
    last = float(end[run])

    events: list[ProgressEvent] = []
    for state, index in outcome.states.items():
        hour = float(outcome.arrivals[index, run])
        if hour == 0:
            detail = next(
                (s.reason for s in outcome.case.starts if s.state == state), None
            )
            if detail is not None:
                events.append(_progress(0, "start", detail, state))
        elif hour <= last:
            step = _arriving_step(outcome, state, run)
            # Skip implied steps, because admin access already covers user access.
            if step is not None:
                events.append(_progress(hour, "access", step.reference, state))

    detected = float(outcome.detected_at[run])
    if detected <= outcome.horizon:
        if float(outcome.decoy_at[run]) == detected:
            events.append(_progress(detected, "decoy", "Attacker contacted a decoy"))
        else:
            events.append(_progress(detected, "detected", "Attacker was detected"))
    stopped = float(outcome.stopped_at[run])
    if stopped <= outcome.horizon:
        events.append(_progress(stopped, "stopped", "Response stopped the attacker"))
    return tuple(sorted(events, key=lambda event: event.hour))


def _arriving_step(outcome: Outcome, state: State, run: int) -> Step | None:
    arrival = outcome.arrivals[outcome.states[state], run]
    for move in outcome.moves:
        if move.step.target != state:
            continue
        source = outcome.arrivals[outcome.states[move.step.source], run]
        # These are the same float32 values the simulation added, so they match exactly.
        if source + move.hours[run] == arrival:
            return None if move.step.kind is StepKind.IMPLIED else move.step
    return None


def _progress(
    hour: float,
    kind: Literal["start", "access", "detected", "decoy", "stopped"],
    detail: str,
    state: State | None = None,
) -> ProgressEvent:
    return ProgressEvent(
        hour=round(hour, 2),
        type=kind,
        asset_id=state.asset if state else None,
        level=state.level if state else None,
        detail=detail,
    )
