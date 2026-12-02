"""Ranks attack paths and estimates how likely attackers are to reach each asset."""

import math
from collections import Counter
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from itertools import islice

import networkx as nx
import numpy as np

from prediction.attack_graph import (
    AttackGraph,
    Estimate,
    State,
    Step,
    StepKind,
)
from prediction.infrastructure import Criticality, Infrastructure, Level

MAX_HOPS = 10
MAX_CANDIDATES = 500
SAMPLES = 2000
SEED = 42

IMPACT = {
    Criticality.LOW: 0.25,
    Criticality.MEDIUM: 0.5,
    Criticality.HIGH: 0.8,
    Criticality.CRITICAL: 1.0,
}
USER_IMPACT = 0.6  # User access has less impact than admin access.

_START = "start"
_GOAL = "goal"


@dataclass(frozen=True, slots=True)
class Start:
    """Where an attacker might already be."""

    state: State
    estimate: Estimate
    quality: float
    reason: str


@dataclass(frozen=True, slots=True)
class AttackPath:
    start: Start
    steps: tuple[Step, ...]
    likelihood: Estimate
    impact: float
    risk: float
    confidence: float

    @property
    def target(self) -> State:
        return self.steps[-1].target


@dataclass(frozen=True, slots=True)
class AssetReach:
    user: Estimate
    admin: Estimate
    risk: float


def impact(infrastructure: Infrastructure, state: State) -> float:
    asset = infrastructure.asset(state.asset)
    if asset is None:
        return 0.0
    value = IMPACT[asset.criticality]
    return value if state.level is Level.ADMIN else value * USER_IMPACT


def _cost(probability: float) -> float:
    # With this cost, the shortest path has the highest combined probability.
    return -math.log(max(probability, 1e-6))


def _multiply(estimates: Iterable[Estimate]) -> Estimate:
    value = low = high = 1.0
    for estimate in estimates:
        value *= estimate.value
        low *= estimate.low
        high *= estimate.high
    return Estimate(value, low, high)


def top_paths(
    graph: AttackGraph,
    starts: Sequence[Start],
    infrastructure: Infrastructure,
    count: int,
    targets: Collection[str] | None = None,
) -> tuple[list[AttackPath], bool]:
    """Return the top paths by likelihood x impact, and whether the search finished.

    Multiplying likelihoods assumes each step is independent.
    """
    best_steps: dict[tuple[State, State], Step] = {}
    for step in graph.steps:
        key = (step.source, step.target)
        current = best_steps.get(key)
        if current is None or step.estimate.value > current.estimate.value:
            best_steps[key] = step
    best_starts: dict[State, Start] = {}
    for start in starts:
        current_start = best_starts.get(start.state)
        if current_start is None or start.estimate.value > current_start.estimate.value:
            best_starts[start.state] = start

    network: nx.DiGraph = nx.DiGraph()
    network.add_nodes_from((_START, _GOAL))
    for (source, target), step in best_steps.items():
        network.add_edge(source, target, cost=_cost(step.estimate.value))
    for state, start in best_starts.items():
        if start.estimate.value > 0:
            network.add_edge(_START, state, cost=_cost(start.estimate.value))
    for asset in infrastructure.assets:
        if targets is not None and asset.id not in targets:
            continue
        for level in Level:
            state = State(asset.id, level)
            network.add_edge(state, _GOAL, cost=_cost(impact(infrastructure, state)))
    if not nx.has_path(network, _START, _GOAL):
        return [], True

    paths: list[AttackPath] = []
    seen: set[tuple[object, ...]] = set()
    examined = 0
    candidates = nx.shortest_simple_paths(network, _START, _GOAL, weight="cost")
    for nodes in islice(candidates, MAX_CANDIDATES):
        examined += 1
        states = nodes[1:-1]
        steps = [
            best_steps[(source, target)]
            for source, target in zip(states, states[1:], strict=False)
        ]
        # Already having access, or stepping down from admin to user, is not progress.
        if not steps or steps[-1].kind is StepKind.IMPLIED:
            continue
        real_steps = tuple(step for step in steps if step.kind is not StepKind.IMPLIED)
        key = (states[0], *((s.kind, s.reference, s.target) for s in real_steps))
        if len(real_steps) > MAX_HOPS or key in seen:
            continue
        seen.add(key)

        start = best_starts[states[0]]
        likelihood = _multiply([start.estimate, *(s.estimate for s in real_steps)])
        path_impact = impact(infrastructure, states[-1])
        paths.append(
            AttackPath(
                start=start,
                steps=real_steps,
                likelihood=likelihood,
                impact=path_impact,
                risk=round(100 * likelihood.value * path_impact, 2),
                # A path is only as well supported as its weakest part.
                confidence=min(start.quality, *(s.quality for s in real_steps)),
            )
        )
        if len(paths) >= count:
            return paths, True
    return paths, examined < MAX_CANDIDATES


def _simulate(
    graph: AttackGraph, starts: Sequence[Start], states: dict[State, int], bound: str
) -> dict[State, float]:
    # Every bound uses the same random numbers, so low <= value <= high always holds.
    random = np.random.default_rng(SEED)
    reached = np.zeros((len(states), SAMPLES), dtype=bool)
    for start in starts:
        draws = random.random(SAMPLES, dtype=np.float32)
        reached[states[start.state]] |= draws < getattr(start.estimate, bound)

    links = [
        (
            states[step.source],
            states[step.target],
            random.random(SAMPLES, dtype=np.float32) < getattr(step.estimate, bound),
        )
        for step in graph.steps
    ]
    for _ in range(len(states)):
        changed = False
        for source, target, succeeds in links:
            new = reached[source] & succeeds & ~reached[target]
            if new.any():
                reached[target] |= new
                changed = True
        if not changed:
            break
    rates = reached.mean(axis=1)
    return {state: float(rates[index]) for state, index in states.items()}


def asset_reach(
    graph: AttackGraph, starts: Sequence[Start], infrastructure: Infrastructure
) -> dict[str, AssetReach]:
    """Estimate the chance of reaching each asset through any path.

    Simulation correctly handles paths that share steps. Each start and step is still
    treated as independent. Random error is about 1 percentage point.
    """
    all_states = [State(a.id, level) for a in infrastructure.assets for level in Level]
    all_states += [start.state for start in starts]
    all_states += [s for step in graph.steps for s in (step.source, step.target)]
    states = {state: index for index, state in enumerate(dict.fromkeys(all_states))}
    results = {
        bound: _simulate(graph, starts, states, bound)
        for bound in ("value", "low", "high")
    }

    def estimate(state: State) -> Estimate:
        return Estimate(
            results["value"][state], results["low"][state], results["high"][state]
        )

    reach: dict[str, AssetReach] = {}
    for asset in infrastructure.assets:
        user = estimate(State(asset.id, Level.USER))
        admin = estimate(State(asset.id, Level.ADMIN))
        full = IMPACT[asset.criticality]
        # "User" includes every case that reached admin, so count those only once.
        expected = full * (
            admin.value + USER_IMPACT * max(0.0, user.value - admin.value)
        )
        reach[asset.id] = AssetReach(user, admin, round(100 * expected, 2))
    return reach


def common_steps(paths: Sequence[AttackPath]) -> list[tuple[str, int]]:
    """Count how many ranked paths use each weakness, to help decide what to fix."""
    counts = Counter(
        reference
        for path in paths
        for reference in {step.reference for step in path.steps}
    )
    return counts.most_common(10)
