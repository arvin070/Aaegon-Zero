"""Compares defences with doing nothing, and searches for useful combinations.

Limits are based on the amount of work, never on time, so replays do the same work.
"""

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np

from prediction.attack_graph import CERTAIN, State, StepKind
from prediction.infrastructure import INTERNET, Level
from prediction.paths import Start, top_paths
from twin import ENGINE_VERSION
from twin.actions import (
    Action,
    ActionError,
    IsolateAsset,
    PatchVulnerability,
    PlaceDecoy,
    RemoveSession,
    RequireMfa,
    RestrictConnection,
    RevokeAccess,
    apply_actions,
    check_action,
    estimate_disruption,
)
from twin.model import TwinModel
from twin.schemas import (
    GenerateOptions,
    SimulationRequest,
    SimulationResult,
    Strategy,
    StrategyResult,
)
from twin.simulation import (
    BOUNDS,
    Draws,
    Outcome,
    PreparedCase,
    example_run,
    make_range,
    prepare_case,
    round_result,
    simulate,
    summarize,
    timeline,
)

MAX_PATHS = 20
MAX_CANDIDATES = 30
BEAM_WIDTH = 5
# Upper limit on steps x runs for the whole search.
SEARCH_BUDGET = 500_000_000
# A difference must be more than this many standard errors from zero.
CLEAR_ERRORS = 2.0


@dataclass(frozen=True, slots=True)
class _Evaluated:
    actions: tuple[Action, ...]
    score: float


def _action_key(action: Action) -> str:
    return action.model_dump_json()


def _set_key(actions: Sequence[Action]) -> tuple[str, ...]:
    return tuple(sorted(_action_key(action) for action in actions))


class StrategyPlanner:
    """Runs one request. The same inputs always give the same result."""

    def __init__(self, model: TwinModel, request: SimulationRequest) -> None:
        self._model = model
        self._request = request
        self._scenario = request.scenario
        self._monitored = model.monitored_assets()
        self._starts = self._choose_starts()
        self._baseline_case = self._prepare(())

    def run(self) -> SimulationResult:
        """Raises ActionError if the request does not match the model."""
        for strategy in self._request.strategies:
            for action in strategy.actions:
                check_action(self._model, action)

        generated: list[Strategy] = []
        tested, complete = 0, True
        if self._request.generate is not None:
            generated, tested, complete = self._generate(self._request.generate)

        # Use new random draws, so that a generated strategy which won the search by
        # chance does not keep that advantage.
        draws = Draws(self._scenario.seed + 1, self._scenario.runs)
        baseline = self._simulate(self._baseline_case, draws)
        results = [
            self._compare(strategy, baseline, draws, generated=False)
            for strategy in self._request.strategies
        ]
        requested = {_set_key(s.actions) for s in self._request.strategies}
        results += [
            self._compare(strategy, baseline, draws, generated=True)
            for strategy in generated
            if _set_key(strategy.actions) not in requested
        ]
        results.sort(key=lambda r: (not r.recommended, -r.score, r.name))
        return SimulationResult(
            engine_version=ENGINE_VERSION,
            baseline=summarize(baseline),
            timeline=timeline(baseline[0]),
            example_run=example_run(baseline[0]),
            strategies=tuple(
                result.model_copy(update={"rank": rank})
                for rank, result in enumerate(results, start=1)
            ),
            combinations_tested=tested,
            complete=complete and not self._baseline_case.graph.truncated,
            warnings=self._warnings(),
        )

    def _choose_starts(self) -> tuple[Start, ...]:
        if not self._scenario.starts:
            return tuple(start.to_start() for start in self._model.starts)
        starts: dict[State, Start] = {}
        for item in self._scenario.starts:
            if item.asset != INTERNET and item.asset not in self._model.asset_ids:
                raise ActionError(f"Unknown start asset: {item.asset}")
            state = State(item.asset, item.level)
            starts[state] = Start(state, CERTAIN, 1.0, "Chosen for this scenario")
        return tuple(starts.values())

    def _prepare(self, actions: Sequence[Action]) -> PreparedCase:
        return prepare_case(
            apply_actions(self._model, actions),
            self._starts,
            self._monitored,
            # Use the snapshot's date, so metadata does not get older in later replays.
            self._model.synced_at.date(),
        )

    def _simulate(self, case: PreparedCase, draws: Draws) -> list[Outcome]:
        return [simulate(case, self._scenario, draws, bound) for bound in BOUNDS]

    def _compare(
        self,
        strategy: Strategy,
        baseline: Sequence[Outcome],
        draws: Draws,
        *,
        generated: bool,
    ) -> StrategyResult:
        outcomes = self._simulate(self._prepare(strategy.actions), draws)
        # Both simulations use the same draws, so compare them run by run.
        differences = [
            before.risk() - after.risk()
            for before, after in zip(baseline, outcomes, strict=True)
        ]
        means = [float(difference.mean()) for difference in differences]
        errors = [
            float(difference.std(ddof=1) / np.sqrt(difference.size))
            for difference in differences
        ]
        disruption = estimate_disruption(self._model, strategy.actions)
        score = round_result(
            means[0] - self._request.disruption_weight * disruption.score
        )
        clear = all(
            mean > CLEAR_ERRORS * error
            for mean, error in zip(means, errors, strict=True)
        )
        metrics = summarize(outcomes)
        return StrategyResult(
            rank=1,  # Set after sorting.
            name=strategy.name,
            generated=generated,
            actions=strategy.actions,
            residual_risk=metrics.risk,
            risk_reduction=make_range(means),
            simulation_error=round(errors[0], 4),
            disruption=disruption,
            score=score,
            recommended=score > 0 and clear,
            metrics=metrics,
        )

    def _candidates(self) -> tuple[list[Action], bool]:
        """Suggest defences for the highest-risk attack paths."""
        identities = {i.id: i for i in self._model.infrastructure.identities}
        paths, complete = top_paths(
            self._baseline_case.graph,
            self._starts,
            self._baseline_case.infrastructure,
            MAX_PATHS,
        )
        suggestions: list[Action] = [
            IsolateAsset(asset=start.state.asset)
            for start in self._starts
            if start.state.asset != INTERNET
        ]
        for path in paths:
            for step in path.steps:
                source, target = step.source.asset, step.target.asset
                if step.vulnerability:
                    suggestions.append(
                        PatchVulnerability(
                            asset=target, vulnerability=step.vulnerability
                        )
                    )
                if step.identity:
                    suggestions += [
                        RequireMfa(identity=step.identity),
                        RevokeAccess(identity=step.identity, asset=target),
                    ]
                    if source in identities[step.identity].sessions:
                        suggestions.append(
                            RemoveSession(identity=step.identity, asset=source)
                        )
                if step.endpoint:
                    suggestions.append(
                        RestrictConnection(
                            source=source, target=target, endpoint=step.endpoint
                        )
                    )
                    if source != INTERNET:
                        suggestions.append(PlaceDecoy(asset=target, decoy="service"))
                if (
                    step.kind is StepKind.CREDENTIAL_USE
                    and step.source.level is Level.ADMIN
                ):
                    suggestions.append(PlaceDecoy(asset=source, decoy="credential"))
                suggestions.append(IsolateAsset(asset=target))

        usable: dict[str, Action] = {}
        for action in suggestions:
            key = _action_key(action)
            if key in usable:
                continue
            try:
                check_action(self._model, action)
            except ActionError:
                continue  # It would not change anything.
            usable[key] = action
        limited = len(usable) > MAX_CANDIDATES
        return list(usable.values())[:MAX_CANDIDATES], complete and not limited

    def _generate(
        self, options: GenerateOptions
    ) -> tuple[list[Strategy], int, bool]:
        """Try single defences, then add more to the best results (beam search)."""
        candidates, complete = self._candidates()
        draws = Draws(self._scenario.seed, self._scenario.runs)
        work = max(1, len(self._baseline_case.graph.steps)) * self._scenario.runs
        remaining = max(1, SEARCH_BUDGET // work)
        baseline_risk = float(
            simulate(self._baseline_case, self._scenario, draws, "value").risk().mean()
        )

        evaluated: dict[tuple[str, ...], _Evaluated] = {}
        seen: set[tuple[str, ...]] = set()
        beam: list[tuple[Action, ...]] = [()]
        for _ in range(options.max_actions):
            found: list[_Evaluated] = []
            for base in beam:
                for action in candidates:
                    actions = (*base, action)
                    key = _set_key(actions)
                    if action in base or key in seen:
                        continue
                    seen.add(key)
                    disruption = estimate_disruption(self._model, actions)
                    if disruption.score > options.max_disruption:
                        continue
                    if remaining == 0:
                        complete = False
                        break
                    remaining -= 1
                    outcome = simulate(
                        self._prepare(actions), self._scenario, draws, "value"
                    )
                    reduction = baseline_risk - float(outcome.risk().mean())
                    score = (
                        reduction - self._request.disruption_weight * disruption.score
                    )
                    result = _Evaluated(actions, score)
                    evaluated[key] = result
                    found.append(result)
            found.sort(key=lambda item: (-item.score, _set_key(item.actions)))
            beam = [item.actions for item in found[:BEAM_WIDTH]]
            if not beam:
                break

        best = sorted(
            evaluated.items(),
            key=lambda item: (-item[1].score, len(item[0]), item[0]),
        )
        strategies = [
            Strategy(name=f"Generated {number}", actions=item.actions)
            for number, (_, item) in enumerate(best[: options.count], start=1)
        ]
        return strategies, len(evaluated), complete

    def _warnings(self) -> tuple[str, ...]:
        warnings = list(self._model.warnings)
        if not self._starts:
            warnings.append(
                "There are no starting points, so no attack can be simulated. Choose "
                "some in the scenario."
            )
        if self._baseline_case.graph.truncated:
            warnings.append(
                "There are too many attack steps, so the least likely are left out."
            )
        warnings.append(
            "Delays, detection, response, decoy and disruption values are hand-set "
            "assumptions. Check any strategy before using it."
        )
        return tuple(warnings)
