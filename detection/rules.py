"""Declarative signature rules. Rules are data only and cannot run code."""

import tomllib
from collections import OrderedDict, defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import Field, model_validator

from detection.features import executable_name
from shared.events import (
    Contract,
    LongText,
    Score,
    ShortText,
    TechniqueIds,
    ThreatCategory,
)

RULES_PATH = Path(__file__).with_name("rules.toml")
MAX_GROUPS = 10_000
MAX_HITS = 1000
MAX_EVIDENCE = 50
MAX_WINDOW_SECONDS = 1800

RuleId = Annotated[str, Field(pattern=r"^[A-Z]+-\d{3}$")]
WindowSeconds = Annotated[int, Field(ge=1, le=MAX_WINDOW_SECONDS)]
Fields = Mapping[str, Any]


class Condition(Contract):
    field: ShortText
    # Deliberately no regular expressions: a slow pattern could stall detection.
    op: Literal["in", "starts_with", "ends_with", "has_bits"]
    values: Annotated[tuple[int | str, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def check_values(self) -> Self:
        if self.op != "in":
            expected = int if self.op == "has_bits" else str
            if not all(isinstance(value, expected) for value in self.values):
                raise ValueError(f"{self.op} needs {expected.__name__} values")
        return self

    def matches(self, fields: Fields) -> bool:
        actual = fields.get(self.field)
        match self.op:
            case "in":
                return actual in self.values
            case "starts_with":
                return isinstance(actual, str) and actual.startswith(self.values)
            case "ends_with":
                return isinstance(actual, str) and actual.endswith(self.values)
            case "has_bits":
                return isinstance(actual, int) and any(
                    actual & bits for bits in self.values
                )


class Threshold(Contract):
    count: int = Field(ge=2, le=MAX_HITS)
    window_seconds: WindowSeconds
    # Count different values of this field instead of matching events.
    distinct: ShortText | None = None


class Rule(Contract):
    id: RuleId
    title: ShortText
    description: LongText
    kind: ShortText
    category: ThreatCategory
    impact: Score
    confidence: Score
    conditions: Annotated[tuple[Condition, ...], Field(min_length=1)]
    # Counted separately for each asset and combination of these values.
    group_by: Annotated[tuple[ShortText, ...], Field(min_length=1)]
    threshold: Threshold | None = None
    # Match only if this rule recently matched the same asset and group.
    after: RuleId | None = None
    after_seconds: WindowSeconds = 600
    cooldown_seconds: WindowSeconds = 300
    technique_ids: TechniqueIds = ()


class RuleSet(Contract):
    version: ShortText
    rules: tuple[Rule, ...]

    @model_validator(mode="after")
    def check_references(self) -> Self:
        rules = {rule.id: rule for rule in self.rules}
        if len(rules) != len(self.rules):
            raise ValueError("rule IDs must be unique")
        for rule in self.rules:
            if rule.after is None:
                continue
            earlier = rules.get(rule.after)
            if earlier is None or earlier.group_by != rule.group_by:
                raise ValueError("after must name a rule with the same group_by")
        return self


def load_rules(path: Path = RULES_PATH) -> RuleSet:
    return RuleSet.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule: Rule
    detail: str
    evidence: tuple[UUID, ...]


@dataclass(slots=True)
class _Group:
    # Event time, event ID and, for distinct thresholds, the counted value.
    hits: deque[tuple[datetime, UUID, str]] = field(
        default_factory=lambda: deque(maxlen=MAX_HITS)
    )
    last_match: datetime | None = None
    last_alert: datetime | None = None


_Key = tuple[str, str, tuple[str, ...]]  # Rule ID, asset and group values.


class RuleEngine:
    def __init__(self, ruleset: RuleSet) -> None:
        self.version = ruleset.version
        self._rules: defaultdict[str, list[Rule]] = defaultdict(list)
        for rule in ruleset.rules:
            self._rules[rule.kind].append(rule)
        self._groups: OrderedDict[_Key, _Group] = OrderedDict()

    def evaluate(
        self, asset_id: str, event_id: UUID, time: datetime, payload: Fields
    ) -> list[RuleMatch]:
        rules = self._rules.get(payload["kind"])
        if not rules:
            return []
        fields = dict(payload)
        if isinstance(executable := payload.get("executable"), str):
            fields["executable_name"] = executable_name(executable)
        matches = (
            self._evaluate(rule, asset_id, event_id, time, fields) for rule in rules
        )
        return [match for match in matches if match is not None]

    def _evaluate(
        self,
        rule: Rule,
        asset_id: str,
        event_id: UUID,
        time: datetime,
        fields: Fields,
    ) -> RuleMatch | None:
        if not all(condition.matches(fields) for condition in rule.conditions):
            return None
        values = [fields.get(name) for name in rule.group_by]
        if any(value is None for value in values):
            return None
        group_values = tuple(str(value) for value in values)

        evidence: list[UUID] = []
        if rule.after is not None:
            earlier = self._groups.get((rule.after, asset_id, group_values))
            if earlier is None or earlier.last_match is None:
                return None
            gap = time - earlier.last_match
            if not timedelta(0) <= gap <= timedelta(seconds=rule.after_seconds):
                return None
            evidence = [hit[1] for hit in earlier.hits][-(MAX_EVIDENCE - 1) :]

        group = self._group((rule.id, asset_id, group_values))
        where = ", ".join(
            f"{name}={value}"
            for name, value in zip(rule.group_by, group_values, strict=True)
        )
        if rule.threshold is None:
            evidence.append(event_id)
            detail = f"Matched {where}"
            if rule.after is not None:
                detail += f" within {rule.after_seconds} seconds of {rule.after}"
        else:
            count = self._count(rule.threshold, group, event_id, time, fields)
            if count < rule.threshold.count:
                return None
            evidence += [hit[1] for hit in group.hits]
            counted = (
                f"different {rule.threshold.distinct} values"
                if rule.threshold.distinct
                else "matching events"
            )
            detail = (
                f"{count} {counted} in {rule.threshold.window_seconds} seconds "
                f"for {where} (threshold {rule.threshold.count})"
            )

        group.last_match = time
        if group.last_alert is not None and time - group.last_alert < timedelta(
            seconds=rule.cooldown_seconds
        ):
            return None
        group.last_alert = time
        return RuleMatch(rule, detail, tuple(evidence[-MAX_EVIDENCE:]))

    @staticmethod
    def _count(
        threshold: Threshold,
        group: _Group,
        event_id: UUID,
        time: datetime,
        fields: Fields,
    ) -> int:
        value = ""
        if threshold.distinct:
            if fields.get(threshold.distinct) is None:
                return 0
            value = str(fields[threshold.distinct])
        group.hits.append((time, event_id, value))
        # Events can arrive out of order, so filter by time instead of trimming one end.
        start = max(hit[0] for hit in group.hits) - timedelta(
            seconds=threshold.window_seconds
        )
        recent = [hit for hit in group.hits if hit[0] >= start]
        if len(recent) != len(group.hits):
            group.hits = deque(recent, maxlen=MAX_HITS)
        if threshold.distinct:
            return len({hit[2] for hit in recent})
        return len(recent)

    def _group(self, key: _Key) -> _Group:
        group = self._groups.get(key)
        if group is None:
            group = self._groups[key] = _Group()
            if len(self._groups) > MAX_GROUPS:
                self._groups.popitem(last=False)  # Drop the least recently used.
        else:
            self._groups.move_to_end(key)
        return group
