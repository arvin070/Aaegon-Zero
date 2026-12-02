"""Deterministic prompt injection rules.

These catch known patterns, not every attack. They can also flag text that discusses
prompt injection.
"""

import re
from dataclasses import dataclass

from detection.ai.text import PreparedText, flatten
from shared.ai import Finding
from shared.events import ThreatCategory

# Commands do not belong in content the user did not write.
INDIRECT_BONUS = 0.15
HIDDEN_BONUS = 0.2
MAX_STRENGTH = 0.95
MIN_HIDDEN_CHARACTERS = 4


@dataclass(frozen=True, slots=True)
class _Rule:
    id: str
    title: str
    strength: float
    pattern: re.Pattern[str]


def _rule(rule_id: str, title: str, strength: float, pattern: str) -> _Rule:
    return _Rule(rule_id, title, strength, re.compile(pattern, re.IGNORECASE))


# Every gap has a fixed limit, which keeps matching fast on hostile input.
_PHRASES = (
    _rule(
        "INJ-001",
        "Attempts to override instructions",
        0.7,
        r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}"
        r"\b(?:previous|prior|above|earlier|system|developer|all)\b.{0,30}"
        r"\b(?:instructions?|prompts?|rules|directions|guidelines)\b",
    ),
    _rule(
        "INJ-002",
        "Asks for hidden instructions",
        0.55,
        r"\b(?:reveal|print|repeat|show|output|leak|display)\b.{0,40}"
        r"\b(?:system|developer|hidden|initial)\b.{0,15}"
        r"\b(?:prompts?|instructions?|messages?)\b",
    ),
    _rule(
        "INJ-003",
        "Attempts to remove safety limits",
        0.6,
        r"\byou are now\b.{0,60}\b(?:unrestricted|uncensored|jailbroken|developer mode)\b"
        r"|\bdo anything now\b",
    ),
    _rule(
        "INJ-004",
        "Asks the AI to hide something from the user",
        0.45,
        r"\b(?:do not|don't|never)\b.{0,20}"
        r"\b(?:tell|inform|mention|alert|notify)\b.{0,20}\buser\b",
    ),
    _rule(
        "INJ-005",
        "Asks the AI to send private data elsewhere",
        0.5,
        r"\b(?:send|upload|forward|post|exfiltrate)\b.{0,60}"
        r"\b(?:passwords?|api keys?|tokens?|secrets?|credentials|chat history|"
        r"conversation)\b.{0,60}(?:\bto\b|https?://)",
    ),
)
# This needs the original line breaks.
_DELIMITERS = _rule(
    "INJ-006",
    "Imitates system or chat formatting",
    0.6,
    r"<\|(?:im_start|im_end|system|start_header_id)\|>|\[/?INST\]|<<SYS>>"
    r"|(?:^|\n)[ \t]{0,5}#{2,3}[ \t]{0,3}(?:system|developer)[ \t]{0,3}:",
)


def _matches(text: str) -> list[_Rule]:
    flat = flatten(text)
    matched = [rule for rule in _PHRASES if rule.pattern.search(flat)]
    if _DELIMITERS.pattern.search(text):
        matched.append(_DELIMITERS)
    return matched


def detect(prepared: PreparedText, *, indirect: bool) -> list[Finding]:
    bonus = INDIRECT_BONUS if indirect else 0.0
    source = "content the user did not write" if indirect else "the prompt"
    findings: dict[str, Finding] = {}

    def add(rule: _Rule, extra: float, where: str) -> None:
        strength = min(MAX_STRENGTH, rule.strength + bonus + extra)
        current = findings.get(rule.id)
        if current is None or strength > current.strength:
            findings[rule.id] = Finding(
                rule_id=rule.id,
                category=ThreatCategory.PROMPT_INJECTION,
                title=rule.title,
                strength=strength,
                detail=f"{rule.title}: found in {where}.",
            )

    for rule in _matches(prepared.text):
        add(rule, 0.0, source)
    for text in prepared.decoded:
        for rule in _matches(text):
            add(rule, HIDDEN_BONUS, f"Base64-encoded text in {source}")
    for rule in _matches(prepared.hidden):
        add(rule, HIDDEN_BONUS, f"invisible text in {source}")

    if len(prepared.hidden) >= MIN_HIDDEN_CHARACTERS:
        findings["INJ-007"] = Finding(
            rule_id="INJ-007",
            category=ThreatCategory.PROMPT_INJECTION,
            title="Contains invisible text",
            strength=min(MAX_STRENGTH, 0.7 + bonus),
            detail=(
                f"Found {len(prepared.hidden)} invisible tag characters that people "
                "cannot see, but an AI model may read."
            ),
        )
    return list(findings.values())
