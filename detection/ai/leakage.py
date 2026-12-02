"""Sensitive data detection. Findings give types and counts, never the matching text."""

import re
from collections.abc import Callable
from dataclasses import dataclass

from detection.ai.text import PreparedText
from shared.ai import Finding
from shared.events import ThreatCategory

MAX_MATCHES = 100


def _luhn(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if len(set(digits)) == 1 or digits[0] not in (3, 4, 5, 6):
        return False
    doubled = [sum(divmod(2 * digit, 10)) for digit in digits[-2::-2]]
    return (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


def _iban(value: str) -> bool:
    compact = value.replace(" ", "")
    if not 15 <= len(compact) <= 34:
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(char, 36)) for char in rearranged)) % 97 == 1


def _not_placeholder(value: str) -> bool:
    secret = re.split(r"[:=]", value, maxsplit=1)[-1].strip(" \"'").lower()
    placeholders = ("<", "${", "{{", "your", "example", "changeme", "xxx", "***", "os.")
    return not secret.startswith(placeholders) and len(set(secret)) > 4


def _always(_: str) -> bool:
    return True


@dataclass(frozen=True, slots=True)
class _Detector:
    id: str
    label: str
    strength: float
    pattern: re.Pattern[str]
    is_valid: Callable[[str], bool] = _always


_DETECTORS = (
    _Detector(
        "DLP-001",
        "private key",
        0.95,
        re.compile(r"-----BEGIN (?:[A-Z]{1,20} ){0,3}PRIVATE KEY-----"),
    ),
    _Detector(
        "DLP-002",
        "cloud or service access key",
        0.9,
        re.compile(
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"  # AWS
            r"|\bgh[pousr]_[A-Za-z0-9]{36,255}"  # GitHub
            r"|\bgithub_pat_[A-Za-z0-9_]{60,255}"
            r"|\bxox[abprs]-[A-Za-z0-9-]{20,250}"  # Slack
            r"|\bAIza[A-Za-z0-9_-]{35}"  # Google
            r"|\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,250}"  # AI providers
            r"|\b[sr]k_live_[A-Za-z0-9]{20,250}"  # Stripe
        ),
    ),
    _Detector(
        "DLP-003",
        "signed access token (JWT)",
        0.7,
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}"
            r"\.[A-Za-z0-9_-]{20,1000}"
        ),
    ),
    _Detector(
        "DLP-004",
        "password or other secret",
        0.5,
        re.compile(
            r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\b[\"']?"
            r"\s{0,5}[:=]\s{0,5}[\"']?[^\s\"']{8,200}",
            re.IGNORECASE,
        ),
        _not_placeholder,
    ),
    _Detector(
        "DLP-005",
        "payment card number",
        0.75,
        re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        _luhn,
    ),
    _Detector(
        "DLP-006",
        "bank account number (IBAN)",
        0.6,
        re.compile(
            r"\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"
        ),
        _iban,
    ),
)


def detect(prepared: PreparedText) -> list[Finding]:
    texts = (prepared.text, prepared.hidden, *prepared.decoded)
    findings: list[Finding] = []
    for detector in _DETECTORS:
        found: set[str] = set()
        for text in texts:
            for match in detector.pattern.finditer(text):
                if detector.is_valid(match[0]):
                    found.add(match[0])
                if len(found) >= MAX_MATCHES:
                    break
        if found:
            findings.append(
                Finding(
                    rule_id=detector.id,
                    category=ThreatCategory.DATA_LEAKAGE,
                    title=f"Possible {detector.label}",
                    strength=detector.strength,
                    detail=(
                        f"Different matches for {detector.label}: {len(found)}. "
                        "The matching text is withheld."
                    ),
                )
            )
    return findings
