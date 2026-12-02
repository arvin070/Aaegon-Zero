"""MITRE mapping for the techniques AegisZero X detects.

This is a small built-in subset of ATT&CK and ATLAS, not a full or updated copy. Add an
entry here when a new detection uses another technique.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class Tactic(StrEnum):
    """Tactics in their usual order. Real attacks can skip or repeat them."""

    RECONNAISSANCE = "Reconnaissance"
    INITIAL_ACCESS = "Initial Access"
    EXECUTION = "Execution"
    PERSISTENCE = "Persistence"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DEFENSE_EVASION = "Defense Evasion"
    CREDENTIAL_ACCESS = "Credential Access"
    DISCOVERY = "Discovery"
    LATERAL_MOVEMENT = "Lateral Movement"
    COMMAND_AND_CONTROL = "Command and Control"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"


_ORDER = {tactic: index for index, tactic in enumerate(Tactic)}


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str
    tactics: tuple[Tactic, ...]

    @property
    def framework(self) -> str:
        return "MITRE ATLAS" if self.id.startswith("AML.") else "MITRE ATT&CK"


_T = Tactic
TECHNIQUES = {
    technique.id: technique
    for technique in (
        Technique("T1021", "Remote Services", (_T.LATERAL_MOVEMENT,)),
        Technique("T1046", "Network Service Discovery", (_T.DISCOVERY,)),
        Technique(
            "T1053.003",
            "Scheduled Task/Job: Cron",
            (_T.EXECUTION, _T.PERSISTENCE, _T.PRIVILEGE_ESCALATION),
        ),
        Technique("T1059", "Command and Scripting Interpreter", (_T.EXECUTION,)),
        Technique(
            "T1078",
            "Valid Accounts",
            (
                _T.INITIAL_ACCESS,
                _T.PERSISTENCE,
                _T.PRIVILEGE_ESCALATION,
                _T.DEFENSE_EVASION,
            ),
        ),
        Technique("T1083", "File and Directory Discovery", (_T.DISCOVERY,)),
        Technique(
            "T1098", "Account Manipulation", (_T.PERSISTENCE, _T.PRIVILEGE_ESCALATION)
        ),
        Technique("T1110", "Brute Force", (_T.CREDENTIAL_ACCESS,)),
        Technique(
            "T1110.001", "Brute Force: Password Guessing", (_T.CREDENTIAL_ACCESS,)
        ),
        Technique(
            "T1110.003", "Brute Force: Password Spraying", (_T.CREDENTIAL_ACCESS,)
        ),
        Technique("T1496", "Resource Hijacking", (_T.IMPACT,)),
        Technique("T1498", "Network Denial of Service", (_T.IMPACT,)),
        Technique(
            "T1543.002",
            "Create or Modify System Process: Systemd Service",
            (_T.PERSISTENCE, _T.PRIVILEGE_ESCALATION),
        ),
        Technique(
            "T1548.001",
            "Abuse Elevation Control Mechanism: Setuid and Setgid",
            (_T.PRIVILEGE_ESCALATION, _T.DEFENSE_EVASION),
        ),
        Technique(
            "T1552.001",
            "Unsecured Credentials: Credentials In Files",
            (_T.CREDENTIAL_ACCESS,),
        ),
        Technique(
            "T1556",
            "Modify Authentication Process",
            (_T.PERSISTENCE, _T.DEFENSE_EVASION, _T.CREDENTIAL_ACCESS),
        ),
        Technique("T1566", "Phishing", (_T.INITIAL_ACCESS,)),
        Technique("T1571", "Non-Standard Port", (_T.COMMAND_AND_CONTROL,)),
        Technique(
            "T1574.006",
            "Hijack Execution Flow: Dynamic Linker Hijacking",
            (_T.PERSISTENCE, _T.PRIVILEGE_ESCALATION, _T.DEFENSE_EVASION),
        ),
        Technique("AML.T0051", "LLM Prompt Injection", (_T.EXECUTION,)),
        Technique("AML.T0053", "AI Agent Tool Invocation", (_T.EXECUTION,)),
        Technique("AML.T0057", "LLM Data Leakage", (_T.EXFILTRATION,)),
    )
}


def lookup(technique_id: str) -> Technique | None:
    """Return the technique or, for an unlisted sub-technique, its parent."""
    found = TECHNIQUES.get(technique_id)
    if found is None and not technique_id.startswith("AML."):
        found = TECHNIQUES.get(technique_id.split(".", 1)[0])
    return found


def tactics(technique_ids: Iterable[str]) -> list[Tactic]:
    found = {
        tactic
        for technique_id in technique_ids
        if (technique := lookup(technique_id))
        for tactic in technique.tactics
    }
    return sorted(found, key=_ORDER.__getitem__)


def progresses(earlier: Iterable[str], later: Iterable[str]) -> bool:
    """Whether the later techniques could be a next stage after the earlier ones."""
    before, after = tactics(earlier), tactics(later)
    return bool(before and after) and _ORDER[before[0]] < _ORDER[after[-1]]


def choose_tactic(
    technique_ids: Iterable[str], previous: Tactic | None
) -> Tactic | None:
    """Choose the earliest tactic that does not go backwards, if there is one."""
    options = tactics(technique_ids)
    if not options:
        return None
    minimum = _ORDER[previous] if previous else 0
    return next((t for t in options if _ORDER[t] >= minimum), options[0])
