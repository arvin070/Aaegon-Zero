"""Authentication events and system warnings from the systemd journal."""

import json
import logging
import pwd
import re
import subprocess
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Literal

from agent.buffer import EventBuffer
from agent.collectors.base import Collection, Observation, clean
from shared.events import AuthenticationPayload, Severity, SystemLogPayload

logger = logging.getLogger(__name__)

MAX_ENTRIES = 500
TIMEOUT_SECONDS = 10
_CURSOR = "journal_cursor"
_COMMAND = (
    "/usr/bin/journalctl",
    "--quiet",
    "--no-pager",
    "--output=json",
    "--output-fields=MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,UNIT,"
    "_EXE,_PID,_SYSTEMD_UNIT,_TRANSPORT,_UID",
)

# Any local user can forge SYSLOG_IDENTIFIER, so authentication parsing also needs a
# journald-verified origin: root, or one of these programs. Setuid tools can log under
# the calling user's UID.
_AUTH_PROGRAMS = frozenset(
    {"/usr/bin/sudo", "/usr/bin/su", "/usr/bin/login", "/usr/bin/pkexec"}
)
_SSHD = frozenset({"sshd", "sshd-session", "sshd-auth"})

# Usernames are attacker-controlled. Anchoring the end and matching the name greedily
# stops a crafted username from faking the source address.
_SSH = re.compile(
    r"^(Accepted|Failed) (\S+) for (?:invalid user )?(.*) from (\S+) port \d+"
    r"(?: ssh2(?:: \S+ \S+)?)?$"
)
_PAM_FAILURE = re.compile(r"^pam_\w+\(([\w.-]+):auth\): authentication failure;(.*)$")
_PAM_SESSION = re.compile(
    r"^pam_\w+\(([\w.-]+):session\): session opened for user ([^\s(]+)"
)
_PAM_USER = re.compile(r"(?:^|\s)user=(\S+)")
_PAM_RHOST = re.compile(r"(?:^|\s)rhost=(\S+)")
_ROUTINE_SESSIONS = frozenset({"cron", "crond", "systemd-user"})

# Withhold the whole message when it matches: partial redaction is easy to get wrong.
_SENSITIVE = re.compile(
    r"pass(?:word|wd|phrase)|secret|token|api[_-]?key|private[_-]?key|credential|"
    r"authorization|bearer|cookie|://[^/\s]*@",
    re.IGNORECASE,
)

_Entry = dict[str, object]


def _text(entry: _Entry, key: str) -> str:
    # journalctl uses null, arrays or numbers for oversized, binary or repeated fields.
    value = entry.get(key)
    return value if isinstance(value, str) else ""


def _account(name: str) -> str:
    """Return only existing account names: people often type passwords as usernames."""
    try:
        return clean(pwd.getpwnam(name).pw_name)
    except (KeyError, ValueError):
        return "<unknown>"


def _source_ip(value: str) -> str | None:
    try:
        return str(ip_address(value))
    except ValueError:
        return None


class JournalCollector:
    """Starts at the current end of the journal, then resumes from a saved cursor."""

    name = "journal"

    def __init__(self, interval: float, buffer: EventBuffer) -> None:
        self.interval = interval
        self._buffer = buffer

    def collect(self) -> Collection:
        cursor = self._buffer.get_state(_CURSOR)
        if cursor is None:
            entries = self._read("--lines=1")
            if not entries:
                raise RuntimeError("journal unreadable: check systemd-journal access")
            return Collection(state={_CURSOR: _text(entries[-1], "__CURSOR")})

        # +N returns the oldest N entries, so a backlog is read in order.
        entries = self._read(f"--after-cursor={cursor}", f"--lines=+{MAX_ENTRIES}")
        if not entries:
            return Collection()
        observations: list[Observation] = []
        for entry in entries:
            try:
                observation = self._observe(entry)
            except ValueError:
                # Skip a malformed entry so it cannot block those after it.
                logger.warning("journal_entry_skipped")
                continue
            if observation is not None:
                observations.append(observation)
        return Collection(
            observations, state={_CURSOR: _text(entries[-1], "__CURSOR")}
        )

    @staticmethod
    def _read(*arguments: str) -> list[_Entry]:
        result = subprocess.run(
            [*_COMMAND, *arguments],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            env={"LC_ALL": "C.UTF-8"},
            check=False,
        )
        if result.returncode != 0:
            # stderr could quote log data, so it is not included.
            raise RuntimeError(f"journalctl exited with status {result.returncode}")
        entries: list[_Entry] = []
        for line in result.stdout.splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and _text(entry, "__CURSOR"):
                entries.append(entry)
        return entries

    def _observe(self, entry: _Entry) -> Observation | None:
        microseconds = int(_text(entry, "__REALTIME_TIMESTAMP"))
        occurred_at = datetime.fromtimestamp(microseconds / 1_000_000, UTC)

        if _text(entry, "_UID") == "0" or _text(entry, "_EXE") in _AUTH_PROGRAMS:
            authentication = self._authentication(entry)
            if authentication is not None:
                failed = authentication.outcome == "failure"
                return Observation(
                    authentication,
                    Severity.LOW if failed else Severity.INFO,
                    occurred_at,
                )
        return self._system_log(entry, occurred_at)

    @staticmethod
    def _authentication(entry: _Entry) -> AuthenticationPayload | None:
        message = _text(entry, "MESSAGE")
        outcome: Literal["success", "failure"]

        if _text(entry, "SYSLOG_IDENTIFIER") in _SSHD:
            # sshd's own messages cover PAM, so parsing both would duplicate events.
            if not (match := _SSH.match(message)):
                return None
            outcome = "success" if match[1] == "Accepted" else "failure"
            return AuthenticationPayload(
                outcome=outcome,
                username=_account(match[3]),
                method=clean(f"ssh:{match[2]}"),
                source_ip=_source_ip(match[4]),
            )

        if match := _PAM_FAILURE.match(message):
            user = _PAM_USER.search(match[2])
            rhost = _PAM_RHOST.search(match[2])
            return AuthenticationPayload(
                outcome="failure",
                username=_account(user[1]) if user else "<unknown>",
                method=clean(f"pam:{match[1]}"),
                source_ip=_source_ip(rhost[1]) if rhost else None,
            )

        match = _PAM_SESSION.match(message)
        if match and match[1] not in _ROUTINE_SESSIONS:
            return AuthenticationPayload(
                outcome="success",
                username=_account(match[2]),
                method=clean(f"pam_session:{match[1]}"),
            )
        return None

    @staticmethod
    def _system_log(entry: _Entry, occurred_at: datetime) -> Observation | None:
        priority_text = _text(entry, "PRIORITY")
        # 4 is warning; lower numbers are more severe.
        if priority_text not in {"0", "1", "2", "3", "4"}:
            return None
        priority = int(priority_text)

        is_kernel = _text(entry, "_TRANSPORT") == "kernel"
        unit = _text(entry, "_SYSTEMD_UNIT")
        if not is_kernel and (not unit or unit.startswith(("user@", "session-"))):
            return None  # Desktop and user-session logs are private.
        if _text(entry, "_PID") == "1":
            # systemd logs about other units; only its own UNIT field is trusted.
            unit = _text(entry, "UNIT") or unit

        # Only kernel text is collected; service messages can contain anything.
        # Kernel-routed audit records can include full command lines.
        message = None
        if is_kernel:
            text = _text(entry, "MESSAGE")
            if text and not text.startswith("audit") and not _SENSITIVE.search(text):
                message = clean(text, 1024)

        severity = (
            Severity.HIGH
            if priority <= 2
            else Severity.MEDIUM
            if priority == 3
            else Severity.LOW
        )
        return Observation(
            SystemLogPayload(
                identifier=clean(_text(entry, "SYSLOG_IDENTIFIER")),
                unit=clean(unit) if unit else None,
                priority=priority,
                message_id=clean(_text(entry, "MESSAGE_ID"))
                if _text(entry, "MESSAGE_ID")
                else None,
                message=message,
            ),
            severity,
            occurred_at,
        )
