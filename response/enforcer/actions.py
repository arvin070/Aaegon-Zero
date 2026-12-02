"""Applies and undoes actions. Only fixed system programs are run, never a shell."""

import ipaddress
import json
import os
import re
import signal
import subprocess
import time
from collections.abc import Callable, Iterable
from typing import Any

from checks import (
    Refused,
    boot_id,
    check_address,
    check_isolation,
    check_process,
    check_user,
    is_trusted,
    read_process,
)
from settings import Settings

COMMAND_TIMEOUT = 10
MAX_SESSIONS = 3
TABLE = "aegis_containment"
NETWORK_ACTIONS = frozenset({"block_address", "isolate_host"})

_SCOPE = re.compile(r"^session-[A-Za-z0-9]{1,32}\.scope$")
_SESSION = re.compile(r"^[A-Za-z0-9]{1,32}$")
_USERNAME = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")

Undo = dict[str, Any]
Save = Callable[[Undo], None]


class ActionError(Exception):
    """An action could not be applied or undone."""


def _run(*command: str, stdin: str | None = None) -> str:
    try:
        result = subprocess.run(
            command,
            input=stdin,
            stdin=subprocess.DEVNULL if stdin is None else None,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT,
            env={"LC_ALL": "C.UTF-8", "PATH": "/usr/bin"},
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ActionError(f"{command[0]} did not finish") from error
    if result.returncode != 0:
        raise ActionError(f"{command[0]} failed with status {result.returncode}")
    return result.stdout


def _properties(text: str) -> dict[str, str]:
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


# Processes


def _identity(target: dict[str, Any]) -> tuple[int, int]:
    pid, ticks = target.get("pid"), target.get("start_ticks")
    if type(pid) is not int or type(ticks) is not int or pid < 2 or ticks < 1:
        raise Refused("the process target is invalid")
    if target.get("boot_id") != boot_id():
        raise Refused("the device has restarted since the process was seen")
    return pid, ticks


def _open_process(pid: int, ticks: int) -> int | None:
    """Open a handle to this exact process, or return None if it has ended.

    Checking after opening the handle means a reused PID can never be signalled.
    """
    try:
        handle = os.pidfd_open(pid)
    except ProcessLookupError:
        return None
    process = read_process(pid)
    if process is None or process.start_ticks != ticks:
        os.close(handle)
        return None
    return handle


def _wait_for_state(pid: int, ticks: int, *, stopped: bool) -> bool:
    for _ in range(20):
        process = read_process(pid)
        if process is None or process.start_ticks != ticks:
            return not stopped
        if (process.state == "T") is stopped:
            return True
        time.sleep(0.05)
    return False


def _suspend_process(
    target: dict[str, Any], settings: Settings, save: Save | None
) -> str:
    pid, ticks = _identity(target)
    handle = _open_process(pid, ticks)
    if handle is None:
        raise Refused("the process has ended")
    try:
        process = read_process(pid)
        if process is None:
            raise Refused("the process has ended")
        check_process(pid, process, settings)
        if process.state in ("T", "t"):
            raise Refused("something else has already paused the process")
        if save is None:
            return f"Would pause process {pid}"
        save({"pid": pid, "start_ticks": ticks})
        signal.pidfd_send_signal(handle, signal.SIGSTOP)
        if not _wait_for_state(pid, ticks, stopped=True):
            raise ActionError("the process did not pause")
        return f"Paused process {pid}"
    finally:
        os.close(handle)


def _resume_process(undo: Undo) -> str:
    pid, ticks = undo["pid"], undo["start_ticks"]
    handle = _open_process(pid, ticks)
    if handle is None:
        return "The process has already ended"
    try:
        signal.pidfd_send_signal(handle, signal.SIGCONT)
    except ProcessLookupError:
        return "The process has already ended"
    finally:
        os.close(handle)
    if not _wait_for_state(pid, ticks, stopped=False):
        raise ActionError("the process did not resume")
    return f"Resumed process {pid}"


# Sessions


def _unit_state(scope: str) -> tuple[str, str]:
    data = _properties(
        _run(
            "/usr/bin/systemctl",
            "show",
            "--property=InvocationID,FreezerState",
            "--",
            scope,
        )
    )
    return data.get("InvocationID", ""), data.get("FreezerState", "")


def _find_sessions(target: dict[str, Any], settings: Settings) -> list[str]:
    username, source = target.get("username"), target.get("source_ip")
    if not isinstance(username, str) or not _USERNAME.match(username):
        raise Refused("the account name is invalid")
    try:
        address = ipaddress.ip_address(str(source))
    except ValueError:
        raise Refused("the source address is invalid") from None
    if is_trusted(address, settings):
        raise Refused("sessions from trusted networks are protected")

    try:
        sessions = json.loads(
            _run("/usr/bin/loginctl", "list-sessions", "--json=short") or "[]"
        )
        names = [str(item["session"]) for item in sessions]
    except (ValueError, KeyError, TypeError):
        raise ActionError("the session list could not be read") from None

    scopes: list[str] = []
    for name in names:
        if not _SESSION.match(name):
            continue
        data = _properties(
            _run(
                "/usr/bin/loginctl",
                "show-session",
                "--property=Name,User,Remote,RemoteHost,Seat,Scope,Class",
                "--",
                name,
            )
        )
        # Never freeze a session at the device itself.
        if (
            data.get("Name") != username
            or data.get("Remote") != "yes"
            or data.get("Seat")
            or data.get("Class") != "user"
        ):
            continue
        try:
            if ipaddress.ip_address(data.get("RemoteHost", "")) != address:
                continue
        except ValueError:
            continue
        check_user(username, int(data["User"]), settings)
        scope = data.get("Scope", "")
        if not _SCOPE.match(scope):
            raise Refused("the session cannot be frozen safely")
        scopes.append(scope)
    if not scopes:
        raise Refused("no matching remote session was found")
    if len(scopes) > MAX_SESSIONS:
        raise Refused("too many sessions match")
    return scopes


def _restrict_session(
    target: dict[str, Any], settings: Settings, save: Save | None
) -> str:
    frozen: list[dict[str, str]] = []
    for scope in _find_sessions(target, settings):
        invocation, state = _unit_state(scope)
        if not invocation or state != "running":
            raise Refused("a session is already frozen or cannot be frozen")
        frozen.append({"scope": scope, "invocation": invocation})
    if save is None:
        return f"Would freeze {len(frozen)} remote sessions"
    # Saved before freezing anything, so a crash part way through can be undone.
    save({"scopes": frozen})
    for item in frozen:
        _run("/usr/bin/systemctl", "freeze", "--", item["scope"])
        if _unit_state(item["scope"])[1] != "frozen":
            raise ActionError("a session did not freeze")
    return f"Froze {len(frozen)} remote sessions"


def _thaw_sessions(undo: Undo) -> str:
    failed = 0
    for item in undo["scopes"]:
        try:
            invocation, state = _unit_state(item["scope"])
            if invocation != item["invocation"] or state == "running":
                continue  # The session has ended or is already running.
            _run("/usr/bin/systemctl", "thaw", "--", item["scope"])
            if _unit_state(item["scope"])[1] != "running":
                failed += 1
        except ActionError:
            failed += 1  # Still try the others.
    if failed:
        raise ActionError(f"{failed} sessions could not be unfrozen")
    return "Unfroze the sessions"


# Network


def _ruleset(entries: Iterable[dict[str, Any]], settings: Settings) -> str:
    """Build the whole table, so the result never depends on its earlier contents.

    Every element has a kernel timeout, so restrictions end even if this program fails.
    """
    blocked: dict[int, list[str]] = {4: [], 6: []}
    isolate_seconds = 0
    for entry in entries:
        seconds = max(1, int(entry["expires_at"] - time.clock_gettime(time.CLOCK_BOOTTIME)))
        if entry["action"] == "isolate_host":
            isolate_seconds = max(isolate_seconds, seconds)
        else:
            address = ipaddress.ip_address(entry["undo"]["address"])
            blocked[address.version].append(f"{address} timeout {seconds}s")

    # Adding and then deleting the table works whether or not it already exists.
    lines = [f"table inet {TABLE}", f"delete table inet {TABLE}"]
    if not blocked[4] and not blocked[6] and not isolate_seconds:
        return "\n".join(lines) + "\n"

    # Two halves cover every address without using a /0 element.
    halves = {4: ("0.0.0.0/1", "128.0.0.0/1"), 6: ("::/1", "8000::/1")}
    lines.append(f"table inet {TABLE} {{")
    for version in (4, 6):
        kind = f"ipv{version}_addr"
        trusted = [
            str(network)
            for network in ipaddress.collapse_addresses(
                [n for n in settings.trusted_networks if n.version == version]
            )
        ]
        isolated = (
            [f"{half} timeout {isolate_seconds}s" for half in halves[version]]
            if isolate_seconds
            else []
        )
        for name, flags, elements in (
            ("trusted", "interval", trusted),
            ("blocked", "timeout", sorted(set(blocked[version]))),
            ("isolated", "interval, timeout", isolated),
        ):
            lines.append(f"set {name}{version} {{ type {kind}; flags {flags};")
            if elements:
                lines.append(f"elements = {{ {', '.join(elements)} }}")
            lines.append("}")

    essential = [
        "udp sport 67 udp dport 68 accept",
        "udp sport 68 udp dport 67 accept",
        "udp sport 547 udp dport 546 accept",
        "udp sport 546 udp dport 547 accept",
        "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, "
        "nd-router-solicit, nd-router-advert } accept",
    ]
    for chain, interface, fields in (
        ("input", "iifname", ("saddr",)),
        ("output", "oifname", ("daddr",)),
        ("forward", None, ("saddr", "daddr")),
    ):
        # Running before other rules lets them still block what is accepted here.
        lines.append(
            f"chain {chain} {{ type filter hook {chain} priority -10; policy accept;"
        )
        if interface:
            lines.append(f'{interface} "lo" accept')
        families = (("ip", 4), ("ip6", 6))
        for family, version in families:
            for name in fields:
                lines.append(f"{family} {name} @blocked{version} drop")
        for family, version in families:
            # Forwarded traffic must be trusted at both ends.
            match = " ".join(f"{family} {name} @trusted{version}" for name in fields)
            lines.append(f"{match} accept")
        if interface:
            lines += essential
        for family, version in families:
            lines.append(f"{family} {fields[0]} @isolated{version} drop")
        lines.append("}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def sync_network(entries: Iterable[dict[str, Any]], settings: Settings) -> None:
    """Replace this program's nftables table in one step. Other tables are not changed."""
    _run("/usr/bin/nft", "-f", "-", stdin=_ruleset(entries, settings))


# All actions


def prepare(
    action: str, target: dict[str, Any], settings: Settings, save: Save | None
) -> str:
    """Check an action and apply it. If save is None, only check it.

    For network actions, the caller must then call sync_network().
    """
    expected = {
        "suspend_process": "process",
        "restrict_session": "session",
        "block_address": "address",
        "isolate_host": "host",
    }
    if action not in expected or target.get("type") != expected[action]:
        raise Refused("the action and target do not match")
    match action:
        case "suspend_process":
            return _suspend_process(target, settings, save)
        case "restrict_session":
            return _restrict_session(target, settings, save)
        case "block_address":
            address = check_address(target.get("address"), settings)
            if save is not None:
                save({"address": str(address)})
            return f"{'Blocked' if save else 'Would block'} {address}"
        case _:
            check_isolation(settings)
            if save is not None:
                save({"host": True})
            return (
                "Isolated this device, except from trusted networks"
                if save
                else "Would isolate this device, except from trusted networks"
            )


def undo(action: str, data: Undo) -> str:
    """Undo a process or session action. Repeating this is safe."""
    if not data:
        return "Nothing had been applied"
    if action == "suspend_process":
        return _resume_process(data)
    if action == "restrict_session":
        return _thaw_sessions(data)
    raise ActionError("network actions are undone by updating the rules")
