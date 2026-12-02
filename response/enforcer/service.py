"""Checks in with the response service, and applies or undoes its signed commands."""

import os
import secrets
import signal
import socket
import ssl
import threading
import time
from http.client import HTTPException
from typing import Any
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from actions import NETWORK_ACTIONS, ActionError, prepare, sync_network, undo
from checks import Refused, boot_id
from protocol import COMMANDS, MAX_CLOCK_SKEW_SECONDS, MAX_MESSAGE_BYTES, REPORT
from protocol import ProtocolError, seal, unseal
from settings import ACTIONS, MIN_DURATION, STATE_DIR, STOP_FILE, Settings
from store import Audit, Store

POLL_SECONDS = 5
REQUEST_TIMEOUT = 5
ISOLATION_CONTACT_SECONDS = 60
MAX_COMMAND_AGE = 120
MAX_COMMANDS = 50
SEEN_SECONDS = 3600
FINAL = frozenset({"simulated", "refused", "failed", "rolled_back"})
IN_EFFECT = frozenset({"applying", "active", "rollback_failed"})


def _notify(message: str) -> None:
    """Tell systemd that the service is ready or still working."""
    path = os.environ.get("NOTIFY_SOCKET")
    if not path:
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.sendto(message.encode(), "\0" + path[1:] if path[0] == "@" else path)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class Enforcer:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._store = Store(STATE_DIR)
        self._audit = Audit(STATE_DIR, settings.key)
        self._audit.check()
        self._boot_id = boot_id()
        self._last_contact = time.monotonic()
        self._stop = threading.Event()
        self._opener = build_opener(
            ProxyHandler({}),
            _NoRedirect(),
            HTTPSHandler(context=ssl.create_default_context(cafile=settings.ca_file)),
        )

    def run(self) -> None:
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, lambda *_: self._stop.set())
        self._audit.add("started", detail=self._settings.mode)
        # Start clean. Nothing from an earlier run is allowed to continue.
        self.undo_all("The enforcer restarted")
        _notify("READY=1")
        while not self._stop.is_set():
            _notify("WATCHDOG=1")
            self._undo_expired()
            if STOP_FILE.exists():
                self.undo_all("The local emergency stop is on")
            try:
                self._poll()
            except (OSError, HTTPException, ProtocolError, ValueError) as error:
                print(f"Check-in failed: {type(error).__name__}", flush=True)
            self._check_contact()
            self._stop.wait(POLL_SECONDS)
        self._audit.add("stopped")
        self.undo_all("The enforcer stopped")

    # Undoing actions. This never needs the service or a valid audit log.

    def undo_all(self, reason: str) -> bool:
        for command_id in list(self._store.commands):
            self._undo(command_id, reason)
        if not self._network_entries():
            try:
                # Also clears rules that the saved state does not know about.
                sync_network([], self._settings)
            except ActionError:
                return False
        return all(
            entry["status"] not in IN_EFFECT for entry in self._store.commands.values()
        )

    def _undo_expired(self) -> None:
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        for command_id, entry in list(self._store.commands.items()):
            if entry["status"] == "rollback_failed":
                self._undo(command_id, "Retrying")
            elif entry["status"] in IN_EFFECT and entry["expires_at"] <= now:
                self._undo(command_id, "The time limit ended")

    def _check_contact(self) -> None:
        active = [
            entry
            for entry in self._store.commands.values()
            if entry["status"] in IN_EFFECT
        ]
        limit = self._settings.lost_contact_seconds
        if any(entry["action"] == "isolate_host" for entry in active):
            # Quickly undo isolation that cuts off the response service.
            limit = ISOLATION_CONTACT_SECONDS
        if active and time.monotonic() - self._last_contact > limit:
            self.undo_all("Contact with the response service was lost")

    def _undo(self, command_id: str, reason: str) -> None:
        entry = self._store.commands[command_id]
        if entry["status"] not in IN_EFFECT:
            return
        try:
            if entry["boot_id"] != self._boot_id:
                detail = "The restriction ended when the device restarted"
            elif entry["action"] in NETWORK_ACTIONS:
                sync_network(self._network_entries(without=command_id), self._settings)
                detail = "Removed the network rule"
            else:
                detail = undo(entry["action"], entry["undo"])
            entry["status"] = "rolled_back"
        except Exception as error:
            # Keep the undo details and try again.
            detail = str(error) if isinstance(error, ActionError) else type(error).__name__
            if entry["status"] == "rollback_failed" and entry["detail"].endswith(detail):
                return
            entry["status"] = "rollback_failed"
        entry["detail"] = f"{reason}: {detail}"[:512]
        self._save()
        self._audit.add(entry["status"], command_id, entry["detail"])

    def _save(self) -> bool:
        try:
            self._store.save()
        except OSError as error:
            print(f"State could not be saved: {type(error).__name__}", flush=True)
            return False
        return True

    def _network_entries(self, without: str = "") -> list[dict[str, Any]]:
        return [
            entry
            for command_id, entry in self._store.commands.items()
            if command_id != without
            and entry["action"] in NETWORK_ACTIONS
            and entry["status"] in IN_EFFECT
            and entry["boot_id"] == self._boot_id
            and entry["undo"]
        ]

    # Checking in

    def _readiness(self) -> str:
        """Return why new actions are blocked, or an empty string if they are not."""
        if STOP_FILE.exists():
            return "The local emergency stop is on"
        if not self._audit.valid:
            return "The local audit log is invalid or cannot be saved"
        if any(
            entry["status"] == "rollback_failed"
            for entry in self._store.commands.values()
        ):
            return "A rollback has failed"
        return ""

    def _poll(self) -> None:
        now = time.clock_gettime(time.CLOCK_BOOTTIME)
        blocked = self._readiness()
        nonce = secrets.token_hex(16)
        report = {
            "nonce": nonce,
            "time": time.time(),
            "boot_id": self._boot_id,
            "mode": self._settings.mode,
            "ready": not blocked,
            "detail": blocked,
            "commands": [
                {
                    "id": command_id,
                    "status": entry["status"],
                    "detail": entry["detail"],
                    "expires_in": max(0.0, entry["expires_at"] - now),
                }
                for command_id, entry in self._store.commands.items()
            ],
        }
        settings = self._settings
        request = Request(
            f"{settings.backend_url}/api/v1/enforcer/poll",
            data=seal(settings.key, REPORT, settings.asset_id, report),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self._opener.open(request, timeout=REQUEST_TIMEOUT) as response:
            body = response.read(MAX_MESSAGE_BYTES + 1)
        reply = unseal(settings.key, COMMANDS, settings.asset_id, body)
        # The nonce ties the reply to this request, so an old reply cannot be reused.
        if (
            reply.get("nonce") != nonce
            or abs(time.time() - float(reply["time"])) > MAX_CLOCK_SKEW_SECONDS
        ):
            raise ProtocolError("the reply is old or does not match")
        self._last_contact = time.monotonic()
        self._handle(reply)

    def _handle(self, reply: dict[str, Any]) -> None:
        for command_id in reply["acknowledged"]:
            entry = self._store.commands.get(command_id)
            if entry is not None and entry["status"] in FINAL:
                del self._store.commands[command_id]
                self._store.seen[command_id] = time.time() + SEEN_SECONDS
        for command_id in reply["rollback"]:
            if command_id in self._store.commands:
                self._undo(command_id, "Requested by the response service")
            elif len(self._store.commands) < MAX_COMMANDS:
                # Saving the ID means a delayed command cannot run later.
                self._store.commands[command_id] = self._entry(
                    "unknown", "rolled_back", "It was not in effect"
                )
        self._save()
        if reply["emergency_stop"] is not False:
            self.undo_all("The emergency stop is on")
            return
        for command in reply["commands"]:
            self._execute(command)

    def _entry(
        self, action: str, status: str, detail: str, expires_at: float = 0.0
    ) -> dict[str, Any]:
        return {
            "action": action,
            "status": status,
            "detail": detail,
            "boot_id": self._boot_id,
            "expires_at": expires_at,
            "undo": {},
        }

    def _execute(self, command: dict[str, Any]) -> None:
        command_id = str(command["id"])
        if (
            command_id in self._store.commands
            or command_id in self._store.seen
            or len(self._store.commands) >= MAX_COMMANDS
            or self._readiness()
        ):
            return
        action = str(command["action"])
        target = command["target"]
        duration = command["duration_seconds"]
        entry = self._entry(action, "applying", "Checking")
        self._store.commands[command_id] = entry
        started = False

        def save(data: dict[str, Any]) -> None:
            """Save how to undo the action before applying it."""
            nonlocal started
            entry["undo"] = data
            started = True
            if not self._save():
                raise ActionError("the undo details could not be saved")
            self._audit.add("applying", command_id, action)
            if not self._audit.valid:
                raise ActionError("the audit record could not be saved")

        try:
            remaining = float(command["valid_until"]) - time.time()
            if not 0 < remaining <= MAX_COMMAND_AGE:
                raise Refused("the command has expired")
            if action not in ACTIONS or action not in self._settings.allowed_actions:
                raise Refused("this device does not allow the action")
            if (
                type(duration) is not int
                or not MIN_DURATION <= duration <= self._settings.max_duration_seconds
            ):
                raise Refused("the duration is longer or shorter than this device allows")
            if command["mode"] not in ("dry_run", "enforce") or not isinstance(
                target, dict
            ):
                raise Refused("the command is invalid")
            entry["expires_at"] = time.clock_gettime(time.CLOCK_BOOTTIME) + duration
            # Both the service and this device must be in enforce mode.
            enforce = (
                command["mode"] == "enforce" and self._settings.mode == "enforce"
            )
            detail = prepare(action, target, self._settings, save if enforce else None)
            if enforce and action in NETWORK_ACTIONS:
                sync_network(self._network_entries(), self._settings)
            entry["status"] = "active" if enforce else "simulated"
            entry["detail"] = detail[:512]
        except Refused as error:
            entry["status"], entry["detail"] = "refused", str(error)
        except Exception as error:
            # The action may be partly applied, so undo it.
            entry["detail"] = (
                str(error) if isinstance(error, ActionError) else type(error).__name__
            )
            if started:
                self._undo(command_id, f"Could not be applied ({entry['detail']})")
                return
            entry["status"] = "failed"
        saved = self._save()
        self._audit.add(entry["status"], command_id, entry["detail"])
        if entry["status"] == "active" and not (saved and self._audit.valid):
            self._undo(command_id, "The result could not be saved")
