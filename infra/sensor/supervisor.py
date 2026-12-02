"""Runs OpenCanary while the controller's lease is valid.

It uses only the standard library. It cannot contact the controller: it reads one
config file and writes one status file. Any problem stops the services.
"""

import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path

CONFIG = Path("/config/sensor.json")
STATUS = Path("/logs/status.json")
HOME = Path("/tmp")
COMMAND = (
    "/opt/canary/bin/twistd",
    "--nodaemon",
    "--pidfile=",
    "--python=/app/sensor.tac",
)

MAX_CONFIG_BYTES = 64 * 1024
MAX_LEASE_SECONDS = 120
POLL_SECONDS = 2
RESTART_SECONDS = 10
STOP_SECONDS = 5
LISTENING = "0A"

# Must match deception/sensor.py and infra/compose.yaml.
PORTS = {
    "ftp": 2121,
    "http": 8080,
    "ssh": 2222,
    "telnet": 2323,
    "mysql": 3306,
    "redis": 6379,
}

stopping = False


def request_stop(*_: object) -> None:
    global stopping
    stopping = True


def read_config() -> dict | None:
    """Return the config only if its lease is valid."""
    try:
        with CONFIG.open("rb") as file:
            data = file.read(MAX_CONFIG_BYTES + 1)
        if len(data) > MAX_CONFIG_BYTES:
            return None
        document = json.loads(data)
        remaining = float(document["lease_until"]) - time.time()
        config = document["opencanary"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    # A lease that is too long also stops the services.
    if not 0 < remaining <= MAX_LEASE_SECONDS or not isinstance(config, dict):
        return None
    return config


def config_hash(config: dict) -> str:
    """Must match deception.sensor.config_hash."""
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def listening_services() -> list[str]:
    """Find open ports without connecting, which would look like an attacker."""
    ports: set[int] = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if fields[3] == LISTENING:
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
    return sorted(service for service, port in PORTS.items() if port in ports)


def write_status(current_hash: str) -> None:
    draft = STATUS.with_name(".status.tmp")
    try:
        draft.write_text(
            json.dumps(
                {
                    "config_hash": current_hash,
                    "services": listening_services(),
                    "updated_at": time.time(),
                }
            )
        )
        os.replace(draft, STATUS)
    except OSError:
        pass  # The log volume may be full. Without a status, the sensor looks offline.


def start(config: dict) -> subprocess.Popen[bytes]:
    # OpenCanary reads this copy, so the file cannot change while it starts.
    (HOME / ".opencanary.conf").write_text(json.dumps(config))
    return subprocess.Popen(
        COMMAND,
        cwd=HOME,
        # Pass no other environment variables to OpenCanary.
        env={"HOME": str(HOME), "PATH": "/opt/canary/bin:/usr/bin:/bin"},
        stdin=subprocess.DEVNULL,
        # Output could include what someone submitted, so discard it.
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def stop(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main() -> None:
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    # The controller runs as a different user and must be able to read the log.
    os.umask(0o022)
    process: subprocess.Popen[bytes] | None = None
    running_hash = ""
    next_start = 0.0

    while not stopping:
        config = read_config()
        wanted_hash = config_hash(config) if config is not None else ""
        if process is not None and (
            wanted_hash != running_hash or process.poll() is not None
        ):
            stop(process)
            process = None
        enabled = config is not None and any(
            config.get(f"{service}.enabled") is True for service in PORTS
        )
        if process is None and config is not None:
            if not enabled:
                running_hash = wanted_hash
            elif wanted_hash != running_hash or time.monotonic() >= next_start:
                # Restart a crashed service only after a delay.
                running_hash = wanted_hash
                next_start = time.monotonic() + RESTART_SECONDS
                try:
                    process = start(config)
                except OSError:
                    process = None
        if config is None:
            running_hash = ""
        write_status(running_hash)
        time.sleep(POLL_SECONDS)

    if process is not None:
        stop(process)


if __name__ == "__main__":
    main()
