"""OpenCanary integration. All data from the sensor is treated as untrusted.

The controller writes one config file. The sensor writes its log and status to a small
in-memory volume that the controller can only read.
"""

import hashlib
import json
import logging
import os
import stat
import time
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from deception.catalog import ServiceName

logger = logging.getLogger(__name__)

CONFIG_FILE = "sensor.json"
STATUS_FILE = "status.json"
LOG_FILE = "events.jsonl"
SENSOR_LOG_PATH = f"/logs/{LOG_FILE}"
# The sensor stops all its services if the controller does not renew this in time.
LEASE_SECONDS = 60
STATUS_MAX_AGE_SECONDS = 20

MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_READ_BYTES = 256 * 1024
MAX_LINE_BYTES = 32 * 1024
MAX_STATUS_BYTES = 4096

# Ports inside the sensor container. They must match infra/compose.yaml and
# infra/sensor/supervisor.py.
CONTAINER_PORTS = {
    ServiceName.FTP: 2121,
    ServiceName.HTTP: 8080,
    ServiceName.SSH: 2222,
    ServiceName.TELNET: 2323,
    ServiceName.MYSQL: 3306,
    ServiceName.REDIS: 6379,
}


def opencanary_config(services: Collection[ServiceName]) -> dict[str, Any]:
    """Build the OpenCanary config. It never includes an account that would work."""
    config: dict[str, Any] = {
        "device.node_id": "aegis-decoy",
        "ftp.banner": "FTP server ready",
        "ftp.log_auth_attempt_initiated": True,
        "http.banner": "nginx",
        "http.skin": "nasLogin",
        "ssh.version": "SSH-2.0-OpenSSH_9.6",
        "ssh.key_path": "/tmp",
        "telnet.banner": "",
        "telnet.log_tcp_connection": True,
        "mysql.banner": "8.0.36",
        "mysql.log_connection_made": True,
        # Redis commands can contain passwords, so log none of their text.
        "redis.max_arg_length": 0,
        "logger": {
            "class": "PyLogger",
            "kwargs": {
                "formatters": {"plain": {"format": "%(message)s"}},
                "handlers": {
                    "file": {
                        "class": "logging.handlers.RotatingFileHandler",
                        "formatter": "plain",
                        "filename": SENSOR_LOG_PATH,
                        "maxBytes": MAX_LOG_BYTES,
                        "backupCount": 1,
                    }
                },
            },
        },
    }
    for service in ServiceName:
        config[f"{service.value}.enabled"] = service in services
        config[f"{service.value}.port"] = CONTAINER_PORTS[service]
    return config


def config_hash(config: dict[str, Any]) -> str:
    """Hash the config. infra/sensor/supervisor.py must do this the same way."""
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def write_config(directory: Path, services: Collection[ServiceName]) -> str:
    """Write the config and renew the lease. Returns the config hash."""
    config = opencanary_config(services)
    document = {
        "lease_until": int(time.time()) + LEASE_SECONDS,
        "opencanary": config,
    }
    draft = directory / f".{CONFIG_FILE}.tmp"
    draft.write_text(json.dumps(document))
    draft.chmod(0o644)  # The sensor runs as a different user.
    # Replacing the whole file means the sensor never reads a partial one.
    os.replace(draft, directory / CONFIG_FILE)
    return config_hash(config)


def _open_untrusted(path: Path) -> int | None:
    """Open a regular file without following a symlink or blocking on a pipe."""
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        return None
    return descriptor


class SensorStatus(BaseModel):
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    config_hash: Annotated[str, Field(max_length=64)]
    services: Annotated[frozenset[ServiceName], Field(max_length=10)]
    updated_at: float

    @property
    def is_recent(self) -> bool:
        return abs(time.time() - self.updated_at) <= STATUS_MAX_AGE_SECONDS


def read_status(directory: Path) -> SensorStatus | None:
    """Return the sensor's status, or None if it is missing, invalid or too old."""
    descriptor = _open_untrusted(directory / STATUS_FILE)
    if descriptor is None:
        return None
    with open(descriptor, "rb") as file:
        data = file.read(MAX_STATUS_BYTES + 1)
    if len(data) > MAX_STATUS_BYTES:
        return None
    try:
        status = SensorStatus.model_validate_json(data)
    except ValidationError:
        return None
    return status if status.is_recent else None


@dataclass(frozen=True, slots=True)
class LogPosition:
    inode: int
    offset: int


class SensorLog:
    """Reads new lines from the log, including after it rotates.

    The position is saved only after the events are stored, so a failure cannot lose
    them. After a restart, the log is read again and duplicate events are ignored.
    """

    def __init__(self, directory: Path) -> None:
        self._paths = (directory / f"{LOG_FILE}.1", directory / LOG_FILE)
        self._position: LogPosition | None = None

    def commit(self, position: LogPosition | None) -> None:
        if position is not None:
            self._position = position

    def read(self) -> tuple[list[bytes], LogPosition | None]:
        """Return some complete lines, and the position to commit once saved."""
        opened: list[int] = []
        try:
            for path in self._paths:
                descriptor = _open_untrusted(path)
                if descriptor is not None:
                    opened.append(descriptor)
            return self._read_next(opened)
        finally:
            for descriptor in opened:
                os.close(descriptor)

    def _read_next(
        self, descriptors: Sequence[int]
    ) -> tuple[list[bytes], LogPosition | None]:
        if not descriptors:
            return [], None
        inodes = [os.fstat(descriptor).st_ino for descriptor in descriptors]
        start, offset = 0, 0
        if self._position is not None:
            if self._position.inode in inodes:
                start = inodes.index(self._position.inode)
                offset = self._position.offset
            else:
                # The log rotated more than once since the last read.
                logger.warning("sensor_log_gap")

        for index in range(start, len(descriptors)):
            descriptor, inode = descriptors[index], inodes[index]
            if offset > os.fstat(descriptor).st_size:
                offset = 0  # The file was replaced and reused the same inode.
            data = os.pread(descriptor, MAX_READ_BYTES, offset)
            end = data.rfind(b"\n") + 1
            is_last = index == len(descriptors) - 1
            if end:
                lines = [
                    line
                    for line in data[:end].splitlines()
                    if 0 < len(line) <= MAX_LINE_BYTES
                ]
                return lines, LogPosition(inode, offset + end)
            if len(data) > MAX_LINE_BYTES:
                # Skip an oversized line, so it cannot block those after it.
                return [], LogPosition(inode, offset + len(data))
            if is_last:
                # Wait for the rest of the line.
                return [], LogPosition(inode, offset)
            offset = 0  # This older file is finished, so read the next one.
        return [], None
