"""Agent settings: AEGIS_AGENT_* plus the shared AEGIS_* settings."""

import ipaddress
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field, field_validator

from shared.config import CoreSettings
from shared.events import MAX_BATCH_EVENTS

Seconds = Annotated[float, Field(ge=1, le=3600)]

DEFAULT_FILE_PATHS = tuple(
    Path(path)
    for path in (
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/pam.d",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d",
        "/etc/ld.so.preload",
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/systemd/system",
        "/usr/local/bin",
    )
)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class AgentSettings(CoreSettings):
    agent_backend_url: str
    agent_token_file: Path
    agent_state_dir: Path
    agent_ca_file: Path | None = None

    agent_process_interval: Seconds = 2
    agent_journal_interval: Seconds = 5
    agent_network_interval: Seconds = 10
    agent_resource_interval: Seconds = 30
    agent_heartbeat_interval: Seconds = 30
    agent_file_interval: Seconds = 60
    agent_send_interval: Seconds = 5

    agent_batch_events: int = Field(default=200, ge=1, le=MAX_BATCH_EVENTS)
    agent_buffer_megabytes: int = Field(default=64, ge=1, le=1024)
    agent_file_paths: tuple[Path, ...] = DEFAULT_FILE_PATHS

    @field_validator("agent_backend_url")
    @classmethod
    def check_backend_url(cls, value: str) -> str:
        url = urlsplit(value)
        if not url.hostname or url.username or url.password or url.query or url.fragment:
            raise ValueError("must be a plain URL without credentials or a query")
        if url.scheme != "https" and not (
            url.scheme == "http" and _is_loopback(url.hostname)
        ):
            raise ValueError("must use https unless the host is loopback")
        return value.rstrip("/")

    @field_validator("agent_file_paths")
    @classmethod
    def check_file_paths(cls, value: tuple[Path, ...]) -> tuple[Path, ...]:
        if any(not path.is_absolute() or ".." in path.parts for path in value):
            raise ValueError("paths must be absolute and must not contain '..'")
        return value

    def read_token(self) -> str:
        token = self.agent_token_file.read_text(encoding="ascii").strip()
        if len(token) < 32 or not token.isalnum():
            raise ValueError("agent token must be at least 32 letters and digits")
        return token
