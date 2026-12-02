"""The only decoys that can be created. Requests cannot supply their own content."""

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum


class DecoyKind(StrEnum):
    SERVICE = "service"
    FILE = "file"


class ServiceName(StrEnum):
    FTP = "ftp"
    HTTP = "http"
    SSH = "ssh"
    TELNET = "telnet"
    MYSQL = "mysql"
    REDIS = "redis"


class FileTemplate(StrEnum):
    DATABASE_CONFIG = "database_config"
    SSH_ACCESS = "ssh_access"
    FTP_BACKUP = "ftp_backup"
    WEB_LOGIN = "web_login"


@dataclass(frozen=True, slots=True)
class _FileSpec:
    # The decoy service this file points to. It detects attempts to use the account.
    service: ServiceName
    prefix: str
    extension: str
    render: Callable[[str, int, str, str], str]


@dataclass(frozen=True, slots=True)
class SyntheticFile:
    filename: str
    username: str
    content: str

    @property
    def content_hash(self) -> str:
        return hashlib.sha256(self.content.encode()).hexdigest()


def _database(address: str, port: int, username: str, password: str) -> str:
    return (
        "# Nightly report export\n"
        f"DB_HOST={address}\n"
        f"DB_PORT={port}\n"
        "DB_NAME=reports\n"
        f"DB_USER={username}\n"
        f"DB_PASSWORD={password}\n"
    )


def _ssh(address: str, port: int, username: str, password: str) -> str:
    return (
        "Maintenance access\n"
        f"Host: {address}\n"
        f"Port: {port}\n"
        f"User: {username}\n"
        f"Password: {password}\n"
    )


def _ftp(address: str, port: int, username: str, password: str) -> str:
    return (
        "[backup]\n"
        "protocol = ftp\n"
        f"host = {address}\n"
        f"port = {port}\n"
        f"username = {username}\n"
        f"password = {password}\n"
    )


def _web(address: str, port: int, username: str, password: str) -> str:
    host = f"[{address}]" if ":" in address else address
    return (
        "Storage admin page\n"
        f"URL: http://{host}:{port}/\n"
        f"User: {username}\n"
        f"Password: {password}\n"
    )


FILE_SPECS = {
    FileTemplate.DATABASE_CONFIG: _FileSpec(
        ServiceName.MYSQL, "report-export", "conf", _database
    ),
    FileTemplate.SSH_ACCESS: _FileSpec(
        ServiceName.SSH, "maintenance-access", "txt", _ssh
    ),
    FileTemplate.FTP_BACKUP: _FileSpec(ServiceName.FTP, "backup-sync", "conf", _ftp),
    FileTemplate.WEB_LOGIN: _FileSpec(
        ServiceName.HTTP, "storage-admin", "txt", _web
    ),
}

# Ports used to match attack-path steps with similar decoy services.
ENDPOINT_SERVICES = {
    "tcp/21": ServiceName.FTP,
    "tcp/22": ServiceName.SSH,
    "tcp/23": ServiceName.TELNET,
    "tcp/80": ServiceName.HTTP,
    "tcp/443": ServiceName.HTTP,
    "tcp/3306": ServiceName.MYSQL,
    "tcp/6379": ServiceName.REDIS,
    "tcp/8080": ServiceName.HTTP,
}
SERVICE_FILES = {spec.service: template for template, spec in FILE_SPECS.items()}


def create_file(template: FileTemplate, address: str, port: int) -> SyntheticFile:
    """Create a file with a random account that does not exist on any system."""
    spec = FILE_SPECS[template]
    # 48 random bits, so it cannot realistically match a real account.
    username = f"svc-{secrets.token_hex(6)}"
    password = secrets.token_urlsafe(16)
    return SyntheticFile(
        filename=f"{spec.prefix}-{secrets.token_hex(4)}.{spec.extension}",
        username=username,
        content=spec.render(address, port, username, password),
    )
