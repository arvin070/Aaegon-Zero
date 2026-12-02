"""The device's own root-owned policy. The service cannot change or override it."""

import ipaddress
import os
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from identity import device_asset_id
from protocol import parse_key

CONFIG = Path("/etc/aegiszero/enforcer.toml")
KEY = Path("/etc/aegiszero/enforcer-key")
# If this file exists, everything is undone and nothing new is applied.
STOP_FILE = Path("/etc/aegiszero/enforcer.stop")
STATE_DIR = Path("/var/lib/aegis-enforcer")

ACTIONS = frozenset(
    {"block_address", "isolate_host", "restrict_session", "suspend_process"}
)
MIN_DURATION = 60
MAX_DURATION = 3600

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class SettingsError(Exception):
    """The settings are invalid, or someone other than root can change them."""


@dataclass(frozen=True)
class Settings:
    asset_id: str
    key: bytes
    backend_url: str
    ca_file: str | None
    mode: str
    allowed_actions: frozenset[str]
    max_duration_seconds: int
    protected_users: frozenset[str]
    protected_processes: frozenset[str]
    allowed_units: frozenset[str]
    trusted_networks: tuple[Network, ...]
    lost_contact_seconds: int


def _read_private(path: Path, *, secret: bool) -> bytes:
    """Read a file only if root owns it and nobody else can change it."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with open(descriptor, "rb") as file:
        info = os.fstat(descriptor)
        forbidden = 0o077 if secret else 0o022
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & forbidden
        ):
            raise SettingsError(f"{path} has unsafe ownership or permissions")
        return file.read(64 * 1024)


def _strings(data: dict, name: str) -> frozenset[str]:
    value = data.pop(name, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise SettingsError(f"{name} must be a list of text values")
    return frozenset(value)


def _integer(data: dict, name: str, default: int, low: int, high: int) -> int:
    value = data.pop(name, default)
    if type(value) is not int or not low <= value <= high:
        raise SettingsError(f"{name} must be from {low} to {high}")
    return value


def _check_url(value: object) -> str:
    if not isinstance(value, str):
        raise SettingsError("backend_url is missing")
    url = urlsplit(value)
    host = url.hostname or ""
    try:
        is_local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_local = host == "localhost"
    if (
        not host
        or url.username
        or url.password
        or url.query
        or url.fragment
        or url.path not in ("", "/")
        or not (url.scheme == "https" or (url.scheme == "http" and is_local))
    ):
        raise SettingsError("backend_url must use https unless it is on this device")
    return value.rstrip("/")


def load() -> Settings:
    try:
        data = tomllib.loads(_read_private(CONFIG, secret=False).decode())
        key = parse_key(_read_private(KEY, secret=True).decode("ascii"))
        asset_id = device_asset_id()
        if data.pop("authorized_asset", None) != asset_id:
            raise SettingsError("authorized_asset does not match this device")
        mode = data.pop("mode", "dry_run")
        if mode not in ("dry_run", "enforce"):
            raise SettingsError("mode must be dry_run or enforce")
        ca_file = data.pop("ca_file", None)
        if ca_file is not None and not isinstance(ca_file, str):
            raise SettingsError("ca_file must be text")
        allowed = _strings(data, "allowed_actions")
        if not allowed <= ACTIONS:
            raise SettingsError("allowed_actions has an unknown action")
        networks = tuple(
            ipaddress.ip_network(item)
            for item in sorted(_strings(data, "trusted_networks"))
        )
        # Trusting everything would make isolation and blocking do nothing.
        if any(network.prefixlen < 8 for network in networks):
            raise SettingsError("trusted_networks has a network that is too large")
        settings = Settings(
            asset_id=asset_id,
            key=key,
            backend_url=_check_url(data.pop("backend_url", None)),
            ca_file=ca_file,
            mode=mode,
            allowed_actions=allowed,
            max_duration_seconds=_integer(
                data, "max_duration_seconds", 900, MIN_DURATION, MAX_DURATION
            ),
            protected_users=_strings(data, "protected_users"),
            protected_processes=_strings(data, "protected_processes"),
            allowed_units=_strings(data, "allowed_units"),
            trusted_networks=networks,
            lost_contact_seconds=_integer(data, "lost_contact_seconds", 300, 60, 900),
        )
    except SettingsError:
        raise
    except Exception as error:
        # Give only the type, because the message could include the key.
        raise SettingsError(
            f"the settings could not be loaded ({type(error).__name__})"
        ) from None
    if data:
        # A misspelled safety setting must not be ignored.
        raise SettingsError(f"unknown settings: {', '.join(sorted(data))}")
    return settings
