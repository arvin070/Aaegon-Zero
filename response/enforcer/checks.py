"""Fixed protections. No setting, policy or command can turn these off."""

import ipaddress
import re
import socket
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from settings import Settings

PF_KTHREAD = 0x00200000
MIN_USER_ID = 1000

# Names can be faked, so this list can only protect a process, never allow an action.
CRITICAL_PROCESSES = frozenset(
    {
        "Xorg", "Xwayland", "agetty", "dbus-broker", "dbus-daemon", "gdm",
        "gnome-shell", "kwin_wayland", "kwin_x11", "login", "plasmashell", "sddm",
        "sshd", "sshd-session", "startplasma-way", "startplasma-x11", "sudo", "sway",
        "systemd", "wireplumber", "pipewire",
    }
)  # fmt: skip
CRITICAL_UNITS = re.compile(
    r"^(aegis-.*|auditd|containerd|cron.*|dbus.*|display-manager|docker|getty@.*|"
    r"NetworkManager|nftables|polkit|postgresql|redis|sddm|sshd|systemd-.*|user@.*|"
    r"wpa_supplicant)\.service$"
)
# The user's systemd manager and desktop.
CRITICAL_SLICES = ("/init.scope", "/session.slice")

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class Refused(Exception):
    """The device's own rules do not allow this action."""


@dataclass(frozen=True)
class Process:
    name: str
    state: str
    start_ticks: int
    flags: int


def boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def read_process(pid: int) -> Process | None:
    try:
        data = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    # The name can contain spaces and parentheses, so use the outermost pair.
    end = data.rindex(b")")
    fields = data[end + 2 :].split()
    return Process(
        name=data[data.index(b"(") + 1 : end].decode("utf-8", "replace"),
        state=fields[0].decode(),
        start_ticks=int(fields[19]),
        flags=int(fields[6]),
    )


def _user_name(uid: int) -> str:
    import pwd

    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        raise Refused("the account is unknown") from None


def check_user(name: str, uid: int, settings: Settings) -> None:
    if uid < MIN_USER_ID or name == "root" or name in settings.protected_users:
        raise Refused("the account is protected")


def check_process(pid: int, process: Process, settings: Settings) -> None:
    """Allow only ordinary user processes, or services listed in allowed_units."""
    if pid < 2 or process.flags & PF_KTHREAD:
        raise Refused("kernel and system processes are protected")
    if process.name in CRITICAL_PROCESSES | settings.protected_processes:
        raise Refused("the process is protected")
    try:
        status = Path(f"/proc/{pid}/status").read_text(errors="replace")
        cgroup = Path(f"/proc/{pid}/cgroup").read_text(errors="replace")
    except OSError:
        raise Refused("the process has ended") from None

    uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
    uids = {int(value) for value in uid_line.split()[1:]}
    # A process that can switch accounts, such as one using setuid, has several IDs.
    if len(uids) != 1 or 0 in uids:
        raise Refused("privileged processes are protected")
    uid = uids.pop()
    # The kernel sets the cgroup, so unlike a name, a process cannot fake it.
    path = next(
        (line[3:] for line in cgroup.splitlines() if line.startswith("0::")), ""
    )
    if path.startswith("/user.slice/"):
        check_user(_user_name(uid), uid, settings)
        if any(part in f"{path}/" for part in (f"{item}/" for item in CRITICAL_SLICES)):
            raise Refused("the desktop session is protected")
        return
    parts = path.split("/")
    unit = next((part for part in reversed(parts) if part.endswith(".service")), "")
    if unit not in settings.allowed_units or CRITICAL_UNITS.match(unit):
        raise Refused("system services are protected")


def _is_local(address: Address) -> bool:
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            # This succeeds only for this device's addresses, and sends nothing.
            probe.bind((str(address), 0))
        except OSError:
            return False
    return True


def _infrastructure_addresses(settings: Settings) -> set[Address]:
    """Return the gateways, DNS servers and response service addresses."""
    found: set[Address] = set()
    for line in Path("/proc/net/route").read_text().splitlines()[1:]:
        gateway = line.split()[2]
        found.add(ipaddress.IPv4Address(bytes.fromhex(gateway)[::-1]))
    try:
        ipv6_routes = Path("/proc/net/ipv6_route").read_text().splitlines()
    except FileNotFoundError:
        ipv6_routes = []
    for line in ipv6_routes:
        found.add(ipaddress.IPv6Address(bytes.fromhex(line.split()[4])))

    candidates = [urlsplit(settings.backend_url).hostname or ""]
    for line in Path("/etc/resolv.conf").read_text().splitlines():
        words = line.split()
        if len(words) >= 2 and words[0] == "nameserver":
            candidates.append(words[1].split("%")[0])
    for value in candidates:
        try:
            found.add(ipaddress.ip_address(value))
        except ValueError:
            continue  # A host name, not an address.
    return found


def check_address(value: object, settings: Settings) -> Address:
    if not isinstance(value, str):
        raise Refused("the address is invalid")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise Refused("the address is invalid") from None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if getattr(address, "scope_id", None) or (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        raise Refused("this type of address is protected")
    if is_trusted(address, settings):
        raise Refused("the address is in a trusted network")
    try:
        infrastructure = _infrastructure_addresses(settings)
    except (OSError, ValueError, IndexError):
        raise Refused("the gateway and DNS addresses could not be checked") from None
    if address in infrastructure or _is_local(address):
        raise Refused("this device needs the address")
    return address


def is_trusted(address: Address, settings: Settings) -> bool:
    return any(
        address in network
        for network in settings.trusted_networks
        if network.version == address.version
    )


def check_isolation(settings: Settings) -> None:
    if not settings.trusted_networks:
        raise Refused("set trusted_networks before allowing isolation")
    host = urlsplit(settings.backend_url).hostname or ""
    try:
        address = ipaddress.ip_address("127.0.0.1" if host == "localhost" else host)
    except ValueError:
        raise Refused("backend_url must use an IP address, because DNS is blocked") from None
    if not address.is_loopback and not is_trusted(address, settings):
        raise Refused("the response service is not in a trusted network")
