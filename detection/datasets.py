"""CIC-IDS2017 and UNSW-NB15 adapters.

Both become the same one-minute connection windows the engine builds from live agent
data. That needs each flow's addresses and time, so only these editions work:
- CIC-IDS2017: "GeneratedLabelledFlows" (TrafficLabelling), not "MachineLearningCVE".
- UNSW-NB15: UNSW-NB15_1.csv to UNSW-NB15_4.csv, not the training and testing sets.
"""

import csv
import hashlib
import logging
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from ipaddress import IPv4Network, ip_address
from pathlib import Path
from typing import Literal

from detection.features import WINDOW_SECONDS, NetworkWindow
from detection.models.classifier import BENIGN
from shared.events import ThreatCategory

logger = logging.getLogger(__name__)

# Windows with some attack traffic, but less than this share, are too ambiguous to use.
MIN_ATTACK_SHARE = 0.1
# Consecutive windows look alike, so each block goes entirely to one data split.
SPLIT_BLOCK = timedelta(minutes=10)

Split = Literal["train", "validation", "test"]
Networks = tuple[IPv4Network, ...]


class DatasetError(Exception):
    """The files are missing or are the wrong edition of a dataset."""


@dataclass(frozen=True, slots=True)
class Flow:
    time: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    udp: bool
    label: str


@dataclass(frozen=True, slots=True)
class LabelledWindow:
    features: dict[str, float]
    label: str
    split: Split


# Hosts to treat as monitored devices. Internet hosts would look nothing like them.
_CIC_NETWORKS: Networks = (IPv4Network("192.168.10.0/24"),)
_UNSW_NETWORKS: Networks = tuple(
    IPv4Network(network)
    for network in (
        "10.40.0.0/16",
        "59.166.0.0/24",
        "149.171.126.0/24",
        "175.45.176.0/24",
    )
)

_CIC_COLUMNS = (
    "Source IP",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Label",
)
# Checked in order against the start of the lowercase label. Prefixes also handle the
# badly encoded dashes in "Web Attack" labels.
_CIC_LABELS = (
    ("benign", BENIGN),
    ("ftp-patator", ThreatCategory.BRUTE_FORCE.value),
    ("ssh-patator", ThreatCategory.BRUTE_FORCE.value),
    ("dos ", ThreatCategory.DOS.value),
    ("ddos", ThreatCategory.DOS.value),
    ("portscan", ThreatCategory.RECONNAISSANCE.value),
    ("bot", ThreatCategory.MALWARE.value),
    ("heartbleed", ThreatCategory.EXPLOIT.value),
    ("infiltration", ThreatCategory.EXPLOIT.value),
    ("web attack", ThreatCategory.EXPLOIT.value),
)
_UNSW_LABELS = {
    "": BENIGN,
    "normal": BENIGN,
    "analysis": ThreatCategory.RECONNAISSANCE.value,
    "reconnaissance": ThreatCategory.RECONNAISSANCE.value,
    "dos": ThreatCategory.DOS.value,
    "exploits": ThreatCategory.EXPLOIT.value,
    "fuzzers": ThreatCategory.EXPLOIT.value,
    "generic": ThreatCategory.EXPLOIT.value,
    "shellcode": ThreatCategory.EXPLOIT.value,
    "backdoor": ThreatCategory.MALWARE.value,
    "backdoors": ThreatCategory.MALWARE.value,
    "worms": ThreatCategory.MALWARE.value,
}
_UNSW_FIELDS = 49


def _cic_time(value: str) -> datetime:
    for pattern in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            parsed = datetime.strptime(value, pattern)
            break
        except ValueError:
            continue
    else:
        raise ValueError("unknown timestamp format")
    # Times use a 12-hour clock without AM or PM. Capture ran from about 9:00 to 17:00,
    # so earlier hours are in the afternoon. The time zone does not matter here.
    if parsed.hour < 8:
        parsed += timedelta(hours=12)
    return parsed.replace(tzinfo=UTC)


def _cic_label(value: str) -> str:
    lowered = value.lower()
    for prefix, category in _CIC_LABELS:
        if lowered.startswith(prefix):
            return category
    raise DatasetError(f"Unknown CIC-IDS2017 label: {value[:64]!r}")


def read_cic_ids2017(directory: Path) -> Iterator[Flow]:
    paths = sorted(directory.glob("*.csv"))
    if not paths:
        raise DatasetError(f"No CSV files in {directory}")
    for path in paths:
        skipped = 0
        with path.open(encoding="latin-1", newline="") as file:
            rows = csv.reader(file)
            header = [name.strip() for name in next(rows, [])]
            missing = [name for name in _CIC_COLUMNS if name not in header]
            if missing:
                raise DatasetError(
                    f"{path.name} has no {', '.join(missing)} column. Use the "
                    "GeneratedLabelledFlows (TrafficLabelling) edition."
                )
            columns = [header.index(name) for name in _CIC_COLUMNS]
            for row in rows:
                try:
                    source, destination, port, protocol, time, label = (
                        row[index].strip() for index in columns
                    )
                    if protocol not in {"6", "17"}:
                        continue  # The agent reports only TCP and UDP.
                    flow = Flow(
                        time=_cic_time(time),
                        source_ip=source,
                        destination_ip=destination,
                        destination_port=int(port),
                        udp=protocol == "17",
                        label=_cic_label(label),
                    )
                except (IndexError, ValueError):
                    skipped += 1  # Some files end with many blank rows.
                    continue
                yield flow
        logger.info("dataset_file_read", extra={"file": path.name, "skipped": skipped})


def read_unsw_nb15(directory: Path) -> Iterator[Flow]:
    paths = sorted(directory.glob("UNSW-NB15_[1-4].csv"))
    if not paths:
        raise DatasetError(f"No UNSW-NB15_1.csv to UNSW-NB15_4.csv in {directory}")
    for path in paths:
        skipped = 0
        with path.open(encoding="utf-8-sig", errors="replace", newline="") as file:
            for row in csv.reader(file):
                if len(row) != _UNSW_FIELDS:
                    raise DatasetError(
                        f"{path.name} has {len(row)} columns, not {_UNSW_FIELDS}. "
                        "Use the original files, which have no header."
                    )
                protocol = row[4].strip().lower()
                if protocol not in {"tcp", "udp"}:
                    continue
                category = row[47].strip().lower()
                if category not in _UNSW_LABELS:
                    raise DatasetError(f"Unknown UNSW-NB15 label: {category[:64]!r}")
                try:
                    flow = Flow(
                        time=datetime.fromtimestamp(int(row[28]), UTC),
                        source_ip=row[0].strip(),
                        destination_ip=row[2].strip(),
                        # Base 0 also accepts the hexadecimal ports in some rows.
                        destination_port=int(row[3].strip(), 0),
                        udp=protocol == "udp",
                        label=_UNSW_LABELS[category],
                    )
                except ValueError:
                    skipped += 1
                    continue
                yield flow
        logger.info("dataset_file_read", extra={"file": path.name, "skipped": skipped})


@lru_cache(maxsize=100_000)
def _is_monitored(address: str, networks: Networks) -> bool:
    try:
        parsed = ip_address(address)
    except ValueError:
        return False
    return any(parsed in network for network in networks)


def _split(dataset: str, window: int) -> Split:
    block = window * WINDOW_SECONDS // int(SPLIT_BLOCK.total_seconds())
    digest = hashlib.sha256(f"{dataset}:{block}".encode()).digest()
    bucket = digest[0] / 256
    if bucket < 0.70:
        return "train"
    return "validation" if bucket < 0.85 else "test"


@dataclass(slots=True)
class _Accumulator:
    network: NetworkWindow = field(default_factory=NetworkWindow)
    labels: Counter[str] = field(default_factory=Counter)


def _label(labels: Counter[str]) -> str | None:
    attacks = Counter({name: n for name, n in labels.items() if name != BENIGN})
    if not attacks:
        return BENIGN
    if attacks.total() / labels.total() < MIN_ATTACK_SHARE:
        return None
    return attacks.most_common(1)[0][0]


def _windows(
    dataset: str, flows: Iterator[Flow], networks: Networks, min_connections: int
) -> Iterator[LabelledWindow]:
    """Build windows as each monitored host would see them.

    Only running totals are kept, because the datasets are too big to hold in memory.
    """
    windows: dict[tuple[str, int], _Accumulator] = {}
    for flow in flows:
        minute = int(flow.time.timestamp()) // WINDOW_SECONDS
        for host, remote, inbound in (
            (flow.source_ip, flow.destination_ip, False),
            (flow.destination_ip, flow.source_ip, True),
        ):
            if not _is_monitored(host, networks):
                continue
            window = windows.setdefault((host, minute), _Accumulator())
            window.network.add(
                inbound=inbound,
                udp=flow.udp,
                remote_ip=remote,
                port=flow.destination_port,
            )
            window.labels[flow.label] += 1

    for (_, minute), window in windows.items():
        label = _label(window.labels)
        if label is None or window.labels.total() < min_connections:
            continue
        yield LabelledWindow(window.network.features(), label, _split(dataset, minute))


def load_windows(
    cic_dir: Path | None, unsw_dir: Path | None, min_connections: int
) -> Sequence[LabelledWindow]:
    windows: list[LabelledWindow] = []
    if cic_dir is not None:
        flows = read_cic_ids2017(cic_dir)
        windows += _windows("cic-ids2017", flows, _CIC_NETWORKS, min_connections)
    if unsw_dir is not None:
        flows = read_unsw_nb15(unsw_dir)
        windows += _windows("unsw-nb15", flows, _UNSW_NETWORKS, min_connections)
    return windows
