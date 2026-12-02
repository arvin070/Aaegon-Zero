"""Stable device identity that does not reveal the raw machine ID."""

import hashlib
import hmac
from pathlib import Path

_CONTEXT = b"aegiszero-x/asset-id/v1"


def device_asset_id() -> str:
    machine_id = Path("/etc/machine-id").read_text(encoding="ascii").strip()
    if len(machine_id) != 32:
        raise ValueError("/etc/machine-id is missing or not initialized")
    # machine-id(5) asks applications to expose only a keyed hash of this value.
    digest = hmac.new(bytes.fromhex(machine_id), _CONTEXT, hashlib.sha256)
    return f"host-{digest.hexdigest()[:32]}"
