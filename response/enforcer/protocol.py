"""Signed messages between the response service and enforcers.

Both sides use this file, so it must use only the standard library and must not import
other project files.

Each device has its own key, derived from the service's master key. A key stolen from
one device cannot sign messages for another.
"""

import hashlib
import hmac
import json
from typing import Any

VERSION = 1
MAX_MESSAGE_BYTES = 256 * 1024
# How far the two clocks can differ, and how long a message can be used.
MAX_CLOCK_SKEW_SECONDS = 30

REPORT = "enforcer-report"
COMMANDS = "service-commands"


class ProtocolError(Exception):
    """The message is malformed, too large, or has an invalid signature."""


def canonical(data: Any) -> str:
    """Convert data to JSON text that is always the same for the same values."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def parse_key(text: str) -> bytes:
    """Read a 32-byte key written as 64 hexadecimal characters."""
    try:
        key = bytes.fromhex(text.strip())
    except ValueError:
        raise ProtocolError("the key is not hexadecimal") from None
    if len(key) != 32:
        raise ProtocolError("the key must be 32 bytes")
    return key


def derive_key(master: bytes, purpose: str) -> bytes:
    """Derive a separate key for each purpose, so keys cannot be swapped."""
    label = f"aegiszero-x/response/v1/{purpose}"
    return hmac.new(master, label.encode(), hashlib.sha256).digest()


def enforcer_key(master: bytes, asset_id: str) -> bytes:
    return derive_key(master, f"enforcer/{asset_id}")


def sign(key: bytes, purpose: str, text: str) -> str:
    return hmac.new(key, f"{purpose}\n{text}".encode(), hashlib.sha256).hexdigest()


def verify(key: bytes, purpose: str, text: str, signature: str) -> bool:
    expected = sign(key, purpose, text)
    return hmac.compare_digest(expected.encode(), signature.encode())


def seal(key: bytes, purpose: str, asset_id: str, data: dict[str, Any]) -> bytes:
    payload = canonical({**data, "asset_id": asset_id, "version": VERSION})
    return canonical(
        {
            "asset_id": asset_id,
            "payload": payload,
            "signature": sign(key, purpose, payload),
        }
    ).encode()


def read_asset_id(body: bytes) -> str:
    """Read the asset ID needed to choose a key. Do not trust it until unseal()."""
    asset_id = _load(body).get("asset_id")
    if not isinstance(asset_id, str) or not 0 < len(asset_id) <= 128:
        raise ProtocolError("the message has no valid asset ID")
    return asset_id


def unseal(key: bytes, purpose: str, asset_id: str, body: bytes) -> dict[str, Any]:
    """Check the signature, then parse exactly the text that was signed."""
    envelope = _load(body)
    payload, signature = envelope.get("payload"), envelope.get("signature")
    if not isinstance(payload, str) or not isinstance(signature, str):
        raise ProtocolError("the message is incomplete")
    if not verify(key, purpose, payload, signature):
        raise ProtocolError("the signature is invalid")
    data = _load(payload.encode())
    if data.get("version") != VERSION or data.get("asset_id") != asset_id:
        raise ProtocolError("the message is for another version or device")
    return data


def _load(body: bytes) -> dict[str, Any]:
    if len(body) > MAX_MESSAGE_BYTES:
        raise ProtocolError("the message is too large")
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise ProtocolError("the message is not valid JSON") from None
    if not isinstance(data, dict):
        raise ProtocolError("the message is not a JSON object")
    return data
