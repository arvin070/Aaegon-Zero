"""Password hashing with scrypt, from Python's standard library."""

import hashlib
import hmac
import secrets

MIN_LENGTH = 12
MAX_LENGTH = 256
_N, _R, _P = 2**15, 8, 1
_MAX_MEMORY = 64 * 1024 * 1024


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=_MAX_MEMORY, dklen=32
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt-v1${salt.hex()}${_derive(password, salt).hex()}"


# Checked when an account does not exist, so response times do not reveal that.
DUMMY_HASH = hash_password(secrets.token_hex(16))


def verify_password(password: str, stored: str) -> bool:
    try:
        version, salt, expected = stored.split("$")
        if version != "scrypt-v1":
            return False
        return hmac.compare_digest(
            _derive(password, bytes.fromhex(salt)), bytes.fromhex(expected)
        )
    except ValueError:
        return False
