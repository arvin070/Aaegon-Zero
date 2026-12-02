import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

# Normalization can make text longer, so the result is limited too.
MAX_NORMALIZED = 65_536
MAX_ENCODED_SEGMENTS = 10

# Soft hyphens, zero-width characters and text direction controls.
_INVISIBLE = re.compile("[­​-‏‪-‮⁠-⁩﻿]")
# Invisible tag characters can hide text. Regional flag emoji use them legitimately.
_FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{1,8}\U000e007f")
_TAGS = re.compile("[\U000e0020-\U000e007e]")
_WHITESPACE = re.compile(r"\s+")
_ENCODED = re.compile(r"[A-Za-z0-9+/_-]{40,4000}={0,2}")


@dataclass(frozen=True, slots=True)
class PreparedText:
    text: str  # Normalized, without invisible characters.
    hidden: str  # Text decoded from invisible tag characters.
    decoded: tuple[str, ...]  # Readable text decoded from Base64. It is never run.
    complete: bool

    @property
    def flat(self) -> str:
        return flatten(self.text)


def flatten(text: str) -> str:
    """Collapse whitespace, so line breaks cannot split up a phrase."""
    return _WHITESPACE.sub(" ", text)


def _decode(segment: str) -> str | None:
    stripped = segment.rstrip("=").replace("-", "+").replace("_", "/")
    padded = stripped + "=" * (-len(stripped) % 4)
    try:
        text = base64.b64decode(padded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    readable = sum(char.isprintable() or char.isspace() for char in text)
    return text if text and readable / len(text) > 0.95 else None


def prepare(raw: str) -> PreparedText:
    without_flags = _FLAG.sub("", raw)
    hidden = "".join(chr(ord(tag) - 0xE0000) for tag in _TAGS.findall(without_flags))
    normalized = unicodedata.normalize("NFKC", _TAGS.sub("", without_flags))
    visible = _INVISIBLE.sub("", normalized)
    text = visible[:MAX_NORMALIZED]

    segments = _ENCODED.findall(text)
    decoded = tuple(
        result
        for segment in segments[:MAX_ENCODED_SEGMENTS]
        if (result := _decode(segment)) is not None
    )
    return PreparedText(
        text=text,
        hidden=hidden,
        decoded=decoded,
        complete=len(visible) <= MAX_NORMALIZED
        and len(segments) <= MAX_ENCODED_SEGMENTS,
    )
