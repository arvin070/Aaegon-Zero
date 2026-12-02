from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field, field_validator

from prediction.config import PredictionSettings
from response.enforcer.protocol import parse_key
from shared.response import Duration


class ResponseSettings(PredictionSettings):
    """Uses AEGIS_CONTAINMENT_MODE, which is dry_run by default."""

    # Keep this key out of the database. It signs commands, approvals and audit records.
    response_key_file: Path = Path("/run/secrets/response_master_key")
    # Keeps the latest audit position outside the database.
    response_anchor_dir: Path = Path("/audit-anchor")
    response_opa_url: str = "http://opa:8181"

    response_duration_seconds: Duration = 900
    # How long an approval can be used before it expires.
    response_approval_minutes: Annotated[int, Field(ge=1, le=60)] = 10
    response_proposal_minutes: Annotated[int, Field(ge=5, le=1440)] = 60

    @field_validator("response_opa_url")
    @classmethod
    def check_opa_url(cls, value: str) -> str:
        url = urlsplit(value)
        if (
            url.scheme not in ("http", "https")
            or not url.hostname
            or url.username
            or url.password
            or url.path not in ("", "/")
            or url.query
            or url.fragment
        ):
            raise ValueError("must be a plain URL, such as http://opa:8181")
        return value.rstrip("/")

    def read_master_key(self) -> bytes:
        return parse_key(self.response_key_file.read_text(encoding="ascii"))
