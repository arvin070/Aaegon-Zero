"""Authorized infrastructure metadata: assets, vulnerabilities, reachability, access."""

import tomllib
from collections.abc import Callable
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from shared.events import AssetId, Contract, Score, ShortText

INTERNET = "internet"
MAX_REVIEW_AGE_DAYS = 30

Endpoint = Annotated[str, StringConstraints(pattern=r"^(tcp|udp)/[1-9][0-9]{0,4}$")]
# Excludes "@", so that email addresses are not used as IDs.
Label = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
]


class Level(StrEnum):
    USER = "user"
    ADMIN = "admin"


class Criticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Service(Contract):
    name: Label
    endpoint: Endpoint


class Vulnerability(Contract):
    id: Label
    service: Label | None = None
    grants: Level
    cvss: float = Field(ge=0, le=10)
    epss: Score | None = None
    known_exploited: bool = False
    mitigated: bool = False

    @model_validator(mode="after")
    def check_local(self) -> Self:
        if self.service is None and self.grants is not Level.ADMIN:
            raise ValueError("a vulnerability without a service must grant admin")
        return self


class Asset(Contract):
    id: AssetId
    name: ShortText
    criticality: Criticality = Criticality.MEDIUM
    services: Annotated[tuple[Service, ...], Field(max_length=50)] = ()
    vulnerabilities: Annotated[tuple[Vulnerability, ...], Field(max_length=100)] = ()

    @model_validator(mode="after")
    def check_services(self) -> Self:
        names = {service.name for service in self.services}
        if len(names) != len(self.services):
            raise ValueError("service names must be unique for each asset")
        if any(v.service and v.service not in names for v in self.vulnerabilities):
            raise ValueError("a vulnerability names an unknown service")
        return self

    def endpoint(self, service: str) -> str | None:
        return next((s.endpoint for s in self.services if s.name == service), None)


class Reachability(Contract):
    source: AssetId  # An asset ID or "internet".
    target: AssetId
    endpoints: Annotated[
        tuple[Endpoint | Literal["any"], ...], Field(min_length=1, max_length=50)
    ]


class Grant(Contract):
    asset: AssetId
    level: Level
    service: Label | None = None


class Identity(Contract):
    id: Label
    mfa: bool = False
    sessions: Annotated[tuple[AssetId, ...], Field(max_length=200)] = ()
    grants: Annotated[tuple[Grant, ...], Field(max_length=200)] = ()


class Infrastructure(Contract):
    version: ShortText
    reviewed_on: date
    assets: Annotated[tuple[Asset, ...], Field(max_length=200)] = ()
    reachability: Annotated[tuple[Reachability, ...], Field(max_length=5000)] = ()
    identities: Annotated[tuple[Identity, ...], Field(max_length=500)] = ()

    @model_validator(mode="after")
    def check_references(self) -> Self:
        assets = {asset.id: asset for asset in self.assets}
        if len(assets) != len(self.assets) or INTERNET in assets:
            raise ValueError('asset IDs must be unique and cannot be "internet"')
        if len({identity.id for identity in self.identities}) != len(self.identities):
            raise ValueError("identity IDs must be unique")
        for rule in self.reachability:
            if rule.target not in assets or rule.source not in {INTERNET, *assets}:
                raise ValueError("reachability names an unknown asset")
        for identity in self.identities:
            if not set(identity.sessions) <= assets.keys():
                raise ValueError("an identity session names an unknown asset")
            for grant in identity.grants:
                target = assets.get(grant.asset)
                if target is None or (
                    grant.service and target.endpoint(grant.service) is None
                ):
                    raise ValueError("a grant names an unknown asset or service")
        return self

    def asset(self, asset_id: str) -> Asset | None:
        return next((asset for asset in self.assets if asset.id == asset_id), None)

    def review_age_days(self, today: date) -> int:
        return max(0, (today - self.reviewed_on).days)

    def is_stale(self, today: date) -> bool:
        return self.review_age_days(today) > MAX_REVIEW_AGE_DAYS


def load_infrastructure(
    path: Path, is_authorized: Callable[[str], bool]
) -> Infrastructure:
    infrastructure = Infrastructure.model_validate(
        tomllib.loads(path.read_text(encoding="utf-8"))
    )
    unauthorized = [a.id for a in infrastructure.assets if not is_authorized(a.id)]
    if unauthorized:
        raise ValueError(
            "assets missing from AEGIS_AUTHORIZED_ASSETS: " + ", ".join(unauthorized)
        )
    return infrastructure
