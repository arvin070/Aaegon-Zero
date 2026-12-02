"""Containment targets and limits. Every supported action can be undone."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, IPvAnyAddress, StringConstraints

from shared.events import Contract, ResponseAction

MIN_DURATION_SECONDS = 60
# The device's enforcer has the same hard limit, which no policy can raise.
MAX_DURATION_SECONDS = 3600

AccountName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
]
Duration = Annotated[int, Field(ge=MIN_DURATION_SECONDS, le=MAX_DURATION_SECONDS)]


class ProcessTarget(Contract):
    """One exact process. All three values must match, because PIDs are reused."""

    type: Literal["process"] = "process"
    pid: int = Field(ge=2, le=2**22)
    start_ticks: int = Field(ge=1, le=2**63 - 1)
    boot_id: UUID


class SessionTarget(Contract):
    """An account's remote login sessions from one address."""

    type: Literal["session"] = "session"
    username: AccountName
    source_ip: IPvAnyAddress


class AddressTarget(Contract):
    """One address, never a network."""

    type: Literal["address"] = "address"
    address: IPvAnyAddress


class HostTarget(Contract):
    """The whole device. Its trusted networks stay reachable."""

    type: Literal["host"] = "host"


Target = Annotated[
    ProcessTarget | SessionTarget | AddressTarget | HostTarget,
    Field(discriminator="type"),
]

# Actions that are not listed here cannot be proposed or sent to a device.
ACTION_TARGETS: dict[ResponseAction, type[Contract]] = {
    ResponseAction.SUSPEND_PROCESS: ProcessTarget,
    ResponseAction.RESTRICT_SESSION: SessionTarget,
    ResponseAction.BLOCK_ADDRESS: AddressTarget,
    ResponseAction.ISOLATE_HOST: HostTarget,
}
