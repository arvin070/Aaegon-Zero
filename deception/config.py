from pathlib import Path
from typing import Annotated, Self

from pydantic import Field, StringConstraints, model_validator

from deception.catalog import ServiceName
from prediction.config import PredictionSettings
from shared.events import AssetId, ExecutionMode

HostPort = Annotated[int, Field(ge=1, le=65535)]


class DeceptionSettings(PredictionSettings):
    # Dry-run records approvals, but never starts a decoy service or writes a decoy
    # file. Docker publishes the sensor's ports whenever its container is running,
    # so it has its own Compose profile.
    deception_mode: ExecutionMode = ExecutionMode.DRY_RUN
    # The asset ID of the device running these containers.
    deception_asset_id: AssetId | None = None
    deception_retention_days: Annotated[int, Field(ge=1, le=3650)] = 90

    # The address decoy files give for the decoy services.
    decoy_address: Annotated[
        str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")
    ] = "127.0.0.1"
    decoy_ttl_hours: Annotated[int, Field(ge=1, le=720)] = 72

    # Published ports. Compose uses the same variables.
    decoy_ftp_port: HostPort = 12121
    decoy_http_port: HostPort = 18080
    decoy_ssh_port: HostPort = 12222
    decoy_telnet_port: HostPort = 12323
    decoy_mysql_port: HostPort = 13306
    decoy_redis_port: HostPort = 16379

    decoy_config_dir: Path = Path("/decoy-config")
    decoy_log_dir: Path = Path("/decoy-logs")
    decoy_files_dir: Path = Path("/decoy-files")

    @model_validator(mode="after")
    def check_enforcement(self) -> Self:
        if self.demo_mode and self.deception_mode is not ExecutionMode.DRY_RUN:
            raise ValueError("the demo can only use dry_run")
        if self.deception_mode is ExecutionMode.ENFORCE and (
            self.deception_asset_id is None
            or not self.is_authorized(self.deception_asset_id)
        ):
            raise ValueError(
                "enforce mode needs AEGIS_DECEPTION_ASSET_ID to be an authorized asset"
            )
        return self

    def published_port(self, service: ServiceName) -> int:
        return {
            ServiceName.FTP: self.decoy_ftp_port,
            ServiceName.HTTP: self.decoy_http_port,
            ServiceName.SSH: self.decoy_ssh_port,
            ServiceName.TELNET: self.decoy_telnet_port,
            ServiceName.MYSQL: self.decoy_mysql_port,
            ServiceName.REDIS: self.decoy_redis_port,
        }[service]
