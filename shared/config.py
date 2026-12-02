"""Settings common to every module, loaded from AEGIS_* variables or .env."""

import os
from pathlib import Path
from typing import Literal, Self

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from shared.events import AssetId, ExecutionMode


# Docker mounts secrets here as files, such as aegis_db_password.
_SECRETS_DIR = Path(os.environ.get("AEGIS_SECRETS_MOUNT", "/run/secrets"))
# These prefixes are only for made-up assets in the demo.
SIMULATED_PREFIXES = ("demo-", "app-demo-")


def is_simulated_asset(asset_id: str) -> bool:
    return asset_id.startswith(SIMULATED_PREFIXES)


class CoreSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AEGIS_",
        env_file=".env",
        extra="ignore",
        frozen=True,
        hide_input_in_errors=True,
        secrets_dir=_SECRETS_DIR if _SECRETS_DIR.is_dir() else None,
    )

    environment: Literal["development", "production"] = "production"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    containment_mode: ExecutionMode = ExecutionMode.DRY_RUN
    authorized_assets: frozenset[AssetId] = frozenset()
    # Set only by the isolated demo, which cannot enforce anything.
    demo_mode: bool = False

    @model_validator(mode="after")
    def check_demo(self) -> Self:
        if self.demo_mode and self.containment_mode is not ExecutionMode.DRY_RUN:
            raise ValueError("the demo can only use dry_run")
        return self

    def is_authorized(self, asset_id: str) -> bool:
        """Deny by default; only exact listed asset IDs are in scope.

        Simulated assets are allowed only in the demo, and real ones only outside it.
        """
        return (
            asset_id in self.authorized_assets
            and is_simulated_asset(asset_id) == self.demo_mode
        )
