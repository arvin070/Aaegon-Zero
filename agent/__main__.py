"""Usage: python -m agent {identity|run}"""

import argparse
import logging
import os
import sys

from pydantic import ValidationError

from agent.config import AgentSettings
from agent.identity import device_asset_id
from shared.logs import configure_logging

logger = logging.getLogger("agent")


def main() -> int:
    parser = argparse.ArgumentParser(prog="agent")
    parser.add_argument(
        "command",
        choices=("identity", "run"),
        help="print this device's asset ID, or run the agent",
    )
    command = parser.parse_args().command

    if command == "identity":
        print(device_asset_id())
        return os.EX_OK

    configure_logging("agent", "INFO")
    # EX_CONFIG tells systemd not to restart until the configuration is fixed.
    try:
        settings = AgentSettings()
        configure_logging("agent", settings.log_level)
        asset_id = device_asset_id()
    except (ValidationError, OSError, ValueError):
        logger.exception("invalid_configuration")
        return os.EX_CONFIG

    # Check authorization before reading the token or collecting anything.
    if not settings.is_authorized(asset_id):
        logger.error("asset_not_authorized", extra={"asset_id": asset_id})
        return os.EX_CONFIG
    try:
        token = settings.read_token()
    except (OSError, ValueError) as error:
        # Log only the type: a decoding error can contain token bytes.
        logger.error("token_unavailable", extra={"error_type": type(error).__name__})
        return os.EX_CONFIG

    from agent.runner import run

    run(settings, asset_id, token)
    return os.EX_OK


if __name__ == "__main__":
    sys.exit(main())
