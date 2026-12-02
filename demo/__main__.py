"""Run the demo, or one scenario. Usage: python -m demo [SCENARIO]"""

import argparse
import asyncio

from backend.config import BackendSettings
from demo.scenarios import SCENARIOS
from demo.simulator import Simulator
from shared.logs import configure_logging


async def _run(scenario: str | None) -> None:
    settings = BackendSettings()
    configure_logging("demo", settings.log_level)
    simulator = Simulator(settings)
    try:
        if scenario is None:
            await simulator.run()
            return
        await simulator.enroll()
        if not await simulator.run_scenario(scenario):
            raise SystemExit("Some steps failed. The service they need may be off.")
        print(f"Sent the made-up {scenario} scenario.")
    finally:
        await simulator.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="demo")
    parser.add_argument("scenario", nargs="?", choices=list(SCENARIOS))
    asyncio.run(_run(parser.parse_args().scenario))


if __name__ == "__main__":
    main()
