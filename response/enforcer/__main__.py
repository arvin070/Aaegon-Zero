"""Usage: python3 -I <directory> {run|rollback|verify-audit|derive-key ASSET_ID}"""

import os
import sys

USAGE = "Use run, rollback, verify-audit, or derive-key ASSET_ID."


def _derive_key(asset_id: str) -> int:
    """Read the master key from stdin, and print the key for one device."""
    from protocol import enforcer_key, parse_key

    print(enforcer_key(parse_key(sys.stdin.read(256)), asset_id).hex())
    return os.EX_OK


def main() -> int:
    arguments = sys.argv[1:]
    if len(arguments) == 2 and arguments[0] == "derive-key":
        return _derive_key(arguments[1])
    if len(arguments) != 1 or arguments[0] not in ("run", "rollback", "verify-audit"):
        print(USAGE, file=sys.stderr)
        return os.EX_USAGE

    from settings import STATE_DIR, SettingsError, load
    from store import Audit, StoreError

    try:
        settings = load()
    except SettingsError as error:
        print(f"Invalid settings: {error}", file=sys.stderr)
        return os.EX_CONFIG
    if arguments[0] == "verify-audit":
        valid = Audit(STATE_DIR, settings.key).check()
        print("The audit log is valid." if valid else "The audit log is NOT valid.")
        return os.EX_OK if valid else os.EX_DATAERR

    from service import Enforcer

    try:
        enforcer = Enforcer(settings)
    except (OSError, StoreError) as error:
        print(f"Could not start: {error}", file=sys.stderr)
        return os.EX_TEMPFAIL
    if arguments[0] == "rollback":
        done = enforcer.undo_all("Manual or automatic cleanup")
        print("Everything is undone." if done else "Some actions are NOT undone.")
        return os.EX_OK if done else os.EX_TEMPFAIL
    enforcer.run()
    return os.EX_OK


if __name__ == "__main__":
    sys.exit(main())
