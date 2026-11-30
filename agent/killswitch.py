import argparse
from datetime import datetime, timezone
import os

DEFAULT_FLAG = "killswitch.flag"


def is_killed(flag_path: str = DEFAULT_FLAG) -> bool:
    """Return True if the killswitch flag exists; fail closed on any error."""
    try:
        return os.path.exists(flag_path)
    except Exception:
        return True


def trigger(reason: str, flag_path: str = DEFAULT_FLAG) -> None:
    """Create or overwrite the killswitch flag with a reason and UTC timestamp."""
    parent = os.path.dirname(flag_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    ts = datetime.now(timezone.utc).isoformat()
    with open(flag_path, "w", encoding="utf-8") as handle:
        handle.write(f"reason: {reason}\ntimestamp: {ts}\n")


def clear(flag_path: str = DEFAULT_FLAG) -> None:
    """Remove the killswitch flag if it exists."""
    try:
        os.remove(flag_path)
    except FileNotFoundError:
        pass


def _main() -> None:
    parser = argparse.ArgumentParser(description="Manage the CI Failure Diagnoser killswitch.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    on_parser = subparsers.add_parser("on", help="Activate the killswitch.")
    on_parser.add_argument("reason", help="Reason for activating the killswitch.")

    subparsers.add_parser("off", help="Clear the killswitch.")
    subparsers.add_parser("status", help="Show current killswitch status.")

    args = parser.parse_args()
    if args.command == "on":
        trigger(args.reason)
        print(f"Killswitch ON: {args.reason}")
    elif args.command == "off":
        clear()
        print("Killswitch OFF: flag cleared")
    elif args.command == "status":
        state = "ON" if is_killed() else "OFF"
        print(f"Killswitch status: {state}")


if __name__ == "__main__":
    _main()
