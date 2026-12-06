"""Allow invoking Agent Signet via `python3 -m agent_signet ...`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
