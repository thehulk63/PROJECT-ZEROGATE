"""Allow running via `python -m zerogate`."""

from zerogate.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
