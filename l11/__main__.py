"""Allow `python3 -m l11 ...` execution."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
