"""Allow `python3 -m mallywally` from the project folder."""

import sys

from mallywally.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
