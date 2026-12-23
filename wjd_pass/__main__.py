"""Allow running the CLI with ``python -m wjd_pass`` on any platform."""

from __future__ import annotations

import sys

from wjd_pass.cli import main

if __name__ == "__main__":
    sys.exit(main())
