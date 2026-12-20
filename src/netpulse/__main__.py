"""Module entry point allowing `python -m netpulse`."""

from __future__ import annotations

from netpulse.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
