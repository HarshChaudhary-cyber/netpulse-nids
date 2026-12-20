"""NetPulse Textual Terminal UI package."""

from __future__ import annotations

__all__ = ["run_tui"]


def run_tui(config_path: str | None = None, debug: bool = False) -> int:
    """Launch the interactive NetPulse terminal application."""
    from netpulse.ui.app import NetPulseApp

    app = NetPulseApp(config_path=config_path, debug=debug)
    app.run()
    return 0
