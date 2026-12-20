"""Help, keyboard shortcuts, architecture, and offline-first documentation screen."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Container, Vertical, VerticalScroll
from textual.widgets import Button, Static

from netpulse import __version__
from netpulse.ui.widgets.modals import TutorialModal


class HelpAboutView(Container):
    """Reference guide for shortcuts, CLI compatibility, and platform requirements."""

    def compose(self) -> ComposeResult:
        with VerticalScroll(classes="screen-scroll"):
            yield Static(f"Help & About NetPulse v{__version__}", classes="section-title")
            yield Button("Open Quick Onboarding Tutorial", id="help-open-tutorial", variant="primary")

            with Vertical(classes="panel-box"):
                yield Static("Keyboard Shortcuts", classes="section-title")
                yield Static(
                    "  [bold #f0883e]1 - 9[/]    Switch sections (1 Dashboard .. 8 Help, 9 Protection)\n"
                    "  [bold #f0883e]Tab[/]      Move focus between controls\n"
                    "  [bold #f0883e]Up/Down[/]  Navigate sidebar items and table rows\n"
                    "  [bold #f0883e]Enter[/]    Activate selected item or button\n"
                    "  [bold #f0883e]r[/]        Refresh active views from current session state\n"
                    "  [bold #f0883e]q / Ctrl+C[/] Exit NetPulse cleanly"
                )

            with Vertical(classes="panel-box"):
                yield Static("Backward-Compatible CLI Commands", classes="section-title")
                yield Static(
                    "  netpulse                  Launch interactive Terminal UI\n"
                    "  netpulse --tui            Explicitly launch Terminal UI\n"
                    "  netpulse interfaces       List network capture adapters\n"
                    "  netpulse capture          Bounded live capture via Scapy\n"
                    "  netpulse train-baseline   Train normal baseline JSON from benign PCAP\n"
                    "  netpulse analyze          Analyze offline PCAP or live traffic\n"
                    "  netpulse evaluate         Run labeled evaluation suite & plots"
                )

            with Vertical(classes="panel-box"):
                yield Static("Offline Operation & Honest Platform Scope", classes="section-title")
                yield Static(
                    "- [bold #3fb950]100% Offline Runtime:[/] After dependencies are installed (including via a local wheelhouse), "
                    "PCAP parsing, baseline training, Z-score/MAD anomaly scoring, attack detectors, alert persistence, "
                    "and evaluation work with zero internet access.\n"
                    "- [bold #d29922]Live Capture Requirements:[/] Live Layer-2 capture requires Npcap (WinPcap-compatible mode) "
                    "on Windows, or root / CAP_NET_RAW on Linux. Captures run as bounded batches (packet limit / timeout).\n"
                    "- [bold #8b949e]Protection Scope:[/] Local firewall rules protect ONLY this computer; network-wide protection requires a router or gateway firewall.\n"
                    "- [bold #8b949e]Research Scope:[/] Independent educational prototype; not developed for CERN or validated at enterprise scale."
                )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "help-open-tutorial":
            self.app.push_screen(TutorialModal())
