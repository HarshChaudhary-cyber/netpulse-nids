"""Confirmation and onboarding tutorial modal screens for NetPulse TUI."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Static


class ConfirmBlockModal(ModalScreen[bool]):
    """Plain-language confirmation dialog before applying any firewall block."""

    def __init__(
        self,
        ip_address: str,
        direction: str = "inbound",
        warnings: list[str] | None = None,
    ) -> None:
        super().__init__()
        self._ip_address = ip_address
        self._direction = direction
        self._warnings = warnings or []

    def compose(self) -> ComposeResult:
        warn_text = ""
        if self._warnings:
            warn_text = "\n[bold #d29922]Important Notes:[/]\n" + "\n".join(
                f"  - {w}" for w in self._warnings
            )
        with Vertical(classes="modal-card"):
            yield Static(f"Do you want to block {self._ip_address}?", classes="section-title")
            yield Static(
                f"[bold]What will be blocked:[/] Future {self._direction} network traffic from {self._ip_address}.\n"
                "[bold]Protection scope:[/] This firewall rule applies ONLY to this computer. "
                "It cannot stop traffic between other devices on your network.\n"
                "[bold]Possible impact:[/] Legitimate communication from this device to this computer may stop.\n"
                "[bold]How to undo:[/] Open Protection [9], select this address, and click Unblock."
                f"{warn_text}"
            )
            with Horizontal(classes="button-row"):
                yield Button("Cancel", id="confirm-cancel")
                yield Button("Confirm Block", id="confirm-ok", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm-ok")


class TutorialModal(ModalScreen[None]):
    """Short beginner-friendly onboarding tutorial explaining NetPulse clearly."""

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static("Welcome to NetPulse — Quick Security Guide", classes="section-title")
            with VerticalScroll(classes="modal-scroll"):
                yield Static(
                    "[bold #f0883e]1. What NetPulse Monitors[/]\n"
                    "NetPulse watches network packet headers (who is talking to whom, which ports are contacted, "
                    "and how fast requests arrive) from saved PCAP files or live network captures.\n\n"
                    "[bold #f0883e]2. What a Security Alert Means[/]\n"
                    "An alert means unusual or suspicious network behaviour was seen (such as a possible port scan "
                    "or connection flood). It does NOT automatically mean your computer was hacked or files were stolen.\n\n"
                    "[bold #f0883e]3. What Blocking Does[/]\n"
                    "Blocking creates a local firewall rule on THIS computer only to drop future incoming traffic "
                    "from that specific IP address. You can undo any block from the Protection [9] screen.\n\n"
                    "[bold #f0883e]4. Protection Modes[/]\n"
                    "- Monitor Only (Default): Alerts only; never changes firewall rules.\n"
                    "- Ask Before Blocking: Lets you block an IP manually after confirmation.\n"
                    "- Automatic Protection (Opt-In): Blocks only verified high-confidence incoming attacks on non-protected remote IPs.\n\n"
                    "[bold #f0883e]5. What NetPulse Cannot See or Protect[/]\n"
                    "- Traffic between two other devices that does not pass through this computer.\n"
                    "- Passwords or contents inside encrypted connections (HTTPS / SSH).\n"
                    "- Local ARP identity conflicts cannot be fixed by an IP firewall block."
                )
            with Horizontal(classes="button-row"):
                yield Button("Close Tutorial", id="tutorial-close", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "tutorial-close":
            self.dismiss(None)
