"""Claude Code-inspired dark cybersecurity theme and ASCII banner for NetPulse TUI."""

from __future__ import annotations

BANNER_LOGO = (
    " _   _      _   ____        _          \n"
    "| \\ | | ___| |_|  _ \\ _   _| |___  ___ \n"
    "|  \\| |/ _ \\ __| |_) | | | | / __|/ _ \\\n"
    "| |\\  |  __/ |_|  __/| |_| | \\__ \\  __/\n"
    "|_| \\_|\\___|\\__|_|    \\__,_|_|___/\\___|"
)

TEXTUAL_CSS = """
Screen {
    background: #0d1117;
    color: #e6edf3;
}

#status-header {
    height: auto;
    max-height: 7;
    background: #161b22;
    border: tall #30363d;
    padding: 0 2;
    margin: 0 1;
}

.header-grid {
    layout: vertical;
    height: auto;
}

#banner-title {
    width: 1fr;
    height: auto;
    color: #d97757;
    text-style: bold;
}

#header-meta {
    width: 1fr;
    height: auto;
    color: #8b949e;
    text-align: left;
}

#main-body {
    layout: horizontal;
    height: 1fr;
    margin: 0 1;
}

#nav-sidebar {
    width: 28;
    min-width: 22;
    background: #161b22;
    border: tall #30363d;
    padding: 1 1;
    margin-right: 1;
}

#nav-title {
    color: #d97757;
    text-style: bold;
    padding: 0 1 1 1;
    border-bottom: solid #30363d;
    margin-bottom: 1;
}

#nav-list {
    background: #161b22;
    border: none;
    height: 1fr;
}

#nav-list > ListItem {
    padding: 0 1;
    height: 2;
    color: #c9d1d9;
}

#nav-list > ListItem.--highlight {
    background: #21262d;
    color: #f0883e;
    text-style: bold;
}

#content-switcher {
    width: 1fr;
    height: 1fr;
    background: #0d1117;
    border: tall #30363d;
    padding: 1 2;
}

.screen-scroll {
    height: 1fr;
    width: 1fr;
}

.section-title {
    color: #f0883e;
    text-style: bold;
    margin-bottom: 1;
}

.panel-box {
    background: #161b22;
    border: round #30363d;
    padding: 1 2;
    margin-bottom: 1;
    height: auto;
}

.stat-grid {
    layout: grid;
    grid-size: 3;
    grid-gutter: 1;
    height: auto;
    margin-bottom: 1;
}

.stat-card {
    background: #161b22;
    border: round #30363d;
    padding: 1 2;
    height: auto;
    min-height: 5;
}

.stat-label {
    color: #8b949e;
    text-style: bold;
}

.stat-value {
    color: #58a6ff;
    text-style: bold;
    margin-top: 1;
}

.stat-sub {
    color: #8b949e;
}

.form-row {
    layout: horizontal;
    height: auto;
    margin-bottom: 1;
    align-vertical: middle;
}

.form-label {
    width: 22;
    color: #c9d1d9;
}

.form-input {
    width: 1fr;
}

.button-row {
    layout: horizontal;
    height: auto;
    margin-top: 1;
    margin-bottom: 1;
}

Button {
    margin-right: 1;
    background: #21262d;
    color: #e6edf3;
    border: tall #30363d;
}

Button.-primary {
    background: #b65336;
    color: #ffffff;
    border: tall #d97757;
}

Button:hover {
    background: #30363d;
}

Button.-primary:hover {
    background: #d97757;
}

DataTable {
    background: #0d1117;
    border: solid #30363d;
    height: auto;
    max-height: 16;
    margin-bottom: 1;
}

.status-banner-ok {
    color: #3fb950;
}

.status-banner-warn {
    color: #d29922;
}

.status-banner-err {
    color: #f85149;
}

.muted-text {
    color: #8b949e;
}

.detail-box {
    background: #0d1117;
    border: solid #30363d;
    padding: 1 2;
    height: auto;
    min-height: 6;
}

Footer {
    background: #161b22;
    color: #8b949e;
}

ConfirmBlockModal, TutorialModal {
    align: center middle;
}

.modal-card {
    width: 78;
    max-width: 92%;
    height: auto;
    max-height: 85%;
    background: #161b22;
    border: thick #d97757;
    padding: 1 2;
}

.modal-scroll {
    height: auto;
    max-height: 22;
    margin-bottom: 1;
}
"""
