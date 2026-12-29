"""The workbench app: four tool tabs and a shared pipe between them."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.reactive import reactive
from textual.widgets import Footer, Header, Static, TabbedContent, TabPane

from .base import ToolPane
from .cipher_pane import CipherPane
from .deobf_pane import DeobfPane
from .log_pane import LogPane
from .password_pane import PasswordPane

TABS = [
    ("deobf", "Deobfuscate", DeobfPane),
    ("ciphers", "Ciphers", CipherPane),
    ("logs", "Logs", LogPane),
    ("password", "Password", PasswordPane),
]


class PipeBar(Static):
    """Shows what is currently on the pipe."""

    content: reactive[str] = reactive("")

    def render(self) -> str:
        if not self.content:
            return "[b]PIPE[/] [dim]empty · F6 sends this tab's output here, F7 pulls it into another tab[/]"
        flat = " ".join(self.content.split())
        preview = flat[:110] + ("…" if len(flat) > 110 else "")
        return f"[b]PIPE[/] [dim]{len(self.content):,} chars ·[/] {preview}"


class Workbench(App):
    TITLE = "Security Workbench"
    SUB_TITLE = "deobf · ciphers · logs · passwords"
    CSS_PATH = "workbench.tcss"

    BINDINGS = [
        Binding("f1", "tab('deobf')", "Deobf", show=False),
        Binding("f2", "tab('ciphers')", "Ciphers", show=False),
        Binding("f3", "tab('logs')", "Logs", show=False),
        Binding("f4", "tab('password')", "Password", show=False),
        Binding("f5", "run", "Run", priority=True),
        Binding("f6", "send", "Output → pipe", priority=True),
        Binding("f7", "pull", "Pipe → input", priority=True),
        Binding("ctrl+q", "quit", "Quit", priority=True),
    ]

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent(initial="deobf"):
            for i, (tab_id, title, pane_cls) in enumerate(TABS, start=1):
                with TabPane(f"F{i} {title}", id=tab_id):
                    yield pane_cls(id=f"{tab_id}-pane")
        yield PipeBar(id="pipe")
        yield Footer()

    def on_mount(self) -> None:
        self.theme = "tokyo-night"

    def current_pane(self) -> ToolPane:
        active = self.query_one(TabbedContent).active
        return self.query_one(f"#{active}-pane", ToolPane)

    def action_tab(self, tab_id: str) -> None:
        self.query_one(TabbedContent).active = tab_id

    def action_run(self) -> None:
        self.current_pane().run_tool()

    def action_send(self) -> None:
        text = self.current_pane().output_text()
        if not text:
            self.notify("Nothing to send yet; run the tool first (F5)", severity="warning")
            return
        self.query_one(PipeBar).content = text
        self.notify(f"Sent {len(text):,} chars to the pipe")

    def action_pull(self) -> None:
        text = self.query_one(PipeBar).content
        if not text:
            self.notify("The pipe is empty; press F6 on another tab first", severity="warning")
            return
        self.current_pane().accept_input(text)


def main() -> None:
    Workbench().run()
