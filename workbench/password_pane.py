"""Password tab: live strength scoring plus an opt-in Have I Been Pwned check."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, Input, Label, ProgressBar, Static

from .base import ToolPane
from .tools import password_checker as pc

RATING_CLASS = {"Weak": "weak", "Fair": "fair", "Strong": "strong", "Very strong": "vstrong"}


class PasswordPane(ToolPane):
    def compose(self) -> ComposeResult:
        with Horizontal(classes="toolbar"):
            yield Input(placeholder="type a password; it's scored as you type",
                        password=True, id="pw")
            yield Checkbox("Show", id="show")
        with Vertical(id="pw-result"):
            with Horizontal(id="meter"):
                yield Label("–", id="rating")
                yield ProgressBar(total=100, show_eta=False, id="score")
            yield Static("", id="feedback")
            with Horizontal(classes="toolbar"):
                yield Button("Check breaches (HIBP)  F5", variant="warning", id="run")
                yield Label("", id="hibp-status", classes="status")
            yield Static("", id="kanon", classes="hint")

    def on_mount(self) -> None:
        self._breach_line = ""
        self._update("")

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self.query_one("#pw", Input).password = not event.value

    def on_input_changed(self, event: Input.Changed) -> None:
        self._breach_line = ""
        self.query_one("#hibp-status", Label).update("")
        self._update(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.run_tool()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run":
            self.run_tool()

    def _update(self, pw: str) -> None:
        rating = self.query_one("#rating", Label)
        bar = self.query_one("#score", ProgressBar)
        for cls in RATING_CLASS.values():
            rating.remove_class(cls)
        if not pw:
            rating.update("–")
            bar.update(progress=0)
            self.query_one("#feedback", Static).update("")
            self.query_one("#kanon", Static).update("")
            self._report = ""
            return
        score, feedback = pc.score_password(pw)
        word = pc.rating(score)
        rating.update(f"{score}/100  {word}")
        rating.add_class(RATING_CLASS[word])
        bar.update(progress=score)
        tips = "\n".join(f"• {t}" for t in feedback) or "✓ No problems found."
        self.query_one("#feedback", Static).update(tips)
        digest = pc.sha1_hex(pw)
        self.query_one("#kanon", Static).update(
            f"SHA-1 {digest[:5]}[dim]{digest[5:]}[/]\n"
            f"Breach check sends only [b]{digest[:5]}[/] (k-anonymity); the rest is matched locally."
        )
        self._report = f"Score: {score}/100 ({word})\n" + "\n".join(f"- {t}" for t in feedback)

    def run_tool(self) -> None:
        pw = self.query_one("#pw", Input).value
        if not pw:
            self.query_one("#hibp-status", Label).update("Type a password first")
            return
        self.query_one("#hibp-status", Label).update("Asking Have I Been Pwned…")
        self._check(pw)

    @work(thread=True, exclusive=True)
    def _check(self, pw: str) -> None:
        try:
            count = pc.pwned_count(pw)
        except pc.requests.RequestException as err:
            msg, cls = f"✗ Could not reach HIBP: {type(err).__name__}", "error"
        else:
            if count:
                msg, cls = f"⚠ Found in {count:,} breaches. Don't use it.", "error"
            else:
                msg, cls = "✓ Not found in any known breach", "ok"
        self.app.call_from_thread(self._show_breach, pw, msg, cls)

    def _show_breach(self, pw: str, msg: str, cls: str) -> None:
        if self.query_one("#pw", Input).value != pw:
            return  # user kept typing; result is stale
        label = self.query_one("#hibp-status", Label)
        label.update(msg)
        label.set_classes(f"status {cls}")
        self._breach_line = msg

    def output_text(self) -> str:
        # Never put the password itself on the pipe, only the verdict.
        return "\n".join(x for x in (self._report, self._breach_line) if x)

    def accept_input(self, text: str) -> None:
        pw = text.strip().splitlines()[0] if text.strip() else ""
        self.query_one("#pw", Input).value = pw
