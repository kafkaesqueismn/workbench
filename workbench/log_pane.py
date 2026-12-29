"""Logs tab: SSH brute-force and suspicious-login detection from log-analyser."""

from __future__ import annotations

import gzip
from datetime import timedelta
from pathlib import Path

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, DataTable, Input, Label, Static

from .base import ToolPane
from .tools import SAMPLE_LOG, analyse, render_log_report


def read_lines(path: Path) -> list[str]:
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            return f.readlines()
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def fmt_ts(ts) -> str:
    return ts.strftime("%b %d %H:%M:%S") if ts else "-"


class Stat(Static):
    """A small labelled number card."""

    def __init__(self, label: str, id: str) -> None:
        super().__init__(id=id, classes="stat")
        self.border_title = label

    def set(self, value) -> None:
        self.update(f"{value:,}" if isinstance(value, int) else str(value))


class LogPane(ToolPane):
    def compose(self) -> ComposeResult:
        with Horizontal(classes="toolbar"):
            yield Input(str(SAMPLE_LOG), placeholder="path to auth.log (.gz ok)", id="logpath")
            yield Input("5", placeholder="threshold", id="threshold", classes="num")
            yield Input("300", placeholder="window s", id="window", classes="num")
            yield Input("3600", placeholder="lookback s", id="lookback", classes="num")
            yield Button("Analyse  F5", variant="primary", id="run")
        yield Label("threshold = failures from one IP that count as an attack · window / lookback in seconds",
                    classes="hint")
        with Horizontal(id="stats"):
            yield Stat("events", "s-events")
            yield Stat("failed", "s-failed")
            yield Stat("logins", "s-logins")
            yield Stat("unique IPs", "s-ips")
            yield Stat("bad usernames", "s-invalid")
        yield Label("", id="log-status", classes="status")
        with VerticalScroll(id="log-tables"):
            yield Label("Suspicious logins (success after many failures)", classes="heading")
            yield DataTable(id="suspicious", zebra_stripes=True)
            yield Label("Brute-force incidents", classes="heading")
            yield DataTable(id="bruteforce", zebra_stripes=True)
            with Horizontal(id="tops"):
                with Vertical():
                    yield Label("Top attacking IPs", classes="heading")
                    yield DataTable(id="top-ips", zebra_stripes=True)
                with Vertical():
                    yield Label("Most-guessed usernames", classes="heading")
                    yield DataTable(id="top-users", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#suspicious", DataTable).add_columns(
            "severity", "time", "user", "from IP", "prior failures", "users guessed")
        self.query_one("#bruteforce", DataTable).add_columns(
            "IP", "attempts", "first seen", "last seen", "usernames tried")
        self.query_one("#top-ips", DataTable).add_columns("IP", "failures")
        self.query_one("#top-users", DataTable).add_columns("username", "failures")
        self._report = ""

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run":
            self.run_tool()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.run_tool()

    def run_tool(self) -> None:
        try:
            path = Path(self.query_one("#logpath", Input).value).expanduser()
            nums = [int(self.query_one(f"#{n}", Input).value) for n in ("threshold", "window", "lookback")]
            if min(nums) < 1:
                raise ValueError
        except ValueError:
            self._status("✗ threshold / window / lookback must be positive whole numbers", error=True)
            return
        if not path.is_file():
            self._status(f"✗ No such file: {path}", error=True)
            return
        self._status(f"Analysing {path.name}…")
        self._analyse(path, *nums)

    @work(thread=True, exclusive=True)
    def _analyse(self, path: Path, threshold: int, window: int, lookback: int) -> None:
        try:
            lines = read_lines(path)
            result = analyse(lines, threshold=threshold, window=timedelta(seconds=window),
                             lookback=timedelta(seconds=lookback), top=10)
        except OSError as err:
            self.app.call_from_thread(self._status, f"✗ {err}", True)
            return
        self.app.call_from_thread(self._show, result, path)

    def _show(self, r, path: Path) -> None:
        s = r.summary
        self.query_one("#s-events", Stat).set(s.total_events)
        self.query_one("#s-failed", Stat).set(s.failed_attempts)
        self.query_one("#s-logins", Stat).set(s.successful_logins)
        self.query_one("#s-ips", Stat).set(s.unique_ips)
        self.query_one("#s-invalid", Stat).set(s.invalid_usernames)

        def users(counter) -> str:
            return ", ".join(u for u, _ in counter.most_common(4)) + (" …" if len(counter) > 4 else "")

        sus = self.query_one("#suspicious", DataTable)
        sus.clear()
        for x in r.suspicious:
            sev = "[b red]HIGH[/]" if x.severity == "HIGH" else "[yellow]MEDIUM[/]"
            sus.add_row(sev, fmt_ts(x.login.timestamp), x.login.user, x.login.ip,
                        str(x.prior_failures), users(x.targeted_usernames))

        bf = self.query_one("#bruteforce", DataTable)
        bf.clear()
        for inc in sorted(r.brute_force, key=lambda i: -i.attempts):
            bf.add_row(inc.ip, str(inc.attempts), fmt_ts(inc.first_seen), fmt_ts(inc.last_seen),
                       users(inc.usernames))

        for table_id, rows in (("#top-ips", s.top_failed_ips), ("#top-users", s.top_failed_users)):
            t = self.query_one(table_id, DataTable)
            t.clear()
            for name, count in rows:
                t.add_row(name, f"{count:,}")

        self._report = render_log_report(r)
        span = f"{fmt_ts(s.first_event)} → {fmt_ts(s.last_event)}"
        level = "error" if r.suspicious else ""
        self._status(f"{path.name}: {span} · {len(r.brute_force)} brute-force incident(s), "
                     f"{len(r.suspicious)} suspicious login(s)", error=bool(level))

    def _status(self, text: str, error: bool = False) -> None:
        label = self.query_one("#log-status", Label)
        label.update(text)
        label.set_class(error, "error")

    def output_text(self) -> str:
        return self._report

    def accept_input(self, text: str) -> None:
        # Treat piped text as a file path if it looks like one.
        candidate = text.strip().splitlines()[0] if text.strip() else ""
        if candidate and Path(candidate).expanduser().is_file():
            self.query_one("#logpath", Input).value = candidate
        else:
            self.notify("Logs tab takes a file path from the pipe", severity="warning")
