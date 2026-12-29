"""Deobfuscate tab: single-layer and recursive ("chain") decoding."""

from __future__ import annotations

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Checkbox, DataTable, Label, TextArea

from .base import ToolPane
from .tools import deobf


class DeobfPane(ToolPane):
    def compose(self) -> ComposeResult:
        with Horizontal(classes="toolbar"):
            yield Checkbox("Chain (peel nested layers)", value=True, id="chain")
            yield Button("Run  F5", variant="primary", id="run")
            yield Label("Paste Base64 / Base32 / hex / URL / ROT13 / XOR'd data", classes="hint")
        with Horizontal(classes="io"):
            with Vertical():
                yield Label("Input", classes="heading")
                yield TextArea(id="deobf-in", soft_wrap=True)
            with Vertical():
                yield Label("Selected result", classes="heading")
                yield TextArea(id="deobf-out", read_only=True, soft_wrap=True)
        with Vertical(id="analysis"):
            yield Label("", id="deobf-status", classes="status")
            yield DataTable(id="decodings", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        self.query_one("#decodings", DataTable).add_columns("score", "layers", "preview")
        self._results: dict[str, bytes] = {}

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run":
            self.run_tool()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is not None and event.row_key.value in self._results:
            data = self._results[event.row_key.value]
            self.query_one("#deobf-out", TextArea).load_text(deobf.render(data, limit=None))

    def run_tool(self) -> None:
        raw = self.query_one("#deobf-in", TextArea).text.strip().encode("latin-1", errors="replace")
        if not raw:
            self._status("✗ Nothing to decode", error=True)
            return
        self._status("Decoding…")
        self._decode(raw, self.query_one("#chain", Checkbox).value)

    @work(thread=True, exclusive=True)
    def _decode(self, raw: bytes, chain: bool) -> None:
        if chain:
            rows = [(r.score, " → ".join(r.path), r.data) for r in deobf.chain_decode(raw)]
        else:
            found = deobf.decode_once(raw)
            found.sort(key=lambda cs: -cs[1])
            rows = [(score, c.label, c.data) for c, score in found]
        self.app.call_from_thread(self._show, rows)

    def _show(self, rows: list[tuple[float, str, bytes]]) -> None:
        table = self.query_one("#decodings", DataTable)
        table.clear()
        self._results = {}
        out = self.query_one("#deobf-out", TextArea)
        if not rows:
            out.load_text("")
            self._status("No readable decoding found.", error=True)
            return
        for i, (score, path, data) in enumerate(rows[:50]):
            key = f"r{i}"
            self._results[key] = data
            preview = deobf.render(data, limit=100).replace("\n", " ")
            table.add_row(f"{score:.2f}", path, preview, key=key)
        out.load_text(deobf.render(rows[0][2], limit=None))
        more = f" (showing 50 of {len(rows)})" if len(rows) > 50 else ""
        self._status(f"✓ {len(rows)} candidate(s){more}. Best: {rows[0][1]}")

    def _status(self, text: str, error: bool = False) -> None:
        label = self.query_one("#deobf-status", Label)
        label.update(text)
        label.set_class(error, "error")

    def output_text(self) -> str:
        return self.query_one("#deobf-out", TextArea).text

    def accept_input(self, text: str) -> None:
        self.query_one("#deobf-in", TextArea).load_text(text)
