"""Ciphers tab: Caesar, Vigenère and single-byte XOR from cipher-toolkit."""

from __future__ import annotations

import binascii

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, DataTable, Input, Label, Select, Sparkline, TextArea

from .base import ToolPane
from .tools import caesar, letters_only, vigenere, xor

CIPHERS = [("Caesar", "caesar"), ("Vigenère", "vigenere"), ("XOR (single byte)", "xor")]
MODES = [("Encrypt", "encrypt"), ("Decrypt", "decrypt"), ("Crack (no key)", "crack")]

KEY_HINTS = {
    "caesar": "shift, e.g. 3",
    "vigenere": "keyword, e.g. LEMON (crack: optional key length)",
    "xor": "key byte, e.g. 42 or 0x2a",
}


def parse_bytes(text: str) -> bytes:
    """Read XOR input: hex if it is valid hex, otherwise the raw text."""
    compact = "".join(text.split())
    if compact and len(compact) % 2 == 0:
        try:
            return binascii.unhexlify(compact)
        except binascii.Error:
            pass
    return text.encode("latin-1", errors="replace")


def show_bytes(data: bytes) -> str:
    """Bytes as text if printable, else as hex."""
    if data and all(32 <= b < 127 or b in (9, 10, 13) for b in data):
        return data.decode("ascii")
    return data.hex()


class CipherPane(ToolPane):
    def compose(self) -> ComposeResult:
        with Horizontal(classes="toolbar"):
            yield Select(CIPHERS, value="caesar", allow_blank=False, id="cipher")
            yield Select(MODES, value="encrypt", allow_blank=False, id="mode")
            yield Input(placeholder=KEY_HINTS["caesar"], id="key")
            yield Button("Run  F5", variant="primary", id="run")
        with Horizontal(classes="io"):
            with Vertical():
                yield Label("Input", classes="heading")
                yield TextArea(id="cipher-in", soft_wrap=True)
            with Vertical():
                yield Label("Output", classes="heading")
                yield TextArea(id="cipher-out", read_only=True, soft_wrap=True)
        with Vertical(id="analysis"):
            yield Label("", id="cipher-status", classes="status")
            yield Sparkline([], id="ioc", summary_function=max)
            yield DataTable(id="candidates", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        table = self.query_one("#candidates", DataTable)
        table.add_columns("key", "score", "plaintext")
        self._hide_analysis()

    # -- helpers -----------------------------------------------------------

    def _hide_analysis(self) -> None:
        self.query_one("#ioc").display = False
        self.query_one("#candidates").display = False

    def _status(self, text: str, error: bool = False) -> None:
        label = self.query_one("#cipher-status", Label)
        label.update(text)
        label.set_class(error, "error")

    def _set_output(self, text: str) -> None:
        self.query_one("#cipher-out", TextArea).load_text(text)

    # -- events ------------------------------------------------------------

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "cipher":
            self.query_one("#key", Input).placeholder = KEY_HINTS[str(event.value)]

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "run":
            self.run_tool()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.run_tool()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is not None and event.row_key.value is not None:
            self._set_output(self._candidates.get(event.row_key.value, ""))

    # -- ToolPane ----------------------------------------------------------

    def run_tool(self) -> None:
        cipher = self.query_one("#cipher", Select).value
        mode = self.query_one("#mode", Select).value
        key = self.query_one("#key", Input).value.strip()
        text = self.query_one("#cipher-in", TextArea).text
        self._hide_analysis()
        self._candidates: dict[str, str] = {}
        try:
            getattr(self, f"_{cipher}")(mode, key, text)
        except (ValueError, IndexError) as err:
            self._status(f"✗ {err}", error=True)

    def _caesar(self, mode: str, key: str, text: str) -> None:
        if mode == "crack":
            results = caesar.brute_force(text)
            self._fill_table([(str(s), f"χ² {score:,.1f}", pt) for s, score, pt in results[:8]])
            shift, score, best = results[0]
            self._set_output(best)
            self._status(f"Best shift: {shift}  (χ² {score:,.1f}; lower = more English). "
                         "Arrow through the table to try others.")
            return
        if not key.lstrip("-").isdigit():
            raise ValueError("Caesar needs a whole-number shift in the key box")
        fn = caesar.encrypt if mode == "encrypt" else caesar.decrypt
        self._set_output(fn(text, int(key)))
        self._status(f"{mode.title()}ed with shift {int(key)}")

    def _vigenere(self, mode: str, key: str, text: str) -> None:
        if mode == "crack":
            key_len = int(key) if key.isdigit() else None
            scores = vigenere.key_length_scores(text)
            found_key, plain = vigenere.crack(text, key_length=key_len)
            spark = self.query_one("#ioc", Sparkline)
            spark.data = [ioc for _, ioc in scores]
            spark.display = True
            self._set_output(plain)
            n = len(letters_only(text))
            warn = "  ⚠ under ~200 letters, results get unreliable" if n < 200 else ""
            self._status(f"Key: {found_key}  (length {len(found_key)})   "
                         f"↓ index of coincidence by key length 1–{len(scores)}{warn}")
            return
        fn = vigenere.encrypt if mode == "encrypt" else vigenere.decrypt
        self._set_output(fn(text, key))
        self._status(f"{mode.title()}ed with key {letters_only(key)}")

    def _xor(self, mode: str, key: str, text: str) -> None:
        if mode == "crack":
            results = xor.brute_force(parse_bytes(text))
            self._fill_table(
                [(f"0x{k:02x}", f"{score:.3f}", show_bytes(pt)) for k, score, pt in results[:8]]
            )
            k, score, best = results[0]
            self._set_output(show_bytes(best))
            self._status(f"Best key: 0x{k:02x} ({k})  score {score:.3f}; higher = more English")
            return
        if not key:
            raise ValueError("XOR needs a key byte, e.g. 42 or 0x2a")
        k = int(key, 0)
        if mode == "encrypt":
            self._set_output(xor.encrypt(text.encode("utf-8"), k).hex())
            self._status(f"Encrypted with key 0x{k:02x}; output is hex")
        else:
            self._set_output(show_bytes(xor.decrypt(parse_bytes(text), k)))
            self._status(f"Decrypted with key 0x{k:02x}")

    def _fill_table(self, rows: list[tuple[str, str, str]]) -> None:
        table = self.query_one("#candidates", DataTable)
        table.clear()
        for i, (k, score, plain) in enumerate(rows):
            row_key = f"r{i}"
            self._candidates[row_key] = plain
            preview = plain.replace("\n", " ")
            table.add_row(k, score, preview[:90] + ("…" if len(preview) > 90 else ""), key=row_key)
        table.display = True

    def output_text(self) -> str:
        return self.query_one("#cipher-out", TextArea).text

    def accept_input(self, text: str) -> None:
        self.query_one("#cipher-in", TextArea).load_text(text)
