"""End-to-end tests: drive the real UI headlessly with Textual's Pilot."""

from pathlib import Path

from textual.widgets import DataTable, Input, Label, Select, TextArea

from workbench.app import PipeBar, Workbench
from workbench.cipher_pane import parse_bytes, show_bytes
from workbench.tools import TOOLS_DIR, caesar, vigenere, xor

SAMPLES = TOOLS_DIR / "deobfuscator" / "samples"
PLAIN = (
    "It was the best of times, it was the worst of times, it was the age of "
    "wisdom, it was the age of foolishness, it was the epoch of belief, it was "
    "the epoch of incredulity, it was the season of light, it was the season of "
    "darkness, it was the spring of hope, it was the winter of despair."
)


async def wait(app, pilot):
    await app.workers.wait_for_complete()
    await pilot.pause()


async def test_deobf_chain_then_pipe_into_ciphers():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        app.query_one("#deobf-in", TextArea).load_text((SAMPLES / "chain_b64_hex.txt").read_text())
        await pilot.press("f5")
        await wait(app, pilot)
        out = app.query_one("#deobf-out", TextArea).text
        assert out.startswith("flag{")
        assert app.query_one("#decodings", DataTable).row_count >= 1

        await pilot.press("f6")
        assert app.query_one(PipeBar).content == out
        await pilot.press("f2")
        await pilot.press("f7")
        assert app.query_one("#cipher-in", TextArea).text == out


async def test_caesar_crack():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f2")
        app.query_one("#mode", Select).value = "crack"
        app.query_one("#cipher-in", TextArea).load_text(caesar.encrypt(PLAIN, 7))
        await pilot.press("f5")
        await pilot.pause()
        assert app.query_one("#cipher-out", TextArea).text == PLAIN
        assert "shift: 7" in str(app.query_one("#cipher-status", Label).render())


async def test_vigenere_crack_shows_sparkline():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f2")
        app.query_one("#cipher", Select).value = "vigenere"
        app.query_one("#mode", Select).value = "crack"
        app.query_one("#cipher-in", TextArea).load_text(vigenere.encrypt(PLAIN, "KEY"))
        await pilot.press("f5")
        await pilot.pause()
        assert app.query_one("#cipher-out", TextArea).text == PLAIN
        assert app.query_one("#ioc").display


async def test_xor_round_trip():
    secret = xor.encrypt(PLAIN.encode(), 0x2A).hex()
    assert parse_bytes(secret) == xor.encrypt(PLAIN.encode(), 0x2A)
    assert show_bytes(b"hi") == "hi" and show_bytes(b"\x00\x01") == "0001"
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f2")
        app.query_one("#cipher", Select).value = "xor"
        app.query_one("#mode", Select).value = "crack"
        app.query_one("#cipher-in", TextArea).load_text(secret)
        await pilot.press("f5")
        await pilot.pause()
        assert app.query_one("#cipher-out", TextArea).text == PLAIN


async def test_bad_key_shows_error_not_crash():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f2")
        app.query_one("#key", Input).value = "abc"
        app.query_one("#cipher-in", TextArea).load_text("hello")
        await pilot.press("f5")
        await pilot.pause()
        assert app.query_one("#cipher-status", Label).has_class("error")


async def test_logs_sample():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f3")
        await pilot.press("f5")
        await wait(app, pilot)
        assert app.query_one("#bruteforce", DataTable).row_count > 0
        assert app.query_one("#top-ips", DataTable).row_count > 0
        assert app.query_one("#logs-pane").output_text().strip()


async def test_logs_missing_file():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f3")
        app.query_one("#logpath", Input).value = "/nope/auth.log"
        await pilot.press("f5")
        await pilot.pause()
        assert app.query_one("#log-status", Label).has_class("error")


async def test_password_live_score_and_pipe_hides_password():
    app = Workbench()
    async with app.run_test(size=(140, 45)) as pilot:
        await pilot.press("f4")
        app.query_one("#pw", Input).focus()
        await pilot.press(*"password123")
        await pilot.pause()
        assert "Weak" in str(app.query_one("#rating", Label).render())
        await pilot.press("f6")
        piped = app.query_one(PipeBar).content
        assert "Weak" in piped and "password123" not in piped
