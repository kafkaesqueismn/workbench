# Security Workbench

One terminal UI for four of my tools, with a **pipe** so one tool's output can feed the next:

| Tab | Tool | What it does |
|---|---|---|
| **F1 Deobfuscate** | `deobfuscator` | Peels Base64 / Base32 / hex / URL / ROT13 / XOR, recursively in chain mode |
| **F2 Ciphers** | `cipher-toolkit` | Caesar, Vigenère, single-byte XOR: encrypt, decrypt, or crack without the key |
| **F3 Logs** | `log-analyser` | SSH `auth.log` analysis: brute-force incidents, logins after many failures, top attackers |
| **F4 Password** | `password-checker` | Live strength score as you type, plus an opt-in Have I Been Pwned check (k-anonymity) |

The workbench doesn't copy any tool code. It imports each tool from its sibling folder (`../cipher-toolkit`, `../deobfuscator`, ...), so fixes made in the original projects show up here automatically. Set `WORKBENCH_TOOLS_DIR` if the tools live somewhere else.

## Run

```bash
uv venv && uv pip install -e '.[test]'    # or: python -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/workbench                         # or: .venv/bin/python -m workbench
```

## Keys

| Key | Action |
|---|---|
| `F1`–`F4` | Switch tab |
| `F5` | Run the current tool |
| `F6` | Send the current tab's output to the pipe |
| `F7` | Pull the pipe into the current tab's input |
| `Ctrl+P` | Command palette (try *Change theme*) |
| `Ctrl+Q` | Quit |

In result tables, use the arrow keys to move through candidates; the output pane updates as you go.

### Example: a layered CTF blob

1. **F1**, paste the blob, then **F5**. The chain decoder lists every path it found (e.g. `url → base64 → rot13 → base32`). Suppose the best result is still gibberish, like Vigenère ciphertext.
2. **F6** sends that text to the pipe.
3. **F2**, then **F7** pulls it in. Set the cipher to Vigenère and the mode to *Crack*, then press **F5**. The sparkline shows the index of coincidence for each key length; the tall bars are the key length and its multiples.

## Notes

- The password itself never goes on the pipe; only the score and breach verdict do.
- The HIBP check only runs when you press F5 or Enter on the Password tab, and only the first 5 hex characters of the SHA-1 hash leave your machine.

## Tests

```bash
.venv/bin/python -m pytest
```

The tests drive the real UI headlessly using Textual's `Pilot`: they decode a real chain sample, pipe it between tabs, crack each cipher, analyse the sample log, and check the password never leaks onto the pipe.
