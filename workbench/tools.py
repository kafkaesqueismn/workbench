"""Import the four standalone tools from their sibling project folders.

The workbench does not copy any tool code. It puts each project's folder
on sys.path and imports it, so fixes made in the original projects show up
here automatically.

By default the tools are looked up next to this project
(../cipher-toolkit, ../deobfuscator, ...). Set WORKBENCH_TOOLS_DIR to point
somewhere else, e.g. if you clone them into a different folder.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

TOOLS_DIR = Path(
    os.environ.get("WORKBENCH_TOOLS_DIR", Path(__file__).resolve().parents[2])
)

PROJECTS = {
    "cipher-toolkit": "cipher_toolkit",
    "deobfuscator": "deobf",
    "log-analyser": "log_analyser",
    "password-checker": "password_checker",
}

for folder in PROJECTS:
    path = str(TOOLS_DIR / folder)
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    from cipher_toolkit import caesar, vigenere, xor  # noqa: E402
    from cipher_toolkit.scoring import letters_only  # noqa: E402
    import deobf  # noqa: E402
    import password_checker  # noqa: E402
    from log_analyser.cli import analyse  # noqa: E402
    from log_analyser.report import render_text as render_log_report  # noqa: E402
except ImportError as err:  # pragma: no cover - only hit on a broken setup
    raise SystemExit(
        f"workbench: could not import a tool ({err}).\n"
        f"Looked in {TOOLS_DIR} for: {', '.join(PROJECTS)}.\n"
        "Set WORKBENCH_TOOLS_DIR to the folder that contains them."
    ) from err

SAMPLE_LOG = TOOLS_DIR / "log-analyser" / "sample_auth.log"

__all__ = [
    "caesar", "vigenere", "xor", "letters_only", "deobf", "password_checker",
    "analyse", "render_log_report", "SAMPLE_LOG", "TOOLS_DIR",
]
