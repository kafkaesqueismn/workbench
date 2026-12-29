"""The interface every tool pane implements, so the app can pipe between them."""

from __future__ import annotations

from textual.containers import Vertical


class ToolPane(Vertical):
    """A tab in the workbench.

    Subclasses override:
      run_tool()          - do the pane's main action (F5)
      output_text()       - what F6 sends to the pipe
      accept_input(text)  - what F7 does with text pulled from the pipe
    """

    def run_tool(self) -> None:
        pass

    def output_text(self) -> str:
        return ""

    def accept_input(self, text: str) -> None:
        pass
