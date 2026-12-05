from __future__ import annotations

import json
import re
from collections.abc import Callable

from app.ai.llm import LLMError


class ScriptedLLM:
    """A stand-in model. `script(system, user)` returns the raw text the 'model' answers with, so a test can
    play a well-behaved model or one that has been hijacked by text in a report."""

    name = "TestModel"
    model = "test-model-1"

    def __init__(self, script: Callable[[str, str], str] | None = None, error: str | None = None) -> None:
        self.script = script or (
            lambda system, user: json.dumps({"answer": "", "insufficient_evidence": True})
        )
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str) -> str:
        self.calls.append((system, user))
        if self.error:
            raise LLMError(self.error)
        return self.script(system, user)


def answer(text: str, insufficient: bool = False) -> str:
    return json.dumps({"answer": text, "insufficient_evidence": insufficient})


def refs_in(user_prompt: str) -> list[str]:
    """The [E#] ids present in the evidence block of a prompt."""
    block = user_prompt.split("<<<END EVIDENCE", 1)[0]
    return re.findall(r"^\[(E\d+)\]", block, flags=re.MULTILINE)
