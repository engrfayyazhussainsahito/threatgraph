"""Turn validated bytes into plain text. Never executes or renders anything.

HTML: only visible text is kept. <script>, <style>, comments and attribute values (hrefs, alt
text) are dropped, so navigation links and hidden markup do not become indicators. Text hidden
by CSS is NOT removed; later phases that feed text to an AI model must still treat it as untrusted.
"""

from __future__ import annotations

import json
import os
import subprocess  # noqa: S404 - fixed argv, no shell
import sys
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

# "head" is deliberately not skipped: HTML5 lets authors omit </head>, which would hide the whole page.
_SKIP_TAGS = {"script", "style", "noscript", "template", "svg"}
_BLOCK_TAGS = {
    "p", "div", "br", "li", "ul", "ol", "tr", "table", "section", "article", "header", "footer",
    "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "hr", "dt", "dd", "title",
}


class TextExtractionError(Exception):
    """Safe-to-display reason the text could not be extracted."""


@dataclass
class ExtractedText:
    text: str
    notes: list[str] = field(default_factory=list)


class _VisibleText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag: str, attrs) -> None:  # noqa: ANN001
        if tag in _SKIP_TAGS:
            self._skip += 1
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")
        elif tag in ("td", "th"):
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TAGS and self._skip:
            self._skip -= 1
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def decode_text(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def normalize(text: str, max_chars: int, notes: list[str]) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    if len(text) > max_chars:
        notes.append(f"text truncated to {max_chars} characters")
        text = text[:max_chars]
    return text


def html_to_text(html: str) -> str:
    parser = _VisibleText()
    parser.feed(html)
    parser.close()
    return "".join(parser.parts)


def pdf_to_text(data: bytes, *, max_pages: int, max_chars: int, timeout: int) -> str:
    backend_root = str(Path(__file__).resolve().parents[2])
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": backend_root, "PYTHONDONTWRITEBYTECODE": "1"}
    if os.environ.get("SYSTEMROOT"):  # Windows needs this to start Python at all
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    try:
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-s", "-m", "app.ingestion.pdf_worker", str(max_pages), str(max_chars)],
            input=data,
            capture_output=True,
            timeout=timeout,
            cwd=backend_root,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise TextExtractionError(f"PDF processing exceeded the {timeout}s time limit") from exc
    if proc.returncode == 3:
        raise TextExtractionError("PDF is encrypted")
    if proc.returncode == 5:
        raise TextExtractionError(f"PDF has more than {max_pages} pages")
    if proc.returncode != 0:
        raise TextExtractionError("PDF could not be read")
    try:
        pages = json.loads(proc.stdout)["pages"]
    except (ValueError, KeyError, TypeError) as exc:
        raise TextExtractionError("PDF could not be read") from exc
    return "\f".join(pages)  # form feed separates pages so evidence can report a page number


def extract_text(
    kind: str, data: bytes, *, max_chars: int, max_pages: int, pdf_timeout: int
) -> ExtractedText:
    notes: list[str] = []
    if kind == "pdf":
        raw = pdf_to_text(data, max_pages=max_pages, max_chars=max_chars, timeout=pdf_timeout)
        if not raw.replace("\f", "").strip():
            notes.append("no extractable text (scanned or image-only PDF? OCR is not supported)")
    elif kind == "html":
        raw = html_to_text(decode_text(data))
    elif kind == "text":
        raw = decode_text(data)
    else:
        raise TextExtractionError(f"unsupported kind: {kind}")
    return ExtractedText(normalize(raw, max_chars, notes), notes)
