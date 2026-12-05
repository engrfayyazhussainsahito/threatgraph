"""Out-of-process PDF text extraction.

Run as `python -m app.ingestion.pdf_worker`: PDF bytes on stdin, JSON on stdout. Parsing a hostile
PDF in a separate process lets the parent enforce a wall-clock timeout and this process apply a
memory limit, so a malformed or malicious file cannot hang or exhaust the API process.
Exit codes: 0 ok, 3 encrypted, 4 unreadable, 5 too many pages.
"""

from __future__ import annotations

import io
import json
import sys

MEMORY_LIMIT_BYTES = 1_500_000_000


def _limit_memory() -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES))
    except (ImportError, ValueError, OSError):  # not available on this platform: timeout still applies
        pass


def main() -> int:
    _limit_memory()
    max_pages = int(sys.argv[1]) if len(sys.argv) > 1 else 300
    max_chars = int(sys.argv[2]) if len(sys.argv) > 2 else 5_000_000
    data = sys.stdin.buffer.read()
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            return 3
        if len(reader.pages) > max_pages:
            return 5
        pages: list[str] = []
        total = 0
        for page in reader.pages:
            text = page.extract_text() or ""
            pages.append(text)
            total += len(text)
            if total > max_chars:
                break
    except Exception:  # noqa: BLE001 - any parser failure means "unreadable"
        return 4
    sys.stdout.write(json.dumps({"pages": pages}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
