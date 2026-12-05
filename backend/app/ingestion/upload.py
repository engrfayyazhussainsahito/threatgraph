"""Upload validation. Everything here treats the file as hostile.

The client-supplied Content-Type and filename are never trusted: the extension must be on the
allowlist AND the bytes must actually look like that kind of file ("content sniffing").
Executables, archives and Office containers are rejected outright; we never open them.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

# extension -> processing kind
ALLOWED_EXTENSIONS: dict[str, str] = {
    "txt": "text", "md": "text", "csv": "text", "log": "text", "json": "text",
    "html": "html", "htm": "html",
    "pdf": "pdf",
}
MIME_FOR_KIND = {"text": "text/plain", "html": "text/html", "pdf": "application/pdf"}

_BINARY_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x7fELF", "an ELF executable"),
    (b"MZ", "a Windows executable"),
    (b"PK\x03\x04", "a ZIP/Office/JAR container"),
    (b"PK\x05\x06", "a ZIP container"),
    (b"\x1f\x8b", "a gzip archive"),
    (b"Rar!", "a RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive"),
    (b"\xd0\xcf\x11\xe0", "a legacy Office/OLE document"),
    (b"\xca\xfe\xba\xbe", "a Mach-O/Java class binary"),
    (b"\xcf\xfa\xed\xfe", "a Mach-O executable"),
    (b"\xfe\xed\xfa", "a Mach-O executable"),
    (b"BZh", "a bzip2 archive"),
    (b"\x89PNG", "an image"),
    (b"GIF8", "an image"),
    (b"\xff\xd8\xff", "an image"),
]
_CONTROL = re.compile(rb"[\x00-\x08\x0b\x0e-\x1f]")


class UploadRejected(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class ValidatedUpload:
    kind: str  # text | html | pdf
    title: str
    sha256: str
    mime: str
    size: int


def read_limited(fileobj: BinaryIO, max_bytes: int) -> bytes:
    """Read at most max_bytes, aborting as soon as the limit is exceeded (never trust headers)."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = fileobj.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UploadRejected(413, f"file is larger than the {max_bytes // (1024 * 1024)} MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


def sanitize_filename(name: str | None) -> str:
    """A display title only. The name is never used to build a filesystem path."""
    name = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if ch.isprintable())
    name = re.sub(r"\s+", " ", name).strip()
    return name[:200] or "untitled"


def _extension(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def sniff(data: bytes) -> str:
    """Return 'pdf', 'html', 'text' or 'binary:<description>'."""
    head = data[:2048]
    if b"%PDF-" in data[:1024]:
        return "pdf"
    for sig, label in _BINARY_SIGNATURES:
        if head.startswith(sig) and not (sig == b"MZ" and b"\x00" not in head[:64]):
            return f"binary:{label}"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 BOM: text with NULs is expected
        return "text"
    sample = data[:8192]
    if b"\x00" in sample:
        return "binary:data containing NUL bytes"
    if sample and len(_CONTROL.findall(sample)) / len(sample) > 0.02:
        return "binary:data with control characters"
    lowered = head.lower()
    if any(marker in lowered for marker in (b"<!doctype html", b"<html", b"<head", b"<body")):
        return "html"
    return "text"


def validate_upload(filename: str | None, data: bytes, *, max_bytes: int) -> ValidatedUpload:
    title = sanitize_filename(filename)
    ext = _extension(title)
    kind = ALLOWED_EXTENSIONS.get(ext)
    if kind is None:
        allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise UploadRejected(415, f"file type '.{ext}' is not allowed (allowed: {allowed})" if ext
                             else f"files without an extension are not allowed (allowed: {allowed})")
    if not data:
        raise UploadRejected(400, "file is empty")
    if len(data) > max_bytes:
        raise UploadRejected(413, f"file is larger than the {max_bytes // (1024 * 1024)} MB limit")

    sniffed = sniff(data)
    if sniffed.startswith("binary:"):
        raise UploadRejected(415, f"content is {sniffed.split(':', 1)[1]}, not a {kind} document")
    compatible = {"pdf": {"pdf"}, "html": {"html", "text"}, "text": {"text", "html"}}[kind]
    if sniffed not in compatible:
        raise UploadRejected(415, f"extension says {kind} but the content looks like {sniffed}")
    return ValidatedUpload(
        kind=kind,
        title=title,
        sha256=hashlib.sha256(data).hexdigest(),
        mime=MIME_FOR_KIND[kind],
        size=len(data),
    )


def store_original(data: bytes, sha256: str, data_dir: str) -> Path:
    """Keep the original bytes under data/uploads/<sha256>: a hex name we computed, never user input."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("sha256 must be 64 lowercase hex characters")
    directory = Path(data_dir) / "uploads"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / sha256
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
    return path
