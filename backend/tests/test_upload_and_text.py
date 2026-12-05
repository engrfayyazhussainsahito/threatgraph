from __future__ import annotations

import io
import os

import pytest

from app.ingestion.text import (
    TextExtractionError,
    decode_text,
    extract_text,
    html_to_text,
    pdf_to_text,
)
from app.ingestion.upload import (
    UploadRejected,
    read_limited,
    sanitize_filename,
    sniff,
    store_original,
    validate_upload,
)

from .helpers import make_pdf

LIMIT = 1024 * 1024


def reject(filename, data, status=None):
    with pytest.raises(UploadRejected) as e:
        validate_upload(filename, data, max_bytes=LIMIT)
    if status:
        assert e.value.status == status
    return e.value.message


# ------------------------------------------------------------------ type + sniffing
@pytest.mark.parametrize("name", ["a.txt", "a.md", "a.csv", "a.log", "a.json", "A.TXT"])
def test_text_extensions_accepted(name):
    v = validate_upload(name, b"hello 203.0.113.9\n", max_bytes=LIMIT)
    assert v.kind == "text" and v.mime == "text/plain" and len(v.sha256) == 64


def test_html_and_pdf_accepted():
    assert validate_upload("r.html", b"<!DOCTYPE html><html><body>x</body></html>", max_bytes=LIMIT).kind == "html"
    assert validate_upload("r.htm", b"just text", max_bytes=LIMIT).kind == "html"
    assert validate_upload("r.pdf", make_pdf(["hello"]), max_bytes=LIMIT).kind == "pdf"


@pytest.mark.parametrize("name", ["a.exe", "a.dll", "a.zip", "a.docx", "a.js", "a.sh", "a.php", "a.svg", "a", "a."])
def test_disallowed_extensions(name):
    reject(name, b"hello", 415)


def test_double_extension_uses_the_last_one():
    reject("report.txt.exe", b"hello", 415)
    assert validate_upload("payload.exe.txt", b"hello", max_bytes=LIMIT).kind == "text"


@pytest.mark.parametrize(
    "data",
    [
        b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 100,  # Windows PE
        b"\x7fELF\x02\x01\x01" + b"\x00" * 100,
        b"PK\x03\x04" + b"\x00" * 100,  # zip / docx
        b"\x1f\x8b\x08\x00" + b"\x00" * 50,
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 100,
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 100,
        bytes(range(256)) * 4,
    ],
)
def test_binary_content_disguised_as_text_is_rejected(data):
    msg = reject("report.txt", data, 415)
    assert "not a text document" in msg


def test_executable_renamed_to_pdf_or_html_is_rejected():
    pe = b"MZ\x90\x00" + b"\x00" * 100
    reject("x.pdf", pe, 415)
    reject("x.html", pe, 415)


def test_pdf_extension_with_non_pdf_content_is_rejected():
    assert "extension says pdf" in reject("x.pdf", b"plain text, not a pdf", 415)


def test_pdf_content_with_text_extension_is_rejected():
    assert "looks like pdf" in reject("x.txt", make_pdf(["hello"]), 415)


def test_text_that_merely_starts_with_mz_is_still_text():
    assert validate_upload("notes.txt", b"MZ-Tools release notes: nothing special", max_bytes=LIMIT).kind == "text"


def test_empty_file_rejected():
    reject("a.txt", b"", 400)


def test_utf16_text_is_accepted():
    v = validate_upload("a.txt", "hello 203.0.113.9".encode("utf-16"), max_bytes=LIMIT)
    assert v.kind == "text"
    assert "203.0.113.9" in decode_text("hello 203.0.113.9".encode("utf-16"))


def test_sniff_labels():
    assert sniff(make_pdf(["x"])) == "pdf"
    assert sniff(b"<html><body>x") == "html"
    assert sniff(b"plain") == "text"
    assert sniff(b"\x00\x01\x02").startswith("binary:")


# ------------------------------------------------------------------ size
def test_size_limit_enforced_on_stream_without_trusting_headers():
    class Endless(io.RawIOBase):
        def readable(self):
            return True

        def read(self, n=-1):
            return b"a" * n

    with pytest.raises(UploadRejected) as e:
        read_limited(Endless(), 1024 * 1024)  # would never end if the limit were not enforced
    assert e.value.status == 413
    assert read_limited(io.BytesIO(b"a" * 1000), 1000) == b"a" * 1000
    with pytest.raises(UploadRejected):
        read_limited(io.BytesIO(b"a" * 1001), 1000)


def test_validate_upload_also_checks_size():
    reject("a.txt", b"a" * (LIMIT + 1), 413)


# ------------------------------------------------------------------ filenames and storage
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("..\\..\\windows\\system32\\evil.txt", "evil.txt"),
        ("/abs/path/report.txt", "report.txt"),
        ("rep\x00ort\x1b[31m.txt", "report[31m.txt"),
        ("   spaced   out.txt  ", "spaced out.txt"),
        ("", "untitled"),
        (None, "untitled"),
        ("a" * 500 + ".txt", ("a" * 500 + ".txt")[:200]),
    ],
)
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_stored_file_is_named_by_hash_with_private_permissions(tmp_path):
    data = b"report body"
    import hashlib

    digest = hashlib.sha256(data).hexdigest()
    path = store_original(data, digest, str(tmp_path))
    assert path == tmp_path / "uploads" / digest and path.read_bytes() == data
    assert (os.stat(path).st_mode & 0o777) == 0o600
    assert store_original(data, digest, str(tmp_path)) == path  # idempotent


@pytest.mark.parametrize("bad", ["../x", "a" * 63, "A" * 64, "g" * 64, ""])
def test_store_refuses_anything_but_a_lowercase_sha256(tmp_path, bad):
    with pytest.raises(ValueError):
        store_original(b"x", bad, str(tmp_path))


# ------------------------------------------------------------------ text extraction
def test_html_keeps_visible_text_only():
    html = (
        "<html><head><title>T</title><style>p{color:red}</style><script>var ip='198.51.100.1'</script></head>"
        "<body><!-- hidden 203.0.113.50 --><p>Beacon to <b>203.0.113.9</b></p>"
        "<a href='http://nav.example.com/'>link text</a><img alt='198.51.100.2' src='x.png'>"
        "<ul><li>one</li><li>two</li></ul><table><tr><td>a</td><td>b</td></tr></table>"
        "<noscript>no 198.51.100.3</noscript></body></html>"
    )
    text = html_to_text(html)
    assert "203.0.113.9" in text and "link text" in text and "one" in text
    for hidden in ("198.51.100.1", "203.0.113.50", "nav.example.com", "198.51.100.2", "198.51.100.3", "color:red"):
        assert hidden not in text
    assert "a b" in text and "\none\n" in text


def test_html_entities_decoded_and_unclosed_head_does_not_hide_the_page():
    assert "a & b <c>" in html_to_text("<p>a &amp; b &lt;c&gt;</p>")
    assert "visible after head" in html_to_text("<html><head><title>x</title><body>visible after head")


def test_html_tag_soup_does_not_crash():
    for junk in ("<<<>>>", "<a href=", "<p><b></p></b>", "<!--", "<![CDATA[ x", "&#xZZ; &bogus;", "<" * 5000):
        html_to_text(junk)


def test_decode_text_falls_back_for_legacy_encodings():
    assert decode_text("café".encode("cp1252")) == "café"
    assert decode_text(b"\xef\xbb\xbfhello") == "hello"


def test_extract_text_normalises_and_truncates():
    out = extract_text("text", b"a\r\nb\rc\x00d", max_chars=100, max_pages=5, pdf_timeout=10)
    assert out.text == "a\nb\ncd"
    out = extract_text("text", b"x" * 500, max_chars=100, max_pages=5, pdf_timeout=10)
    assert len(out.text) == 100 and any("truncated" in n for n in out.notes)


def test_pdf_text_extraction_with_page_separators():
    data = make_pdf(["First page 203.0.113.9", "Second page evil[.]com (parens) ok"])
    text = pdf_to_text(data, max_pages=10, max_chars=10_000, timeout=60)
    first, second = text.split("\f")
    assert "203.0.113.9" in first and "evil[.]com" in second


def test_pdf_limits_and_failures_are_reported_safely():
    with pytest.raises(TextExtractionError, match="more than 2 pages"):
        pdf_to_text(make_pdf(["a", "b", "c"]), max_pages=2, max_chars=1000, timeout=60)
    with pytest.raises(TextExtractionError, match="could not be read"):
        pdf_to_text(b"%PDF-1.4\nthis is not really a pdf \x00\x01", max_pages=5, max_chars=1000, timeout=60)
    with pytest.raises(TextExtractionError, match="could not be read"):
        pdf_to_text(b"", max_pages=5, max_chars=1000, timeout=60)


def test_pdf_timeout_kills_the_worker(monkeypatch):
    import app.ingestion.text as text_mod

    real_run = text_mod.subprocess.run

    def slow(argv, **kw):  # replace the worker with a sleeper to prove the timeout path
        return real_run([argv[0], "-c", "import time; time.sleep(30)"], **kw)

    monkeypatch.setattr(text_mod.subprocess, "run", slow)
    with pytest.raises(TextExtractionError, match="time limit"):
        pdf_to_text(make_pdf(["x"]), max_pages=5, max_chars=1000, timeout=1)


def test_scanned_pdf_gets_a_note_not_an_error():
    out = extract_text("pdf", make_pdf([""]), max_chars=1000, max_pages=5, pdf_timeout=60)
    assert out.text.strip() == "" and any("no extractable text" in n for n in out.notes)
