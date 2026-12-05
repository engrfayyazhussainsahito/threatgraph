"""Load the bundled SIMULATED sample reports through the normal ingestion pipeline.

The documents are flagged ``simulated=True`` so every node derived from them is labeled SIMULATED
in the data model. Loading is idempotent: a report whose sha256 already exists is skipped.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.models import Document
from app.ingestion.pipeline import process_document
from app.ingestion.upload import store_original, validate_upload

# (file name, title, published date). Dates are fictional and only exercise first/last seen.
SAMPLES = [
    ("sim-1-example-loader.txt", "[SIMULATED] Threat report: EXAMPLE-LOADER campaign",
     datetime(2026, 1, 10, tzinfo=UTC)),
    ("sim-2-followup.html", "[SIMULATED] Blog: EXAMPLE-LOADER follow-up",
     datetime(2026, 2, 20, tzinfo=UTC)),
    ("sim-3-fake-stealer.txt", "[SIMULATED] Advisory: FAKE-STEALER indicators",
     datetime(2026, 3, 5, tzinfo=UTC)),
]
SUBMITTER = "samples-loader"


@dataclass
class SampleResult:
    document_id: int
    title: str
    status: str  # processed | failed | skipped
    detail: str = ""


def load_samples(session_factory: sessionmaker[Session], settings: Settings) -> list[SampleResult]:
    results: list[SampleResult] = []
    root = resources.files("app.samples") / "reports"
    for name, title, published in SAMPLES:
        data = (root / name).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        with session_factory() as db:
            existing = db.scalar(select(Document).where(Document.sha256 == digest))
            if existing is not None:
                results.append(SampleResult(existing.id, existing.title, "skipped", "already loaded"))
                continue
            validated = validate_upload(name, data, max_bytes=settings.max_upload_bytes)
            store_original(data, validated.sha256, settings.data_dir)
            doc = Document(
                title=title, source_type="upload", sha256=validated.sha256, mime=validated.mime,
                size=validated.size, kind=validated.kind, status="pending", simulated=True,
                published_at=published, submitted_by_email=SUBMITTER,
            )
            db.add(doc)
            db.commit()
            doc_id = doc.id
        process_document(session_factory, doc_id, settings)
        with session_factory() as db:
            doc = db.get(Document, doc_id)
            results.append(SampleResult(doc_id, title, doc.status, doc.error or ""))
    return results
