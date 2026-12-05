"""Admin-only: load the bundled SIMULATED sample reports."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_settings, require_roles
from app.core import audit
from app.core.config import Settings
from app.db.models import Role, User
from app.samples.loader import load_samples

router = APIRouter(prefix="/samples", tags=["samples"])


class SampleResultOut(BaseModel):
    document_id: int
    title: str
    status: str
    detail: str


@router.post("/load", response_model=list[SampleResultOut])
def load(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(require_roles(Role.ADMIN)),
) -> list[SampleResultOut]:
    results = load_samples(request.app.state.session_factory, settings)
    loaded = sum(r.status == "processed" for r in results)
    audit.record(db, action="samples.load", request=request, user=user,
                 detail=f"loaded={loaded} skipped={sum(r.status == 'skipped' for r in results)}")
    return [SampleResultOut(document_id=r.document_id, title=r.title, status=r.status, detail=r.detail)
            for r in results]
