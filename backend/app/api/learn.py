"""Learning Center and labs. Lessons and lab definitions are fixed content; lab progress is never stored,
it is read from the real application state for the signed-in user."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, get_settings, heavy_read, require_roles
from app.core import audit
from app.core.config import Settings
from app.db.models import Role, User
from app.education import service
from app.education.content import BY_SLUG, GLOSSARY, LESSONS
from app.education.labs import BY_NUMBER, LABS, Lab

router = APIRouter(prefix="/learn", tags=["learn"])
analyst_or_admin = require_roles(Role.ADMIN, Role.ANALYST)


class LessonSummary(BaseModel):
    slug: str
    lab: int
    title: str
    summary: str


class LessonOut(LessonSummary):
    body: list[str]
    key_points: list[str]
    common_mistakes: list[str]


class GlossaryItem(BaseModel):
    term: str
    definition: str


class LabSummary(BaseModel):
    number: int
    slug: str
    title: str
    level: str
    minutes: int
    objective: str
    needs: list[str]
    loaded: bool


class LabDocOut(BaseModel):
    key: str
    title: str
    text: str
    published_at: str | None


class LabOut(BaseModel):
    number: int
    slug: str
    title: str
    level: str
    minutes: int
    objective: str
    concepts: list[str]
    steps: list[str]
    takeaway: str
    needs: list[str]
    documents: list[LabDocOut]
    lesson: str
    simulated_notice: str


class LabLoaded(BaseModel):
    number: int
    documents: list[dict]


NOTICE = (
    "All data in this lab is SIMULATED: synthetic, fictional and built only from reserved "
    "documentation ranges (RFC 5737 addresses, RFC 2606 names). It describes no real actor, victim "
    "or infrastructure."
)


def _lab(number: int) -> Lab:
    lab = BY_NUMBER.get(number)
    if lab is None:
        raise HTTPException(404, "lab not found")
    return lab


@router.get("/lessons", response_model=list[LessonSummary])
def lessons(_: User = Depends(get_current_user)) -> list[LessonSummary]:
    return [LessonSummary(slug=x.slug, lab=x.lab, title=x.title, summary=x.summary) for x in LESSONS]


@router.get("/lessons/{slug}", response_model=LessonOut)
def lesson(slug: str, _: User = Depends(get_current_user)) -> LessonOut:
    x = BY_SLUG.get(slug)
    if x is None:
        raise HTTPException(404, "lesson not found")
    return LessonOut(
        slug=x.slug,
        lab=x.lab,
        title=x.title,
        summary=x.summary,
        body=x.body,
        key_points=x.key_points,
        common_mistakes=x.common_mistakes,
    )


@router.get("/glossary", response_model=list[GlossaryItem])
def glossary(_: User = Depends(get_current_user)) -> list[GlossaryItem]:
    return [GlossaryItem(term=t, definition=d) for t, d in GLOSSARY]


@router.get("/labs", response_model=list[LabSummary])
def labs(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> list[LabSummary]:
    out = []
    for lab in LABS:
        docs = service.lab_documents(db, lab)
        out.append(
            LabSummary(
                number=lab.number,
                slug=lab.slug,
                title=lab.title,
                level=lab.level,
                minutes=lab.minutes,
                objective=lab.objective,
                needs=lab.needs,
                loaded=all(d is not None and d.status == "processed" for d in docs.values()),
            )
        )
    return out


@router.get("/labs/{number}", response_model=LabOut)
def lab_detail(number: int, _: User = Depends(get_current_user)) -> LabOut:
    lab = _lab(number)
    return LabOut(
        number=lab.number,
        slug=lab.slug,
        title=lab.title,
        level=lab.level,
        minutes=lab.minutes,
        objective=lab.objective,
        concepts=lab.concepts,
        steps=lab.steps,
        takeaway=lab.takeaway,
        needs=lab.needs,
        documents=[
            LabDocOut(
                key=d.key,
                title=d.title,
                text=d.text,
                published_at=d.published_at.date().isoformat() if d.published_at else None,
            )
            for d in lab.documents
        ],
        lesson=lab.slug,
        simulated_notice=NOTICE,
    )


@router.post("/labs/{number}/load", response_model=LabLoaded)
def load(
    number: int,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(analyst_or_admin),
) -> LabLoaded:
    lab = _lab(number)
    result = service.load_lab(request.app.state.session_factory, settings, lab)
    audit.record(
        db,
        action="lab.load",
        request=request,
        user=user,
        target=f"lab:{number}",
        detail=f"documents={[r['document_id'] for r in result]}",
    )
    return LabLoaded(number=number, documents=result)


@router.get("/labs/{number}/check")
def check(number: int, db: Session = Depends(get_db), user: User = Depends(heavy_read)) -> dict:
    lab = _lab(number)
    return {"number": number, **service.evaluate(db, lab, user.email)}
