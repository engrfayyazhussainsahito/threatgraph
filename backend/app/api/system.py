"""Health, dashboard statistics and audit log endpoints. Dashboard numbers are live queries."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import __version__
from app.api.deps import get_current_user, get_db, require_roles
from app.api.schemas import AuditPage, DashboardCounts, DashboardStats, HealthOut
from app.db.base import utcnow
from app.db.models import AuditLog, Document, Edge, Evidence, Node, Role, User, Verdict

router = APIRouter(tags=["system"])


@router.get("/health", response_model=HealthOut)
def health(db: Session = Depends(get_db)) -> HealthOut:
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except Exception:  # noqa: BLE001 - health must report, never raise
        database = "error"
    return HealthOut(
        status="ok" if database == "ok" else "degraded", version=__version__, database=database
    )


def _count(db: Session, stmt) -> int:
    return db.scalar(stmt) or 0


@router.get("/dashboard/stats", response_model=DashboardStats)
def dashboard_stats(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> DashboardStats:
    ioc_rows = dict(
        db.execute(
            select(Node.verdict, func.count(Node.id)).where(Node.type == "ioc").group_by(Node.verdict)
        ).all()
    )
    return DashboardStats(
        generated_at=utcnow(),
        counts=DashboardCounts(
            documents=_count(db, select(func.count(Document.id))),
            iocs=_count(db, select(func.count(Node.id)).where(Node.type == "ioc")),
            nodes=_count(db, select(func.count(Node.id))),
            edges=_count(db, select(func.count(Edge.id))),
            evidence=_count(db, select(func.count(Evidence.id))),
        ),
        ioc_verdicts={v.value: int(ioc_rows.get(v.value, 0)) for v in Verdict},
        simulated_nodes=_count(db, select(func.count(Node.id)).where(Node.simulated.is_(True))),
        simulated_documents=_count(db, select(func.count(Document.id)).where(Document.simulated.is_(True))),
    )


@router.get("/audit", response_model=AuditPage)
def list_audit(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: str | None = Query(None, max_length=64),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(Role.ADMIN)),
) -> AuditPage:
    base = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))
    if action:
        base = base.where(AuditLog.action == action)
        count_stmt = count_stmt.where(AuditLog.action == action)
    items = list(db.scalars(base.order_by(AuditLog.id.desc()).limit(limit).offset(offset)))
    return AuditPage(total=_count(db, count_stmt), limit=limit, offset=offset, items=items)
