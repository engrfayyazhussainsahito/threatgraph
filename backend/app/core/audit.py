"""Audit logging. Never put passwords, tokens or secrets in `detail`."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session

from app.db.models import AuditLog, User


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


def record(
    db: Session,
    *,
    action: str,
    request: Request | None = None,
    user: User | None = None,
    actor_email: str | None = None,
    target: str | None = None,
    detail: str | None = None,
) -> None:
    db.add(
        AuditLog(
            user_id=user.id if user else None,
            actor_email=(user.email if user else actor_email),
            action=action,
            target=target,
            ip=client_ip(request),
            detail=detail,
        )
    )
    db.commit()
