from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_settings, require_roles
from app.api.schemas import UserCreate, UserOut, UserUpdate
from app.core import audit
from app.core.config import Settings
from app.core.security import hash_password
from app.db.models import Role, User

router = APIRouter(prefix="/users", tags=["users"])
admin_only = require_roles(Role.ADMIN)


@router.get("", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(admin_only)) -> list[User]:
    return list(db.scalars(select(User).order_by(User.id)))


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    admin: User = Depends(admin_only),
) -> User:
    if len(body.password) < settings.min_password_length:
        raise HTTPException(
            422,
            f"password must be at least {settings.min_password_length} characters",
        )
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered")
    user = User(email=email, password_hash=hash_password(body.password), role=body.role.value)
    db.add(user)
    db.commit()
    audit.record(
        db, action="user.create", request=request, user=admin, target=f"user:{user.id}",
        detail=f"email={email} role={user.role}",
    )
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: int,
    body: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(admin_only),
) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    if user.id == admin.id and (
        (body.role is not None and body.role != Role.ADMIN) or body.is_active is False
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "admins cannot demote or deactivate themselves")
    changes = []
    if body.role is not None and body.role.value != user.role:
        changes.append(f"role {user.role}->{body.role.value}")
        user.role = body.role.value
    if body.is_active is not None and body.is_active != user.is_active:
        changes.append(f"is_active {user.is_active}->{body.is_active}")
        user.is_active = body.is_active
    db.commit()
    if changes:
        audit.record(
            db, action="user.update", request=request, user=admin, target=f"user:{user.id}",
            detail="; ".join(changes),
        )
    return user
