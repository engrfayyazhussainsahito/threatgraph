from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_db, get_settings
from app.api.schemas import LoginRequest, UserOut
from app.core import audit
from app.core.config import Settings
from app.core.security import DUMMY_HASH, create_access_token, verify_password
from app.db.models import User

router = APIRouter(tags=["auth"])


@router.post("/auth/login", response_model=UserOut)
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    limiter = request.app.state.login_limiter
    email = body.email.lower()
    ip_key, acct_key = f"ip:{audit.client_ip(request)}", f"acct:{email}"

    if limiter.is_blocked(ip_key, acct_key):
        audit.record(db, action="auth.login_blocked", request=request, actor_email=email)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many failed attempts; try later")

    user = db.scalar(select(User).where(User.email == email))
    password_ok = verify_password(user.password_hash if user else DUMMY_HASH, body.password)
    if not (user and user.is_active and password_ok):
        limiter.record_failure(ip_key, acct_key)
        audit.record(db, action="auth.login_failed", request=request, actor_email=email)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid email or password")

    limiter.reset(acct_key)
    token = create_access_token(user.id, settings.secret_key, settings.access_token_minutes)
    response.set_cookie(
        settings.cookie_name,
        token,
        max_age=settings.access_token_minutes * 60,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    audit.record(db, action="auth.login", request=request, user=user)
    return user


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    user: User = Depends(get_current_user),
) -> None:
    response.delete_cookie(settings.cookie_name, path="/")
    audit.record(db, action="auth.logout", request=request, user=user)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user
