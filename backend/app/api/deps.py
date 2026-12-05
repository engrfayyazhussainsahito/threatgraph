from __future__ import annotations

from collections.abc import Callable, Iterator

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core import audit
from app.core.config import Settings
from app.core.security import decode_access_token
from app.db.models import Role, User

CSRF_HEADER = "x-tg-csrf"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def csrf_protect(request: Request) -> None:
    """State-changing requests must carry a custom header.

    Browsers cannot add custom headers to cross-site form posts, and cross-origin fetches
    carrying one trigger a CORS preflight (which this app never approves). Combined with the
    SameSite=Lax session cookie this blocks CSRF.
    """
    if request.method in UNSAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "missing CSRF header")


def get_current_user(
    request: Request, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)
) -> User:
    token = request.cookies.get(settings.cookie_name)
    user_id = decode_access_token(token, settings.secret_key) if token else None
    user = db.get(User, user_id) if user_id is not None else None
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated")
    return user


def require_roles(*roles: Role) -> Callable[..., User]:
    allowed = {r.value for r in roles}

    def dependency(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> User:
        if user.role not in allowed:
            audit.record(
                db,
                action="authz.denied",
                request=request,
                user=user,
                target=f"{request.method} {request.url.path}",
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
        return user

    return dependency


def heavy_read(request: Request, user: User = Depends(get_current_user)) -> User:
    """Throttle read endpoints that recompute over the whole database (correlations, timeline,
    reports, lab checks). Per user, in memory, per process, like the other limiters."""
    if not request.app.state.heavy_read_limiter.allow(f"user:{user.id}"):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "too many analysis requests; wait a minute and try again"
        )
    return user
