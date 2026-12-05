from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from app import __version__
from app.ai.service import AnalystService
from app.api import (
    ai,
    analytics,
    attack,
    auth,
    documents,
    enrichment,
    graph,
    iocs,
    learn,
    reports,
    samples,
    system,
    users,
)
from app.api.deps import csrf_protect
from app.core.config import Settings
from app.core.ratelimit import FailureLimiter, HitLimiter
from app.db.session import make_engine, make_session_factory
from app.enrichment.service import EnrichmentService
from app.ingestion.pipeline import default_fetcher

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
    "form-action 'self'"
)


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if not request.url.path.startswith("/api/docs"):  # Swagger UI needs its own assets
            response.headers.setdefault("Content-Security-Policy", CSP)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI(
        title="ThreatGraph AI",
        version=__version__,
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        redoc_url=None,
        dependencies=[Depends(csrf_protect)],
    )
    engine = make_engine(settings.database_url)
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine)
    app.state.login_limiter = FailureLimiter(settings.login_rate_limit, settings.login_rate_window_seconds)
    app.state.ingest_limiter = HitLimiter(settings.ingest_rate_limit, settings.ingest_rate_window_seconds)
    app.state.heavy_read_limiter = HitLimiter(
        settings.heavy_read_rate_limit, settings.heavy_read_rate_window_seconds
    )
    # Tests replace this to point URL ingestion at a local server; production uses the SSRF-safe default.
    app.state.fetcher_factory = lambda: default_fetcher(settings)
    # Enrichment providers; tests inject a fake transport through `fetcher_factory` here.
    app.state.enrichment = EnrichmentService(settings)
    # AI analyst: evidence only unless TG_ANTHROPIC_API_KEY is set. Tests inject a fake model.
    app.state.analyst = AnalystService(settings)

    app.add_middleware(SecurityHeaders)
    routers = (
        auth.router,
        users.router,
        documents.router,
        graph.router,
        iocs.router,
        attack.router,
        enrichment.router,
        ai.router,
        analytics.router,
        reports.router,
        learn.router,
        samples.router,
        system.router,
    )
    for router in routers:
        app.include_router(router, prefix="/api")

    dist = Path(settings.frontend_dist) if settings.frontend_dist else None
    if dist and (dist / "index.html").is_file():
        index = dist / "index.html"
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(404, "not found")
            candidate = (dist / full_path).resolve()
            if full_path and candidate.is_file() and dist.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(index)

    return app
