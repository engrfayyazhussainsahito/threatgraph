"""Application settings. All secrets come from environment variables (prefix TG_)."""

from __future__ import annotations

import logging
import secrets

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger("threatgraph")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TG_", env_file=".env", extra="ignore")

    env: str = "development"  # "production" makes a missing secret key fatal
    secret_key: str | None = Field(default=None, repr=False)  # never shown in repr/logs
    database_url: str = "sqlite:///./data/threatgraph.db"

    cookie_name: str = "tg_session"
    cookie_secure: bool = False  # set true when served over HTTPS
    access_token_minutes: int = 60

    login_rate_limit: int = 5  # failed attempts allowed per window, per IP and per account
    login_rate_window_seconds: int = 60

    min_password_length: int = 12
    frontend_dist: str | None = None  # path to built frontend; served by the backend if set

    # --- ingestion (all inputs are untrusted; see docs/PLAN.md section 6)
    data_dir: str = "./data"  # original uploads are stored here, outside any web root, by sha256
    max_upload_bytes: int = 10 * 1024 * 1024
    max_text_chars: int = 5_000_000
    pdf_max_pages: int = 300
    pdf_timeout_seconds: int = 60
    max_evidence_per_node_per_document: int = 25
    evidence_context_chars: int = 120
    fetch_allowed_ports: str = "80,443,8080,8443"  # comma separated; URL ingestion only
    fetch_timeout_seconds: int = 20
    fetch_max_redirects: int = 5
    ingest_rate_limit: int = 30  # uploads + URL fetches per user per window
    ingest_rate_window_seconds: int = 60
    heavy_read_rate_limit: int = 60  # correlations, timeline, reports, lab checks per user per window
    heavy_read_rate_window_seconds: int = 60

    # --- ATT&CK import
    attack_max_bytes: int = 120 * 1024 * 1024  # the official enterprise bundle is roughly 55 MB

    # --- enrichment (optional; every provider is off unless configured, results are cached)
    virustotal_api_key: str | None = Field(
        default=None, repr=False
    )  # TG_VIRUSTOTAL_API_KEY; never commit a key
    virustotal_per_minute: int = 4  # the public API's free quota
    enrichment_ttl_hours: int = 24
    enrichment_timeout_seconds: int = 15

    # --- AI analyst (optional; without a key it answers from retrieved evidence only)
    anthropic_api_key: str | None = Field(
        default=None, repr=False
    )  # TG_ANTHROPIC_API_KEY; never commit a key
    ai_model: str = "claude-sonnet-5-5"
    ai_max_output_tokens: int = 900
    ai_timeout_seconds: int = 60
    ai_rate_limit: int = 10  # questions per user per window
    ai_rate_window_seconds: int = 60

    @property
    def fetch_ports(self) -> frozenset[int]:
        return frozenset(int(p) for p in self.fetch_allowed_ports.split(",") if p.strip())

    @model_validator(mode="after")
    def _resolve_secret(self) -> Settings:
        if not self.secret_key:
            if self.env == "production":
                raise ValueError("TG_SECRET_KEY must be set when TG_ENV=production")
            # Ephemeral key: sessions are invalidated on every restart. Dev only.
            self.secret_key = secrets.token_urlsafe(48)
            log.warning("TG_SECRET_KEY not set; using an ephemeral key (sessions reset on restart)")
        elif len(self.secret_key) < 32 and self.env == "production":
            raise ValueError("TG_SECRET_KEY must be at least 32 characters in production")
        if self.env == "production" and not self.cookie_secure:
            log.warning(
                "TG_COOKIE_SECURE is false in production: the session cookie can also travel over HTTP. "
                "Set TG_COOKIE_SECURE=true when serving over HTTPS."
            )
        return self
