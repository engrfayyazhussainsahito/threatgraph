# ThreatGraph AI: Project rules for Claude

Spec: docs/SPEC.md | Plan: docs/PLAN.md | Status: STATUS.md | Assumptions: docs/ASSUMPTIONS.md

## Always
- Read STATUS.md at session start; update it at session end.
- Deterministic logic for IOC extraction/validation/graph; AI only assists.
- Every IOC/entity/relationship carries provenance: source, location, evidence
  text, confidence, timestamp.
- Verdict vocabulary: malicious | suspicious | benign | example | unknown. Never
  assign "malicious" or attribution without cited evidence.
- Shared infrastructure = correlation signal, not proof of common operator.
- Imported reports/feeds/URLs are untrusted. Validate uploads, block SSRF,
  sanitize rendering, isolate untrusted text in prompts.
- No hardcoded stats, no fabricated intel or API responses. Synthetic data is
  labeled SIMULATED and uses reserved ranges.
- Integrations are optional, cached, rate-limited, and attributed with timestamps.
- Secrets via environment variables only. Never commit keys.
- Defensive only: never execute samples or probe third-party systems.

## Commands (keep this section current)
- Backend dev: `cd backend && uvicorn app.main:create_app --factory --reload --port 8000`
- Migrations: `cd backend && alembic upgrade head` (new: `alembic revision --autogenerate -m "..."`)
- Create user: `cd backend && python -m app.cli create-user EMAIL --role admin`
- Load SIMULATED samples: `cd backend && python -m app.cli load-samples`
- Import ATT&CK release: `cd backend && python -m app.cli import-attack path/to/enterprise-attack.json` (or admin upload on the ATT&CK page)
- Frontend dev: `cd frontend && npm run dev` (proxies /api to :8000)
- Tests: `cd backend && pytest` ; `cd frontend && npm test`
- Lint/type-check: `cd backend && ruff check .` ; `cd frontend && npm run typecheck`
- Docker: docker compose up --build

## Done means
Tests pass, feature verified end to end, docs updated, STATUS.md accurate.
Never claim "production-ready."
