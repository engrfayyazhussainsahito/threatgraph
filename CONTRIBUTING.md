# Contributing to ThreatGraph AI

Thanks for helping. This project is a defensive threat-intelligence tool; the rules below exist so
that what it shows can be trusted. Please read them before opening a pull request.

## Ground rules (these are not negotiable)

1. **Deterministic first.** IOC extraction, validation, defanging, deduplication and the graph are plain,
   tested code. AI may assist (answers, summaries) but never decides what is stored.
2. **Provenance on everything.** Every indicator, entity and relationship carries its source document,
   location, evidence text, confidence and timestamp. No evidence, no record.
3. **Verdicts:** `malicious | suspicious | benign | example | unknown`. Never assign `malicious` or name an
   actor without cited evidence. Shared infrastructure is a correlation signal, not proof of a common operator.
4. **Imported text is untrusted:** validate uploads, block SSRF, render as plain text, isolate it in prompts.
5. **No invented data.** No hardcoded statistics, no fabricated intelligence or API responses. Synthetic data
   is labelled SIMULATED and uses reserved ranges only (RFC 5737 addresses, RFC 2606 names).
6. **Secrets only from environment variables.** Never commit keys, tokens or real indicators from private
   incidents.
7. **Defensive use only.** Do not add code that executes samples, scans third-party systems or helps attack
   anyone. Pull requests that do will be closed.
8. **Honest status.** Update `STATUS.md` when you change what works. Never call the project
   "production-ready".

## Set-up

```bash
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
python -m app.cli create-user you@example.com --role admin    # password from TG_NEW_USER_PASSWORD or a prompt
uvicorn app.main:create_app --factory --reload --port 8000

cd frontend && npm ci && npm run dev                          # proxies /api to :8000
```

Checks to run before every pull request:

```bash
cd backend  && ruff check . && pytest && alembic upgrade head && alembic check
cd frontend && npm run typecheck && npm test && npm run build
```

The backend suite takes about 2.5 minutes. `pip-audit` and `npm audit` should report nothing new.

## Where things live

| Area | Code | Tests |
|---|---|---|
| Extraction, defanging, validators | `backend/app/extraction` | `tests/corpus/cases.py`, `test_extractor_corpus.py` |
| Ingestion, uploads, SSRF-safe fetch | `backend/app/ingestion` | `test_ingestion_api.py`, `test_fetch*.py`, `test_upload_and_text.py` |
| Graph | `backend/app/graph` | `test_graph_*.py` |
| Enrichment, ATT&CK | `backend/app/enrichment`, `backend/app/attack` | `test_enrichment.py`, `test_attack_*.py` |
| AI analyst | `backend/app/ai` | `test_ai_*.py` (including the injection suite) |
| Correlation, timeline | `backend/app/analytics` | `test_analytics_*.py`, `test_performance_guards.py` |
| Reports | `backend/app/reports` | `test_reports_api.py` |
| Learning Center and labs | `backend/app/education` | `test_education_labs.py` |
| Route-level security | `backend/app/api/deps.py` | `test_security_review.py` |

## How to contribute common things

- **A false positive or miss in extraction:** add a case to `backend/tests/corpus/cases.py` first (it must fail),
  then fix the extractor. Cases are exact-match, so say precisely what should and should not be extracted.
- **A new correlation rule:** add a pure function and a versioned `Rule` entry in `app/analytics/rules.py`.
  It needs named score factors, a cap no higher than the global cap, an explanation, and a `does_not_show`
  statement. It must not set a verdict or name an actor. Add tests for the factors and the caps.
- **A new enrichment provider:** implement the provider interface, make it optional, cached and rate limited,
  attribute results with source and time, and make it refuse SIMULATED, reserved or private values. Test with a
  fake transport; never call a real service in tests.
- **A new lab or lesson:** edit `app/education/labs.py` / `content.py`. Run the lab on the real app and write the
  expected result from what it actually did; `tests/test_education_labs.py` asserts every expectation. Lab data must
  be synthetic, SIMULATED and from reserved ranges (a test enforces this).
- **A schema change:** change `app/db/models.py`, then `alembic revision --autogenerate -m "..."`, read the
  generated file, and make sure `alembic upgrade head`, `alembic check` and a downgrade all work. Never edit an
  applied migration.
- **A new API route:** it needs authentication, the CSRF header on state changes and a role check. Add it to the
  expected route count in `tests/test_security_review.py` on purpose and write its own permission tests.

## Style

- Python 3.11+, `ruff` (line length 110) for lint. Use `ruff format` only on files you create or already own;
  do not reformat unrelated files.
- Type hints on public functions. Pydantic models for request and response bodies.
- TypeScript strict mode; render untrusted text as React text, never as HTML.
- Tests assert exact expected values, not that "something happened". A test that cannot fail is not a test.
- Keep pull requests focused. Explain what a reviewer should check and what you did not test.

## Commits and pull requests

Use short imperative subjects ("Add X", "Fix Y"). Describe what changed and why in the body. If an AI assistant
wrote part of the change, say so in the pull request description. Be ready to explain any code you submit.

## Reporting security issues

Do not open a public issue; see [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0.
