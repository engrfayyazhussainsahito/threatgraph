# ThreatGraph AI

Open-source, AI-assisted Cyber Threat Intelligence platform: IOC extraction, MITRE ATT&CK
mapping, enrichment, and an evidence-grounded threat knowledge graph.

**Status: version 0.1.0 (all 8 phases built).** See [STATUS.md](STATUS.md) for what is built and what
is not, and [docs/PLAN.md](docs/PLAN.md) for the architecture.
This is a first release. It is not production-ready; see the known limits in STATUS.md and SECURITY.md.

## What works today

- Sign-in with argon2-hashed passwords, httpOnly session cookie, login rate limiting
- Roles: `admin`, `analyst`, `viewer` (admin-only user management and audit log)
- Audit log for sign-ins, denials and user changes
- Dashboard whose numbers are live database counts (all zero on a fresh install)
- Evidence-backed data model (documents, nodes, edges, evidence) and Alembic migrations,
  including the rule that a `malicious` verdict needs a written reason and cited evidence
- **Ingestion (Phase 2):** upload a report (txt, md, csv, log, json, html, pdf) or fetch a URL
  (SSRF-protected). A deterministic extractor finds IPv4/IPv6, domains, URLs, e-mails, CVE IDs and
  MD5/SHA-1/SHA-256 hashes, including defanged forms (`hxxp://evil[.]example`). Every occurrence is stored as
  evidence with its document, exact character offsets, context and confidence. Candidates that were
  rejected are listed with the reason. Duplicate files are detected by SHA-256. Each document has an
  ingestion log.
- Documents and Indicators pages: list, filter, detail with evidence, analyst verdict form, admin delete
- **Graph (Phase 3):** every relationship is derived deterministically and carries evidence (document, exact
  offsets of both ends, context), a confidence, first/last seen and a plain-language explanation. Two kinds: facts read
  from the text (a URL contains a host, an e-mail uses a domain) and weak correlation (two indicators close together).
  Interactive Cytoscape.js graph with neighbor expansion, filters, a shared-infrastructure view (values that appear in
  several reports, always labeled a correlation signal), saved views, JSON/CSV export, and table equivalents of the drawing
- **ATT&CK (Phase 4):** an admin imports an official ATT&CK STIX bundle (UI upload or
  `python -m app.cli import-attack`); every import is kept as a version with what changed. Technique IDs and names
  written in a report become *suggestions* with a confidence and the quoted text; an analyst accepts or rejects each
  one, and only accepted mappings reach the graph as `technique` nodes. Nothing is downloaded automatically.
- **Enrichment (Phase 4):** pluggable providers, cached, rate-limited and attributed. Built in: an offline
  "local facts" provider and VirusTotal (only when `TG_VIRUSTOTAL_API_KEY` is set). Lookups are manual, results are
  labeled external data with source and time, never change a verdict, and SIMULATED, reserved, private or
  credential-bearing values are never sent to a third party.
- **Reports (Phase 7):** an analyst picks documents and gets a report with four sections that never mix: *observed
  facts* (quoted document text with positions, extractor classifications, and clearly heuristic correlation signals),
  *external data* (cached provider answers with provider and time), *AI assessments* (only validated assistant answers,
  labelled with the model) and *analyst conclusions* (verdicts, accepted ATT&CK mappings and free conclusions, each
  citing evidence from the report's own documents). A draft is rebuilt on every view; finalizing freezes all four
  sections. Export is Markdown or JSON, with imported text neutralised.
- **Learning Center (Phase 7):** 12 short lessons, a glossary and Labs 01-12. Lab data is SIMULATED (reserved ranges
  only). Each lab lists expected results that are checked against the real application: automatic checks read what the
  pipeline produced, action checks wait for something you do (set a verdict, accept a technique, finalize a report).
  Progress is never stored; it is read from the app state for the signed-in user. Lab 08 needs an ATT&CK import.
- **Analytics (Phase 6):** five correlation rules (shared infrastructure, same file hash, pairs seen together in
  several reports, several URLs or addresses on one host, same accepted ATT&CK technique). Each finding shows its score
  as a table of factors, the cap that applied, the evidence it rests on, and a "does not show" line. Scores never exceed
  0.60 and no rule names an actor or sets a verdict. The timeline places indicator sightings on one chosen date: the
  **event date** (written in the report text), the **publication date** (entered when the document was added) or the
  **collection date** (when it was stored). The three are never substituted for each other; a sighting without the
  chosen date is left out and counted. Month-only dates are shown as months, and clock inconsistencies are flagged.
- **AI analyst (Phase 5):** ask questions answered only from evidence stored in this application (retrieval over the
  database, nothing from the model's own knowledge). Every sentence of an answer must cite evidence items (`[E12]`);
  a validator in code removes anything uncited, invented, or that states a verdict or attributes activity without
  support. With no evidence there is no answer and no model call. Answers are labeled *AI-generated*, *Retrieved evidence
  (no AI)* or *No answer*. The AI never writes to the database. Optional: set `TG_ANTHROPIC_API_KEY`; without it the page
  returns the matching evidence quoted as is. A prompt-injection test suite with hostile report content is part of CI.
- Documentation-range values (RFC 5737, RFC 3849, RFC 2606) are labeled `example`; nothing is ever
  labeled `malicious` automatically
- Synthetic SIMULATED sample reports: `python -m app.cli load-samples` or the admin button on Documents

## Quick start (local development)

Requires Python 3.11+ and Node 20+.

```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head                       # creates ./data/threatgraph.db
python -m app.cli create-user you@example.com --role admin   # prompts for a 12+ char password
uvicorn app.main:create_app --factory --reload --port 8000

# Optional: load the three SIMULATED sample reports (idempotent)
python -m app.cli load-samples

# Frontend (second terminal)
cd frontend
npm install
npm run dev                                # http://localhost:5173, proxies /api to :8000
```

Open http://localhost:5173 and sign in with the account you created. API docs:
http://localhost:8000/api/docs.

## Docker

```bash
cp .env.example .env        # set TG_SECRET_KEY to a random string of 32+ characters
docker compose up --build   # http://localhost:8000 (SQLite, data in a named volume)
docker compose exec app python -m app.cli create-user you@example.com --role admin
```

PostgreSQL: set `TG_DATABASE_URL=postgresql+psycopg://threatgraph:threatgraph@db:5432/threatgraph`
in `.env` and run `docker compose --profile postgres up --build`.

> The Docker files have not been built or run yet (no Docker daemon was available when they
> were written). Treat them as untested until you have run the commands above once.

If you serve over HTTPS, set `TG_COOKIE_SECURE=true`.

## Tests and checks

```bash
cd backend  && pytest && ruff check .
cd frontend && npm run typecheck && npm test && npm run build
```

## Configuration

All settings are environment variables prefixed `TG_` (see `.env.example`). Secrets are never
read from files in the repo.

| Variable | Default | Notes |
|---|---|---|
| `TG_SECRET_KEY` | random per start (dev only) | Required, 32+ chars, when `TG_ENV=production` |
| `TG_DATABASE_URL` | `sqlite:///./data/threatgraph.db` | PostgreSQL via `postgresql+psycopg://...` |
| `TG_COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `TG_ACCESS_TOKEN_MINUTES` | `60` | Session lifetime |
| `TG_LOGIN_RATE_LIMIT` / `TG_LOGIN_RATE_WINDOW_SECONDS` | `5` / `60` | Failed attempts per IP and per account |
| `TG_DATA_DIR` | `./data` | Original uploads are stored here by SHA-256 (mode 0600), outside any web root |
| `TG_MAX_UPLOAD_BYTES` | `10485760` | Upload and URL-fetch size cap |
| `TG_MAX_TEXT_CHARS` | `5000000` | Cap on extracted text per document |
| `TG_PDF_MAX_PAGES` / `TG_PDF_TIMEOUT_SECONDS` | `300` / `60` | PDF parsing limits (separate sandboxed process) |
| `TG_FETCH_ALLOWED_PORTS` | `80,443,8080,8443` | Ports URL ingestion may connect to |
| `TG_FETCH_TIMEOUT_SECONDS` / `TG_FETCH_MAX_REDIRECTS` | `20` / `5` | URL fetch limits |
| `TG_INGEST_RATE_LIMIT` / `TG_INGEST_RATE_WINDOW_SECONDS` | `30` / `60` | Uploads plus URL fetches per user |
| `TG_HEAVY_READ_RATE_LIMIT` / `TG_HEAVY_READ_RATE_WINDOW_SECONDS` | `60` / `60` | Correlations, timeline, report read/export and lab checks per user |
| `TG_MAX_EVIDENCE_PER_NODE_PER_DOCUMENT` | `25` | Further repeats are counted, not stored |
| `TG_ANTHROPIC_API_KEY` | unset | Enables the AI model. Evidence text and the question are sent to Anthropic when used |
| `TG_AI_MODEL` | `claude-sonnet-5-5` | Model identifier sent to the provider |
| `TG_AI_RATE_LIMIT` / `TG_AI_RATE_WINDOW_SECONDS` | `10` / `60` | AI questions per user (per process) |
| `TG_AI_MAX_OUTPUT_TOKENS` / `TG_AI_TIMEOUT_SECONDS` | `900` / `60` | Model call limits |

## Security notes

- State-changing API calls require an `X-TG-CSRF: 1` header (the bundled UI sends it).
- Logout clears the cookie; tokens are stateless and remain valid until they expire.
- The login limiter is in-memory and per process.
- Imported files and URLs are untrusted: extension allowlist plus content sniffing, streamed size limit,
  PDFs parsed in a resource-limited subprocess, HTML reduced to visible text, and extracted text is only
  ever rendered as plain text.
- URL ingestion resolves DNS once per hop and refuses the request unless every address is public
  (blocks loopback, private, link-local/cloud-metadata, NAT64/6to4/Teredo), connects to the pinned
  address with TLS hostname verification, revalidates every redirect, and caps bytes and time.
- Graph exports neutralise spreadsheet formulas, are audited, and are size-capped; saved views are private to their owner.
- AI analyst: report text is untrusted. It reaches the model only inside per-request random delimiters with control,
  bidi and look-alike characters stripped, secrets redacted and lengths capped; the reply must be JSON and is validated
  in code (citations, unsupported values, verdict and attribution wording, links and images removed). The answer is
  rendered as plain text. The validator is a backstop, not a guarantee against a steered model: read the citations.
- Secrets (`TG_SECRET_KEY`, provider keys) are excluded from `repr()` of the settings object.
- Responses carry a strict Content-Security-Policy and `nosniff`/frame-denial headers.
- Every route's authentication, CSRF and role checks are asserted by `backend/tests/test_security_review.py`.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) for the project rules and how to add rules, labs and providers, and
[SECURITY.md](SECURITY.md) for how to report a vulnerability and the known limitations to read before deploying.

## License

Apache-2.0. See [LICENSE](LICENSE).
