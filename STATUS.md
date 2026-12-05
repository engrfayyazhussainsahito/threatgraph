# STATUS

Last updated: 2026-12-05 (after v0.1.0: heavy-read rate limit)

## Implemented (verified)
Phase 1 (unchanged, see git history): auth (argon2, JWT httpOnly cookie, CSRF header, login limiter), RBAC,
audit log, data model with DB constraints, dashboard with live counts, Docker/CI files.

Phase 6 (Analytics):
- **Correlation rules** (`app/analytics/rules.py`, pure and deterministic): shared infrastructure, same file hash, pair seen
  together in several documents, several URLs or addresses on one host, same accepted ATT&CK technique. Each rule is
  versioned and documented (`GET /api/analytics/rules`): method, scoring formula, applies-to, and a "does not show" statement.
- **Transparent findings:** score as a list of factors (name, points, why), raw total, cap applied (all <= 0.60; techniques
  0.30), explanation, the documents and evidence rows it rests on with quotes, SIMULATED flag, and the excluded candidates
  (non-routable, empty-input hash) counted. No rule sets a verdict, names an actor or writes data (tested: counts and
  verdicts unchanged after requests).
- **Timeline with three separate dates** (`/api/analytics/timeline`): event date (read from the evidence text by a deterministic,
  unambiguous-forms-only date reader), publication date, collection date. The chosen date places the sighting; a sighting
  without it is left out and counted, never moved to another date. Month-only dates are labelled as months. Clock
  inconsistencies are flagged. Numeric ambiguous dates are not guessed and are counted. Filters: range, document,
  indicator, subtype, order, paging.
- **Frontend:** Analytics page with Correlations (rule catalog, filters, score breakdown, evidence quotes, cap notices,
  excluded counts) and Timeline (date-kind selector with an explanation of each, per-kind ranges, all three dates per row, notes).
- **No migration:** findings are derived on request (PLAN's `CorrelationFinding` table deliberately not built; see ASSUMPTIONS).
- **Checks run:** backend 1008 tests pass, ruff clean, `alembic check` clean; frontend 94 tests pass, typecheck and
  production build succeed; `npm audit` 0 vulnerabilities; `pip-audit` none for project dependencies.
- **Live check** (fresh database, real server, headless Chromium, three dated SIMULATED reports): three findings with factor
  tables; the same reports land on different dates per date kind (2 left out of the publication view, 0 of the collection view);
  a month-only date shown as "2026-03 (month only)"; a forward-looking "2030-01-01" flagged; no console errors.
- **Bug caught by live check:** a month-only date was displayed as if it were a precise day; fixed by adding `axis_precision`.
- **Process note:** a repo-wide `ruff format` touched 12 existing files by mistake; they were reverted before commit.

Phase 5 (AI Analyst):
- **Evidence-only RAG** (`app/ai`): retrieval over this database only (indicators/technique IDs in the question, then keyword
  match on stored evidence; 16 items max). No evidence means no answer and no model call.
- **Prompt isolation** (`prompt.py`): per-request random delimiters, control/bidi/zero-width/look-alike stripping, secret and URL
  credential redaction, length caps, separate evidence and question blocks.
- **Output validator** (`validate.py`, code not model): JSON required; images, links, HTML and unseen URLs removed; every
  sentence must cite a retrieved `[E#]`; unsupported indicators/technique IDs dropped; verdict and attribution wording only
  as a supported report claim. Removed sentences are returned and shown.
- **Modes and labels:** AI-generated / Retrieved evidence (no AI) / No answer. The AI never writes to the database.
- **Anthropic client** (`llm.py`) via the SSRF-safe fetcher (HTTPS, 443, 2 MB, no redirects, POST never replayed). Key from
  `TG_ANTHROPIC_API_KEY` only. Without a key the feature works in evidence-only mode.
- **API** `/api/ai/{status,ask,summarize/{id},history,queries/{id}}`: analyst/admin, 10 questions/min per user, audited
  (mode and counts only), history owner-or-admin. **Migration 0005** (applies, `alembic check` clean, downgrade/re-upgrade ok).
- **Frontend:** Analyst page (question, document scope, AI switch disabled with the reason when unconfigured, data-sent
  notice, labeled answers, citation buttons, removed-sentence panel, refusal state, history) and a Summary section on
  Document detail ("Summarize with AI" / "Show evidence only"). Answers render as plain text.
- **Prompt-injection suite** (`tests/test_ai_injection.py`, corpus of 9 hostile reports in `tests/ai_corpus.py`): hijacked-model
  scenarios (fake verdicts, APT29 attribution, invented citations/values, exfiltration markup, extra JSON instructions, forged
  titles and delimiters) end in refusal or stripped output with no data changed.
- **Security fix found by a new test:** `repr(Settings)` printed secret keys; secret fields are now excluded from repr.
- **Checks run:** backend 928 tests pass, ruff clean, `alembic check` clean; frontend 78 tests pass, typecheck and production
  build succeed; `npm audit` 0 vulnerabilities; `pip-audit` none for project dependencies.
- **Live check** (fresh database, real server, headless Chromium, with a *stand-in* model that is a test double, not Anthropic):
  AI-labeled answer with citations, evidence-only answer, no-evidence refusal, a hijacked model obeying a hostile report
  (verdict/attribution sentences discarded, indicator verdict still `example`), document summary, no console errors beyond
  the expected pre-login 401.

Phase 4 (Enrichment and ATT&CK):
- **ATT&CK import with version tracking** (`app/attack`): an admin supplies an official STIX bundle (UI upload or
  `python -m app.cli import-attack`). Tactics and techniques are stored; each import is one `attack_versions` row
  (release, spec version, file SHA-256, importer, time, and what changed). The same file twice is a no-op, an older release is
  refused unless allowed, and deprecated/revoked or dropped techniques are tracked. **Verified on the real official
  Enterprise ATT&CK v20.1 file:** 867 techniques (370 + 497 sub-techniques, 161 inactive), 15 tactics in matrix order,
  imported in 0.8 s through the API.
- **Technique suggestions** (deterministic, pure, `app/attack/suggest.py`): explicit IDs and technique names found in a
  document, each with a confidence, the method, the quoted text and exact offsets. Unknown or deprecated IDs are listed as
  ignored. Runs after ingestion (stage `map_attack`, only when a release is loaded) or on request.
- **Analyst decisions:** accept / reject / reopen with author, time and note, audited. Only accepted mappings create a
  `technique` node with evidence; rejecting withdraws it; later suggestion runs never overwrite a decision; deleting a
  document removes its mappings and orphaned technique nodes.
- **Pluggable enrichment** (`app/enrichment`): provider interface with registry, cache (per provider and value, 24 h default,
  stale flagged), per-provider rate limit, attribution, and a manual analyst-triggered lookup. Providers: offline
  `local-facts` and `virustotal` (needs `TG_VIRUSTOTAL_API_KEY`). External providers refuse SIMULATED, example and
  reserved/private/credential-bearing values. Results never change a verdict. Keys never appear in responses, the
  database, logs or the audit trail. The fetcher now forwards caller headers only over HTTPS and never to another host.
- **Migration 0004** (applies, `alembic check` clean, downgrade and re-upgrade succeed).
- **Frontend:** ATT&CK page (status and attribution, admin import, review queue, technique browser with detail, version
  history), ATT&CK section on Document detail (suggest, accept/reject), Enrichment panel on Indicator detail.
- **Dependency fix:** pypdf raised to `>=6.21.4` after `pip-audit` reported 25 advisories in 6.17.0.
- **Checks run:** backend 769 tests pass, ruff clean; frontend 63 tests pass, typecheck and production build succeed;
  `npm audit` 0 vulnerabilities; `pip-audit`: none for the project's dependencies after the pypdf upgrade (it still lists
  packages that are installed system-wide in this sandbox and are not project dependencies: pillow, soupsieve, setuptools,
  pdfkit, oauthlib, httplib2, opentelemetry-api).
- **Live check** (fresh database, real server, headless Chromium): admin imported the real v20.1 file through the UI; a
  report was uploaded and got suggestions with exact quotes; accept and reject worked; the accepted technique appeared as a
  graph node; technique search and detail worked; the Enrichment panel showed VirusTotal disabled with the reason (no key) and
  a local lookup returned labeled results; no console errors beyond the expected pre-login 401.

Phase 3 (Graph):
- **Evidence-carrying relationships**, derived deterministically after each ingestion (`app/graph`):
  `url_host` and `email_domain` (facts read from the text) and `co_occurs_with` (two indicators within 200 characters
  in one paragraph; a correlation signal). Each has evidence rows citing both ends at their exact offsets (plus page for
  PDFs), a confidence recomputed from that evidence, first/last seen from the documents, and a plain-language
  explanation that states what it does not prove. Pure planner with exact-output tests; list-like paragraphs and
  repeat passages are capped and the skips are logged.
- **Database rules:** unique edge per (source, target, relation); self-loops rejected; migration 0003 (applies,
  `alembic check` clean, downgrade and re-upgrade succeed). Deleting a document recomputes or removes the
  relationships that depended on it.
- **API** (`/api/graph/...`): nodes (filters, degree, sort, paging), neighbors (1-2 hops, relation/confidence/
  type/verdict filters, size cap with a truncation note), subgraph, relationship detail with evidence and the
  confidence rule, shared infrastructure, saved views (private, validated, limited), JSON/CSV export (formula-safe,
  audited, capped).
- **Shared infrastructure:** values seen in several documents, with what surrounds them in each, a transparent score
  (never above 0.6), a correlation-not-proof caveat on every result, and non-routable values excluded and counted.
- **Frontend Graph page** (Cytoscape.js, loaded on demand): search and "most connected" starts, double-click or button
  expansion, filters, node and relationship panels with evidence and highlighted matches, shared-infrastructure
  tab, saved views, export links, a legend, and table versions of the drawing. Indicator pages link to it.
- **Samples:** the SIMULATED reports now yield exactly 35 relationships (31 correlation, 2 e-mail, 2 URL), pinned in a
  regression test together with the two shared values (203.0.113.45 and 192.0.2.77).
- **Checks run:** backend 664 tests pass, ruff clean; frontend 47 tests pass, typecheck and production build
  succeed; `npm audit` 0 vulnerabilities; `pip-audit` no known vulnerabilities.
- **Live check** (fresh database, real server, samples loaded): login for admin and viewer, anonymous 401s,
  viewer read access, private views (admin list excludes them, admin can open by id), CSRF rejection, invalid inputs
  422, CSV header, audit entries for exports and view saves, deleting one document shrinking the graph from
  35 to 16 relationships. **Headless Chromium walkthrough with real mouse events on the canvas:** add nodes,
  select a node, select a relationship (evidence with two highlighted ends), expand, shared infrastructure,
  save a view and reload it with positions restored exactly, fetch all four exports (200).

Phase 2:
- **Extraction test corpus first:** 154 exact-match cases (`backend/tests/corpus/cases.py`) plus offset,
  fuzz and pathological-input performance tests.
- **Deterministic extractor** (`app/extraction`): IPv4, IPv6, domain, URL, e-mail, CVE, MD5/SHA-1/SHA-256.
  Handles defanging (`hxxp`, `[.]`, `(.)`, `[at]`, `[:]//`...) with exact offsets back to the original text.
  TLD validation against a bundled ICANN list. Every rejected candidate is kept with a reason
  (version-like, code-identifier, placeholder-hash, ...). Regexes are bounded: 1-2 MB pathological
  inputs finish in under 0.5 s.
- **Classification:** only `example` (RFC 5737/3849/2606) or `unknown`, plus descriptive tags. Never malicious.
- **Upload validation:** extension allowlist, content sniffing, streamed size cap, sanitized names,
  originals stored by SHA-256 (0600).
- **Text extraction:** HTML visible text only; PDFs parsed in a resource-limited subprocess with page numbers.
- **SSRF-safe URL fetch:** public addresses only (all resolved IPs checked), pinned-IP connection with TLS
  verification, revalidated redirects, port allowlist, byte and time caps (incl. slow-drip defense).
- **Pipeline:** background task, per-stage ingestion log, evidence rows (document, offsets, context,
  confidence, extractor version), dedup by SHA-256 and by indicator, safe failure messages.
- **API:** `/api/documents` (upload, URL, list, detail, admin delete with orphan cleanup and verdict reset),
  `/api/iocs` (filters, sort, paging, detail with evidence, verdict PATCH with the evidence rule),
  `/api/samples/load` (admin). Audit events for upload, rejection, URL fetch, delete, verdict, samples.
- **Verdict rule:** `malicious` needs a reason and cited evidence belonging to that indicator; author,
  time and citations are stored.
- **SIMULATED samples:** 3 synthetic reports (RFC 5737/2606 values, hashes of labeled strings), loader is
  idempotent; everything derived from them carries `simulated=true`. Regression test pins the exact indicators.
- **Frontend:** Documents (upload, URL, status polling, filters), Document detail (log, skipped candidates,
  text, admin delete), Indicators (search, filters, sort, paging), Indicator detail (evidence with highlighted
  match, verdict form with evidence citation).
- **Checks run (at the end of Phase 2; current figures are in the Phase 3 entry above):** backend 606 tests pass, ruff clean; frontend 19 tests pass, typecheck and production build
  succeed; `npm audit` 0 vulnerabilities; `pip-audit` no known vulnerabilities (default index; the OSV
  source was blocked in this sandbox). Alembic 0001 -> 0002 upgrade, `alembic check`, downgrade and
  re-upgrade all succeed, and a test confirms Phase 1 rows survive the upgrade.
- **Live check** on a fresh database with a running server: login for 3 roles, viewer/analyst/admin
  permissions, CSRF rejection, disguised-exe rejection (415), SSRF refusal of the cloud-metadata address,
  sample load and idempotent reload, shared-indicator evidence from two documents, malicious-without-evidence
  rejected (422), audit entries, SPA routes served. Also walked through Documents, Indicators and
  Indicator detail in headless Chromium with no console errors beyond the expected pre-login 401.

Phase 7 (Reports and Education):
- **Reports** (`app/reports`, `app/api/reports.py`, migration 0006): four sections kept by provenance (observed facts, external data,
  AI assessments, analyst conclusions). Conclusions must cite evidence from the report's documents. Drafts are rebuilt per read;
  finalize freezes a snapshot; Markdown and JSON export; audit events for create, conclusion add/delete, finalize, export, delete.
- **Learning Center** (`app/education`, `app/api/learn.py`): 12 lessons, a glossary, Labs 01-12 with SIMULATED synthetic documents
  and machine-checked expected results. Progress is derived from real app state; nothing is stored. A test loads every lab and asserts
  each expectation, and drives every action check through the real endpoints.
- **Frontend:** Reports list/create, Report detail (four labelled sections, conclusion editor with evidence picker, finalize, export),
  Learn (labs, lessons, glossary), Lesson, Lab (load, steps, live progress).
- **Checks run:** backend 1072 tests pass (64 new), ruff clean, `alembic upgrade`/`check`/`downgrade 0005`/`upgrade` clean;
  frontend 107 tests pass (13 new), typecheck and production build succeed; `npm audit` 0 vulnerabilities; `pip-audit` clean
  (the two local packages are not on PyPI). Live check in headless Chromium on a fresh database: loaded Lab 04 and Lab 12 in the UI,
  created a report, added a cited conclusion, finalized it, saw Lab 12 go from 0 to 3 of 3, downloaded the Markdown export; the only
  console errors were the expected pre-login 401s.

Phase 8 (Release, v0.1.0):
- **Security review:** every API operation (65) is walked by `tests/test_security_review.py`: anonymous callers get 401 on all but health and
  login, every state-changing call needs the CSRF header, viewers cannot write except their session and own saved views, analysts cannot reach
  admin routes. Also checked: security headers and CSP, cookie flags, production start-up checks, secret leakage in `repr`, no stack traces.
  Scans of tracked files found no secrets (only fake test keys) and no `eval`/`exec`/`shell=True`/`pickle`/`innerHTML`. No route defects were found.
  One change: a start-up warning when production runs with `TG_COOKIE_SECURE=false`.
- **Dependency audit:** `pip-audit` and `npm audit` report nothing; 30 backend and 8 frontend runtime packages, all permissive licences (MIT, BSD, ISC,
  Apache-2.0, PSF, Unlicense, MIT-0).
- **Performance check** (1,200 synthetic documents, 66k evidence rows; medians): document list 9 ms, graph neighbours/subgraph under 10 ms, node list
  50 ms, indicator list 110 ms, shared infrastructure 125 ms, AI extractive question 185 ms, timeline 0.2-0.3 s, graph export 0.3 s, correlations 0.64 s,
  report 0.7 s; ingestion about 80 ms per document. Fixed: timeline 1.25 s to 0.2 s (columns instead of entities, cached date scan) and the correlation
  snapshot 0.87 s to 0.43 s (columns instead of entities). `tests/test_performance_guards.py` counts SQL statements so N+1 patterns cannot return.
- **Docs:** SECURITY.md, CONTRIBUTING.md, README, ASSUMPTIONS updated. Tag `v0.1.0`.
- **Checks run (final):** backend 1090 tests pass (18 new: 12 security review, 6 performance guards), ruff clean, `alembic upgrade`/`check`/`downgrade base`/`upgrade` clean; frontend 107 tests pass, typecheck and production build succeed; `npm audit` 0 vulnerabilities; `pip-audit` finds nothing (the two local packages are not on PyPI).

## Partial
- **The AI analyst has never been run against the real Anthropic API** (no key in this environment); only a local TLS
  stand-in and scripted models were used. The injection suite tests the surrounding code, not a real model's behavior.
- Docker/compose, CI workflow and Dependabot config are still NOT run (no Docker daemon, no Actions). Only Python 3.13 was used; CI lists 3.11 to 3.13.
- Frontend checked with jsdom tests, production builds and headless Chromium walkthroughs run by hand; there is no
  automated Playwright suite yet, so the real-canvas behaviour is not covered by CI.
- PostgreSQL is configured but untested.
- URL ingestion was tested against local servers and by refusal of private addresses; it was not exercised against
  the public internet (the sandbox network allowlist blocks it).
- `docs/SPEC.md` was never provided; PLAN.md comes from the master prompt.

## After v0.1.0: heavy-read rate limit
- `GET /analytics/correlations`, `/analytics/timeline`, `/reports/{id}`, `/reports/{id}/export` and `/learn/labs/{n}/check`
  share one per-user in-memory budget (`TG_HEAVY_READ_RATE_LIMIT`, default 60 per `TG_HEAVY_READ_RATE_WINDOW_SECONDS`, 60);
  over the limit returns 429. Cheap reads (lists, rules, lessons) are not limited. Tests: tests/test_heavy_read_limit.py.
- Still per process, per user: not a protection against many accounts.

## Pending
- Independent security audit and penetration test (only the internal review in SECURITY.md has been done)
- The CI matrix (Python 3.11 and 3.12) and a real remote run of CI
- A reprocess endpoint (re-run extraction and relationship derivation on a stored document)
- Analyst-created, accepted or rejected relationships; semantic relationships (technique nodes now exist but have no
  relationships yet)
- ATT&CK: groups and software are not imported; no matrix view; suggestions match names and IDs only
- An allow-list of very common public infrastructure (resolvers, CDNs) for shared-infrastructure findings
- Dismiss/acknowledge state for correlation findings; the shipped samples still have no dates in their text (Labs 06 and 07 do)
- Playwright end-to-end tests; shared (multi-worker) rate limiter; server-side session revocation

## Known risks and limits
- Reports and labs: see "Known Phase 7 limits" in docs/ASSUMPTIONS.md. In short: Lab 08 was only exercised with a test ATT&CK bundle; finalized
  reports keep quoted text after a document is deleted; there is no unfinalize; report building recomputes correlations (about 0.7 s at 66k evidence rows). A report quotes untrusted text; the UI and Markdown export neutralise it, but the JSON export is raw data.
- Analytics: scores are fixed heuristics for ranking, not probabilities. A shared address or hash can be shared hosting, a
  CDN, copying between reports, or coincidence; there is no allow-list of common infrastructure. Event dates are read from
  nearby text and may not be when the activity happened; numeric ambiguous dates are not read. Findings are recomputed per
  request (about 0.64 s at 66k evidence rows, roughly linear; PostgreSQL and concurrent users were not measured).
- AI analyst: the validator is a backstop. It cannot catch a cited but wrong statement, so answers must be checked against
  the cited quotes. Retrieval is evidence-only: prose without an indicator or keyword hit in stored evidence is not found.
  Using the model sends evidence text and the question to Anthropic. The AI limiter is per process.
- ATT&CK suggestions cannot tell "used T1486" from "did not use T1486"; they are suggestions with the quoted text, and every
  one needs an analyst decision. Single-word technique names are weak matches (0.30) and short names are never matched.
- VirusTotal support was written from the provider's public documentation and tested with a fake transport only; it has
  not been exercised against the live service (no key here). The 4 per minute default is the documented free quota and
  may not match your plan. Using any external provider sends the value to that provider.
- The enrichment rate limiter is per process, like the other limiters.
- The ATT&CK importer holds the whole bundle in memory (about 55 MB for Enterprise).
- Graph: proximity links inside an indicator list (up to 12 distinct values per paragraph) are numerous and weak
  (about 0.2); filter them with "Min confidence". Co-occurrence is not evidence of a real relationship.
- Graph: the layout is not deterministic and can move existing nodes when more are added; a screenshot of the same
  data may differ. Server-side graph queries were timed on 27k nodes (all under 0.4 s); the browser canvas with hundreds of nodes was not performance-tested; the UI caps at 300 nodes.
- Graph: shared-infrastructure results can include benign shared services; there is no allow-list yet.
- No OCR: scanned PDFs produce a warning and no indicators.
- HTML: only visible text is read, so a URL that appears solely as a link target (`href`) is missed; CSS-hidden
  text is not stripped.
- Not handled: underscore labels (`_dmarc.x`), percent-encoded nested URLs, homoglyph lookalikes beyond punycode tags.
- Ambiguity: a bare `1.2.3.4` without version context is treated as an IPv4; a 32-hex string without dashes
  looks like MD5; TLD list is a snapshot (2025-12-28) and will age.
- Confidence is "is this an indicator of that type", not maliciousness. `example` verdicts are set by
  the system from reserved ranges; any other verdict is a human judgment.
- Background processing runs in the web process; a restart mid-ingestion can leave a document in
  `processing`.
- Logout does not revoke a token before it expires. Rate limiters are per process.
- No password reset or change flow; an admin creates accounts.
