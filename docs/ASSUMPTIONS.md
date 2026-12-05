# ThreatGraph AI: Assumptions

Engineering defaults chosen without asking. Change any of these by editing this
file and noting the reason.

## Missing input
- `docs/SPEC.md` was not present when Step 0 ran. Scope and the phase list come
  from the master prompt only. Reconcile PLAN.md with SPEC.md section 12 when it
  is added.

## Technical defaults
- Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2.x, Alembic.
- SQLite by default; PostgreSQL via config and docker-compose.
- Graph modeled relationally (nodes, edges, evidence). No Neo4j, Redis, or Celery
  until a concrete need is shown in PLAN.md.
- Ingestion via FastAPI background tasks.
- React, TypeScript, Vite, Tailwind, Cytoscape.js; dark mode default.
- AI: provider-agnostic interface, Ollama default, external providers only with
  explicit consent; sentence-transformers as an optional extra.
- Apache-2.0 license, GitHub Actions CI, Docker and docker-compose.

## Choices made in this plan
- Roles: admin, analyst, viewer.
- Password hashing: argon2.
- Confidence is a float from 0.0 to 1.0.
- A `malicious` verdict requires at least one linked evidence row.
- Sessions: JWT in an httpOnly cookie, to be confirmed in Phase 1.
- Testing: pytest for backend; Vitest for frontend units; Playwright for end-to-end.
- Linting: ruff and mypy for backend; eslint and tsc for frontend.

## Added in Phase 1
- API is served under `/api`. Auth endpoints: `POST /api/auth/login`, `POST /api/auth/logout`,
  `GET /api/me` (PLAN.md lists them without the prefix).
- Session: stateless JWT (HS256) in an httpOnly, SameSite=Lax cookie. Logout clears the cookie
  but does not revoke the token; revocation needs server-side state and is deferred.
- CSRF: every POST/PUT/PATCH/DELETE must send `X-TG-CSRF: 1`. Cross-site pages cannot add a
  custom header without a CORS preflight, which the app never approves.
- Login rate limit: in-memory, per process, counted per client IP and per account email
  (default 5 failures / 60 s). A correct password is still refused while blocked.
- New accounts are created by an admin (UI/API) or the CLI. There is no self-registration.
- Minimum password length is 12 characters; no other complexity rules.
- Audit rows record the actor email at the time of the event, so entries stay readable if a
  user is later deleted.
- `Node.simulated` and `Document.simulated` flags exist so the UI can disclose synthetic data.
- Content-Security-Policy allows inline styles (needed by the graph library later) but no
  inline scripts. Swagger UI (`/api/docs`) is exempt because it loads its own assets.
- SQLite foreign keys are enabled per connection. Datetimes are stored and returned as UTC.
- Linting: ruff (E, F, I, B, UP, S). B008 is configured for FastAPI's `Depends` pattern.
- Docker image: Python 3.12-slim runtime, Node 22 build stage, non-root user, migrations run at
  container start.

## Added in Phase 2
- Sample data lives in `backend/app/samples/reports/` (packaged with the backend) instead of
  `data/sample/`, so it ships inside the installed package. Loading is explicit (CLI or admin button);
  nothing is loaded automatically.
- Verdict rule tightened: `malicious` needs a written reason **and** cited evidence ids that belong to that
  indicator. `suspicious` and `benign` need a reason. Verdict author, time and cited evidence are stored.
  If a document is deleted and a malicious verdict cited its evidence, the verdict resets to `unknown`.
- Extractor confidence means "how sure we are this text is an indicator of that type", never how likely it
  is to be malicious. Classification only ever returns `example` (reserved documentation ranges and names)
  or `unknown`, plus descriptive tags (private-address, loopback, tor-hidden-service, idn-punycode...).
- Domains are validated against the ICANN section of the Public Suffix List (snapshot 2025-12-28, in
  `backend/app/extraction/tlds.txt`) plus `example`, `test`, `invalid`. Refresh the snapshot periodically.
- File names that look like domains (`run.sh`, `utils.py`, `config.py`) are skipped when their extension is also a
  TLD, unless they are defanged or sit inside a URL or e-mail. They appear in the document's skipped list.
- A URL also yields its host, and an e-mail also yields its domain, as separate indicators linked by
  `derived_from`. Hashes inside URLs are ignored. CVE ids are stored as node type `vulnerability`.
- At most 25 evidence rows are stored per indicator per document; further repeats are counted in the
  document's extraction summary.
- HTML ingestion keeps visible text only: scripts, styles, comments and link targets (`href`) are not
  extracted. A URL that appears only as a link target is therefore missed.
- URL ingestion allows only http/https on ports 80, 443, 8080, 8443 and refuses embedded credentials.
- Uploaded originals are kept at `data/uploads/<sha256>` (mode 0600). They are never executed or served.
- Rate limits (login, ingestion) are per process.

### Known extractor limits
- No OCR: scanned PDFs are accepted with a warning and yield no indicators.
- Underscore labels (`_dmarc.example.com`), percent-encoded nested URLs and homoglyph lookalikes beyond
  punycode tagging are not handled.
- A bare four-number string without version context (e.g. `1.2.3.4`) can be an IPv4 or a version; it is
  skipped only when nearby words say "version".
- A 32-hex string without hyphens (such as a UUID with dashes removed) looks like an MD5.
- Hidden text made visible-by-markup tricks (CSS `display:none` content) is not stripped from HTML.
- There is no reprocess endpoint yet; to re-run extraction, delete the document and ingest again.

## Added in Phase 3
- **Which relationships exist.** Only two kinds are derived, deterministically, with no AI:
  - *Structural* (`url_host`, `email_domain`): a URL contains a host, an e-mail uses a domain. Direction is
    parent -> host. Confidence is the lower of the two extraction confidences, capped at 0.99.
  - *Correlation* (`co_occurs_with`): two different top-level indicators within 200 characters of each other in
    the same paragraph (a blank line or a PDF page break separates paragraphs). Direction carries no meaning; the
    pair is ordered by (type, value) so the same pair is always stored the same way.
  Hosts and domains that were derived from a URL or e-mail do not take part in co-occurrence (the parent already
  does), so one URL does not produce duplicate links.
- **Confidence of a relationship** means "how strongly the stored evidence supports the relationship described in
  its explanation". For correlation: each passage scores 0.40 (same line) or 0.25 (same paragraph) times the lower
  extraction confidence; the edge takes its best passage, +0.15 when seen in 2 or more documents, capped at 0.60.
  It is recomputed from the evidence rows whenever evidence is added or a document is deleted, so it cannot drift.
- **Explanations are templates**, filled with the real values and counts and regenerated with the evidence. They always
  state what the relationship does not show (not malicious by itself, not the same actor).
- **Noise controls.** A paragraph with more than 12 distinct indicators is treated as an indicator list and not
  linked; at most 500 correlation relationships per document, 5 passages stored per relationship per document. What
  was skipped is counted in the ingestion log and the document's extraction summary.
- **Edge identity.** One edge per (source, target, relation type); self-loops are rejected by the database. Migration
  0003 adds the unique constraint; it would fail on duplicate edges, but nothing created edges before Phase 3.
- **Deleting a document** removes its relationship evidence; a relationship with no evidence left is deleted and the
  rest are recomputed. An indicator is deleted only when it has neither evidence nor relationships.
- **Shared infrastructure** = an IPv4, IPv6 or domain that has evidence in at least N different documents (default
  2). The signal is `min(0.6, 0.2 + 0.1 x (documents - 1))`. Non-routable addresses (tag `non-routable`: private,
  loopback, link-local, ...) are excluded and counted. Documentation-range and example values are included so the
  SIMULATED data demonstrates the feature. There is no allow-list yet, so a public resolver or CDN address that
  appears in many reports will show up; the explanation says so.
- **Graph limits.** 300 nodes drawn at once, expansion of at most 2 hops and 300 neighbors (UI default 50), export
  capped at 5,000 nodes and 20,000 relationships (the export says when it was truncated).
- **Saved views** are private to the user who made them (admins can open one by id but do not see others' lists),
  at most 50 per user, at most 300 nodes. A view stores node ids, filters and positions, never the graph itself, so it
  is rebuilt from current data and nodes that no longer exist are reported and dropped. Any signed-in role may save views.
- **Export.** JSON (nodes, relationships, up to 10 evidence passages each, a notice, who exported and when) and CSV
  (relationships only). Cells that could be read as spreadsheet formulas (`= + - @`, tab, CR) are prefixed with a quote.
  Every export and view save/delete is audited. Any signed-in role may export, because they can already read the same data.
- **Graph UI.** Cytoscape.js 3.35, loaded on demand (its own bundle chunk). The force layout re-runs when nodes are
  added, so existing nodes can move; saved positions are restored exactly. Border colour shows the verdict, shape
  the indicator type, a purple glow SIMULATED, dashed lines correlation, solid arrows structural facts.
  Every node and relationship is also listed in tables for keyboard and screen-reader users.

### Known graph limits
- An indicator list of up to 12 distinct values in one paragraph still yields pairwise proximity links at low
  confidence (about 0.2). Use the "Min confidence" filter to hide them.
- There are no semantic relationships yet ("malware X uses domain Y"), no actor/malware/technique nodes, and no
  way for an analyst to add or reject a relationship by hand. These need Phase 4/5 and an approval flow.
- A node's `relationships` count ignores the current filters.
- Layouts are not identical between runs; positions are only exact when loaded from a saved view.
- Export is built in memory, not streamed; it is bounded by the caps above.

## Added in Phase 4
- **ATT&CK data comes from a file an admin supplies**, not from a network fetch. The official per-domain bundles
  (for example `enterprise-attack.json` from `mitre-attack/attack-stix-data`) were verified: Enterprise v20.1
  (spec 3.3.0) imports in under a second to 867 techniques (370 + 497 sub-techniques, 161 deprecated or revoked) and 15
  tactics, ordered as the matrix lists them. Only tactics and techniques are stored; groups, software, campaigns,
  data sources and relationships are counted in the import stats but not stored yet.
- **Version tracking:** one `attack_versions` row per import (release, spec version, file SHA-256, who, when, and counts of
  added / changed / unchanged / newly deprecated or revoked / no longer in the bundle). The same file twice is a no-op. An
  older release than the loaded one is refused (409) unless explicitly allowed. A technique is "changed" when its
  `modified` time, deprecated/revoked flag or ID differs. Each domain is tracked separately. `(Citation: ...)` markers
  are removed from descriptions because the references are not stored.
- **Suggestions are deterministic and quote the document.** An explicit ID in the loaded release scores 0.90; a name of two or
  more words 0.50; a single word of at least six letters 0.30; a name shared by several techniques 0.20; ID and name
  together 0.95. Shorter one-word names (such as "At" or "Cron") are never matched by name. Unknown IDs and
  deprecated or revoked techniques are listed as ignored with the reason, never suggested. The suggester cannot tell
  "used T1486" from "did not use T1486": every explanation says a mention is not proof, and an analyst decides.
- **Decisions:** accept, reject or reopen, each with author, time and an optional note, audited. Running suggestions again
  never overwrites a decision. Accepting creates (or reuses) a `technique` node whose evidence quotes the document; rejecting
  or reopening withdraws that evidence and deletes the node if nothing else supports it. Deleting a document removes its
  mappings and any technique node left without evidence. Technique nodes have no relationships yet.
- **Ingestion hook:** after `build_graph`, a `map_attack` stage creates suggestions, only when a release is loaded (otherwise
  no stage is logged). A failure there is logged as a warning and never fails the document.
- **Enrichment is manual, cached, rate-limited and attributed.** A `Provider` declares its supported types, rate limit, cache
  time and whether it sends data to a third party. Answers are stored per provider and value (24 h by default) and
  served from cache; expired entries are shown as stale and looked up again on request; `refresh` needs rate-limit
  budget. Limits are per provider, global and in memory, so they are per process. Failures are never cached. "Not found"
  is cached and is explicitly not a benign verdict.
- **Nothing sensitive leaves the server:** external providers refuse SIMULATED nodes, `example` verdicts, nodes tagged
  documentation-range, non-routable, private, loopback, link-local, multicast, unspecified, non-global, reserved-name,
  test, contains-credentials, hash-of-empty-input, or ipv4-mapped. Local lookups for those are fine. URLs sent to a provider
  can still carry private query strings; analysts choose to do that by pressing the button.
- **API keys:** read from `TG_VIRUSTOTAL_API_KEY` only, never returned by the API, never stored, never logged or audited. The
  provider call uses the SSRF-safe fetcher with HTTPS only, port 443, 1 MB cap and no redirects. The fetcher also now
  sends caller headers over HTTPS only and never to a different host after a redirect (tested with a local TLS server).
- **VirusTotal** keeps only analysis counts, reputation, last analysis time and tags, plus a link to the provider page.
  The default limit of 4 per minute matches the public free quota as documented by the provider; check your own plan.
  The mapping to VirusTotal's v3 response was written from its public documentation and tested with a fake transport; it
  was **not** exercised against the live service (no key in this environment).
- **Dependency fix:** `pip-audit` flagged 25 advisories in pypdf 6.17.0 (denial of service on crafted PDFs). The pin is now
  `pypdf>=6.21.4`; tested with 7.2.0, after which the audit shows none for pypdf.

### Known Phase 4 limits
- Suggestions are by exact ID or name only. There is no synonym or behavior-based mapping, so a report that describes a
  technique without naming it gets no suggestion. Names are matched in English.
- No relationships between technique nodes and indicators, actors or malware; no ATT&CK matrix view; no export of mappings.
- Groups and software are not imported, so there is no "which group uses this technique" lookup.
- The importer reads the whole bundle into memory (about 55 MB for Enterprise; the cap is 120 MB, `TG_ATTACK_MAX_BYTES`).
- Only one external provider exists. Others (for example abuse.ch or AbuseIPDB) need their own key and a reviewed response
  mapping; the interface is in `app/enrichment/providers.py`.

## Added in Phase 5
- **Retrieval-augmented, evidence only.** The only knowledge source is this application's database. Indicators and technique
  IDs written in the question select their nodes (their evidence plus the strongest relationships' evidence); remaining
  words are matched against stored evidence text. At most 16 items of 400 characters are used. A question with no match gets
  no answer and **no model call**.
- **Citations are evidence IDs** (`[E12]` = evidence row 12). The UI shows each cited item with its quote, document, confidence,
  verdict and SIMULATED label.
- **Untrusted text is isolated.** Evidence and the question go in separate blocks with per-request random delimiters; control,
  bidi, zero-width and look-alike delimiter characters are removed; credentials in URLs and `password=`-style values are
  redacted; the system prompt says evidence is data. The system prompt is not secret.
- **Output is validated in code**, not trusted: JSON only; markdown images and links, HTML and URLs absent from the evidence are
  removed; each sentence must cite a retrieved item; sentences naming indicators or technique IDs not in the evidence are
  dropped; a verdict word is allowed only if a cited item carries that analyst verdict, or the sentence is framed as what the
  report says and the cited text says it; attribution wording is allowed only as a report claim present in the cited text;
  output is capped at 3000 characters. Removed sentences are shown to the user with the reason.
- **Modes:** `ai`, `extractive` (no model, the analyst opted out, the model failed, or its reply was invalid) and `refused`.
- **The AI is read-only.** It cannot set verdicts, create relationships or alter data; history stores evidence IDs, not copies.
  `ai.ask` audit entries record mode, model and counts, not the question text.
- **Provider:** Anthropic Messages API through the SSRF-safe fetcher (HTTPS, port 443, 2 MB cap, no redirects, a POST is never
  replayed on a redirect). Key from `TG_ANTHROPIC_API_KEY` only; never returned, stored or logged. Evidence text leaves the server
  when the model is used; the UI says so. Analyst/admin only; 10 questions per minute per user (per process).

### Known Phase 5 limits
- **The live Anthropic call has never been run** (no key here). The client was tested against a local TLS server and fakes.
  The injection suite proves the application around a model behaves when the model misbehaves (using a scripted hostile
  stand-in); it does not measure how a real model behaves. Treat a live run as an open check.
- The validator cannot detect a statement that is cited but wrong or misleading, so answers must be checked against the cited quotes.
- Evidence-only retrieval cannot answer questions about report prose that has no indicator or keyword hit in stored evidence.
- A URL already present in the cited evidence may be repeated by the model; the UI renders plain text, so it is not clickable.
- Single provider; no streaming; the rate limiter is per process.

## Added in Phase 6
- **Findings are derived, not stored.** PLAN listed a `CorrelationFinding` table. It was not built: findings are computed on each
  request from the stored evidence, so they can never be stale after a document is deleted or a mapping is rejected, and there is
  no migration. The cost is recomputation on every request (not yet measured on a large dataset; Phase 8). There is also no
  "dismiss" state for a finding yet.
- **Transparent scoring.** Every rule is a named, versioned entry (`GET /analytics/rules`) with its method, scoring formula, what it
  applies to and what it does not show. A finding lists each score factor with its points, the raw total, and whether the rule's
  cap applied. All findings are capped at 0.60 (technique findings at 0.30, on purpose). The weights are fixed heuristics used to
  rank findings, **not probabilities estimated from data**; do not read 0.30 as "30% likely".
- **Rules:** shared infrastructure (IP or domain in two or more documents: 0.30 plus 0.10 per further document), same file hash
  (0.40 plus 0.10), pair seen together in two or more documents (the graph rule's own confidence), several URLs or addresses on one
  host (0.15 plus 0.05 per further member plus 0.10 if from several documents), same accepted ATT&CK technique (0.10 plus 0.05).
  Non-routable addresses and the hash of empty input are left out and counted in the response.
- **A correlation is a signal, never proof.** No rule names an actor, sets a verdict, or writes to the database.
- **Three dates, never merged.**
  - *Event date*: read from the evidence passage (by default 120 characters either side of the indicator, `TG_EVIDENCE_CONTEXT_CHARS`). Only unambiguous forms are
    read: `2026-03-01`, `2026/03/01`, `1 March 2026`, `March 1, 2026`, and month-only `March 2026` (shown as a month and sorted at
    the 1st). Numeric day-first or month-first dates (`03/04/2026`) are **not guessed**; sightings near one are counted. Years
    outside 1990 to 2100 and impossible dates (`31 April 2026`) are ignored. A date near an indicator is not necessarily when the
    activity happened (it may be a deadline, a date of publication, or about something else); it is shown with its quote.
  - *Publication date*: supplied when the document was added; often missing. *Collection date*: recorded on storage.
  - A sighting without the chosen date is left out of that view and counted. It is never placed using another date.
  - If a passage has several dates, the earliest places the sighting and all are listed.
  - Inconsistencies are flagged, not corrected: an event date after the collection or publication date, or a publication date after
    collection.
- The timeline reads at most 20,000 evidence rows per request and says when it was truncated.

### Known Phase 6 limits
- No allow-list of common public infrastructure (resolvers, CDNs, shared hosting), so shared-infrastructure findings can be benign.
- A copied indicator list (one report quoting another) counts as two documents, so shared-hash and shared-infrastructure findings
  can reflect copying, not independent observation.
- Event dates come from nearby text only: no sentence parsing, no time zones, no ranges ("between March 1 and 5" yields two dates).
- Correlation is on exact canonical values; no fuzzy matching, no passive DNS, no WHOIS.
- Findings are recomputed per request; performance on a large database has not been measured. No Playwright coverage.
- The shipped SIMULATED samples contain publication dates but no dates in their text, so the event-date view is empty for them
  (Phase 7's Labs will add dated synthetic reports).

## Added in Phase 7
- The master prompt gives no lab topics, so Labs 01-12 are my choice: extraction and provenance, defanging, noise, verdicts,
  relationships, shared infrastructure, three dates, ATT&CK mapping, enrichment, the analyst assistant, prompt injection,
  and writing a report. Change them in `backend/app/education/labs.py`; the lab tests will say which expectation moves.
- A report's scope is a chosen list of documents (1 to 50). Indicators, relationships and evidence are those with evidence in
  those documents. Everything quoted is limited to the scope; correlation signals that also involve outside documents say so.
- Section rules: *observed facts* hold quoted document text, deterministic extractor classifications (verdict set by an
  `extractor:` id) and heuristic signals; a verdict stamped with an e-mail address is a person's and goes to *analyst conclusions*.
  *AI assessments* hold only stored answers whose mode is `ai` (validated); extractive and refused answers are left out.
  An AI answer is never promoted into a conclusion automatically. Accepted ATT&CK mappings count as analyst decisions.
- A conclusion needs 1 to 20 evidence ids, all from the report's documents, and at most 2,000 characters; a report holds at most
  100. Only analysts and admins write; viewers read and export. Deleting a report is admin only.
- Drafts are rebuilt from the database on every read. Finalizing stores the four sections as a snapshot and the report can no longer
  change. Limits per report: 500 indicators, 500 relationships, 5 evidence quotes each (400 characters), 50 AI answers, 50 signals.
- Markdown export flattens each quote to one line and turns `<`, `>` and backticks into harmless text. JSON export is unmodified data.
- Labs load SIMULATED documents through the normal pipeline (submitted by `labs-loader`), idempotent by content hash. Progress is
  derived, not stored: action checks look for the signed-in user's own verdict, decision, question or report. The enrichment check
  accepts a cached result from anyone because the cache is shared.
- Lab data uses RFC 5737 addresses and RFC 2606 names only, so every lab indicator is classified `example`; a test enforces this.
  Lab 4 therefore has you replace the extractor's `example` with your own verdict.
- Expected results in labs are asserted by `tests/test_education_labs.py` against a fresh app (for example the 0.3 shared-infrastructure
  score, 0.95 vs 0.36 edge confidence, and the three timeline dates).

### Known Phase 7 limits
- Lab 08 depends on an imported ATT&CK release. CI uses the test fixture plus a T1204 entry; a real Enterprise release should give the
  same results for T1566.001 and T1204 but was not run here.
- A finalized report keeps its quoted text even if a document is later deleted (that is the point of a snapshot, but it means deletion
  does not scrub reports).
- Lab 10's refusal step relies on asking about an address that is in no stored document. With a real model configured, other questions
  can also be refused, but that path was only tested with a scripted model.
- Finalizing is permanent: there is no unfinalize or amend flow; create a new report instead.
- Report text, lessons and glossary are English only and fixed in code; labs have no per-user reset (an admin deletes the lab documents).
- Report generation runs the correlation rules over the whole database each time (not measured on a large dataset).

## Added in Phase 8
- Version 0.1.0 means "all eight phases built and checked", not "ready for production". Known limits are in STATUS.md and SECURITY.md.
- Private vulnerability reporting through GitHub is assumed. I could not invent a security contact address, so SECURITY.md asks the
  maintainers to enable it (or add an address) before the repository is published.
- Performance was measured with one synthetic dataset on SQLite, one worker, headless in-process requests: 1,200 generated reports
  (about 66,000 evidence rows, 27,000 nodes, 12,000 edges, reserved ranges only). It is a regression yardstick, not a capacity claim.
  Results scale roughly linearly; PostgreSQL and concurrent users were not measured.
- Timeline date reading is cached per process (20,000 evidence texts). Evidence text never changes, so the cache cannot go stale; a
  restart clears it.
- Python dependencies stay unpinned (lower bounds, no lock file) so that the application follows security fixes; CI and Dependabot are
  expected to catch breakage. The frontend has a lock file.
- Not changed on purpose: the in-memory per-process limiters, stateless tokens, unauthenticated `/api/docs`, and no password change flow.
  They are listed in SECURITY.md so deployers can decide.


## After v0.1.0
- Heavy read endpoints share one per-user budget (default 60 per minute), in memory and per process. The default is high enough
  that the web UI's normal use (a page load issues a few such calls) never reaches it; it is a safety valve, not a quota.
