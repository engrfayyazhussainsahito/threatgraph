# Security policy

ThreatGraph AI handles untrusted documents and can send text to optional third-party services, so
security reports are welcome and taken seriously.

## Supported versions

Only the latest release (`0.1.x`) is supported. This is an early release that has had one internal
review (see below) and no independent audit. Do not describe a deployment as hardened on that basis.

## Reporting a vulnerability

Please report privately and do not open a public issue.

- Use GitHub's **"Report a vulnerability"** button on the repository's Security tab (private
  vulnerability reporting). **Maintainers: enable it before publishing the repository; if it is off
  there is currently no private channel, and you should add a contact address here.**
- Include the version or commit, what you did, what you expected and what happened. A failing test
  or a minimal sample document is ideal.
- Do not test against systems you do not own. Do not send real malware or third-party data.

You can expect an acknowledgement and a first assessment. No response-time guarantee is made: this is a
volunteer project.

## What is in scope

- Authentication, sessions, roles (admin / analyst / viewer) and CSRF protection
- Upload and URL ingestion (file validation, PDF/HTML handling, SSRF protection, size and time limits)
- Rendering of imported text (XSS), report and graph exports (formula/Markdown injection)
- The AI analyst: prompt injection that changes stored data, leaks secrets, or produces uncited claims
- Secrets handling (API keys, session key) and audit logging
- Dependency vulnerabilities that are reachable in this application

Out of scope: denial of service by an authenticated admin, missing features listed under "Known
limitations", and findings that need physical access or a compromised host.

## Security design in brief

- Every API route except `GET /api/health` and `POST /api/auth/login` requires a session; every
  state-changing call requires the `X-TG-CSRF: 1` header. Both are enforced by tests that walk the
  full route list (`backend/tests/test_security_review.py`), so a new route cannot skip them silently.
- Passwords use argon2. The session is a signed JWT in an httpOnly, SameSite=Lax cookie. Production
  refuses to start without a 32+ character `TG_SECRET_KEY` and warns when `TG_COOKIE_SECURE` is false.
- Uploads are validated by extension and content, size-capped, stored by SHA-256 with mode 0600 outside
  the web root, and never executed. PDFs are parsed in a resource-limited subprocess.
- URL ingestion resolves DNS first, refuses non-public addresses, pins the connection to the checked
  address, re-validates every redirect and limits ports, bytes and time.
- Imported text is rendered as plain text. Report and graph exports neutralise spreadsheet formulas and
  Markdown/HTML in quoted text.
- AI: report text is only placed inside per-request random delimiters; replies must be valid JSON and
  every claim must cite a real evidence id, checked in code. The AI layer has no write path to the
  database. Without `TG_ANTHROPIC_API_KEY` no text leaves the server.
- Secrets come only from environment variables and are excluded from `repr()` of settings.
- Defensive use only: the application never executes samples and never probes third-party systems.
  Optional enrichment sends an indicator value to the provider only when an analyst runs it, and refuses
  SIMULATED, reserved, private or credential-bearing values.

## Known limitations (read before deploying)

- Rate limiters and the login limiter are **in memory and per process**. Run one worker or put a
  proxy limiter in front. The heavy read endpoints (correlations, timeline, report read and export,
  lab checks) are limited per user (default 60 per minute, shared budget, `TG_HEAVY_READ_RATE_LIMIT`).
  Each costs roughly 0.2 to 0.7 s on a database of about 66,000 evidence rows, so the limit bounds
  one account's load but is not a defence against many accounts or a shared-secret flood.
- Tokens are stateless: logout clears the cookie but does not revoke a token before it expires.
  There is no password-reset or change flow, and no multi-factor authentication.
- The API documentation at `/api/docs` is served without authentication. Block it at your proxy if you
  do not want the schema public.
- Serve over HTTPS and set `TG_COOKIE_SECURE=true`. The bundled Docker files were never built or run
  by the author. The compose file's optional PostgreSQL profile ships a default database password
  (`threatgraph`) and does not publish the port; change the password if the network is shared.
- Python dependencies are specified with lower bounds only (no lock file). Run `pip-audit` and
  `npm audit` in your own pipeline; CI includes a dependency scan and Dependabot is configured, but
  neither has run on a real remote yet.
- The AI validator is a backstop, not a guarantee. It cannot tell a cited-but-wrong statement from a
  right one: read the quoted evidence. The live Anthropic and VirusTotal integrations were written
  from public documentation and tested with fakes only.
- Findings from the Phase 8 review (below) were fixed; no independent penetration test was done.

## Phase 8 internal review (summary)

Reviewed: the full route list for authentication, CSRF and role checks (65 operations, now a test);
secret scan of tracked files (only obvious fake test keys); dangerous-call scan (`eval`, `exec`,
`shell=True`, `pickle`, `innerHTML`: none; one fixed-argv subprocess for PDF parsing); response
headers; cookie flags; production start-up checks; error responses (no stack traces); dependency
licences (all permissive) and vulnerabilities (none known to `pip-audit` and `npm audit` at the time).
Change made: a start-up warning when production runs with insecure cookies.
