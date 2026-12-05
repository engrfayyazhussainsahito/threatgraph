# ThreatGraph AI: Plan

> Status: DRAFT. `docs/SPEC.md` was not available when this plan was written.
> Scope and phases are derived from the master prompt. Reconcile with SPEC.md
> (especially section 12) once it is added.

## 1. Architecture overview

Single FastAPI backend, relational storage (SQLite default, PostgreSQL optional),
React SPA frontend. The knowledge graph is modeled relationally (nodes and edges
tables with evidence rows). Ingestion runs as FastAPI background tasks. AI sits
behind a provider interface and is never required for core functionality.

```mermaid
flowchart LR
    subgraph Client
        UI[React + TS + Vite + Tailwind<br/>Cytoscape.js graph]
    end

    subgraph Backend[FastAPI backend]
        API[REST API + auth/RBAC<br/>rate limiting, audit log]
        ING[Ingestion pipeline<br/>validate, parse, extract]
        EXT[Deterministic extractor<br/>defang, validate, dedup]
        GR[Graph service<br/>nodes, edges, evidence]
        ENR[Enrichment providers<br/>pluggable, cached, rate-limited]
        ATT[ATT&CK service<br/>STIX import, mappings]
        AI[AI layer<br/>provider interface, RAG, guards]
    end

    DB[(SQLite default<br/>PostgreSQL optional)]
    OLL[Ollama local<br/>optional external providers]
    EXTSRC[External sources<br/>optional, SSRF-guarded]

    UI --> API
    API --> ING --> EXT --> GR
    API --> GR
    API --> ENR
    API --> ATT
    API --> AI
    GR --> DB
    ENR --> DB
    ATT --> DB
    AI --> DB
    AI --> OLL
    ING --> EXTSRC
    ENR --> EXTSRC
```

## 2. Directory layout

```
threatgraph/
  backend/
    app/
      api/            # routers: auth, documents, iocs, graph, enrichment, attack, ai, reports
      core/           # config, security, rate limiting, audit, logging
      db/             # session, base, models, migrations (alembic/)
      ingestion/      # upload validation, SSRF-safe fetcher, parsers
      extraction/     # deterministic IOC extractor, defang, validators, dedup
      graph/          # node/edge services, queries, export
      enrichment/     # provider interface, providers, cache
      attack/         # STIX loader, technique mapping
      ai/             # provider interface, ollama, RAG, prompt guards
      analytics/      # correlation rules, timeline
      reports/        # report builder
      education/      # learning center content, labs
    tests/
      corpus/         # IOC extraction test corpus (built first in Phase 2)
  frontend/
    src/
      pages/ components/ api/ lib/
    tests/
  docs/
  backend/app/samples/  # synthetic data, labeled SIMULATED (see ASSUMPTIONS, Phase 2)
  docker-compose.yml
  .github/workflows/
  LICENSE (Apache-2.0)
```

## 3. Data model

All provenance-bearing tables share these fields: `source_document_id`,
`location` (page/offset range), `evidence_text`, `confidence` (0.0-1.0),
`created_at`, `created_by` (user, extractor, or AI model id).

| Entity | Key fields |
|---|---|
| User | id, email, password_hash (argon2), role (admin/analyst/viewer), created_at |
| Document | id, title, source_type (upload/url/feed), source_ref, sha256, mime, size, published_at, collected_at, status |
| IngestionLog | id, document_id, stage, outcome, detail, timestamp |
| Node | id, type (ioc/actor/malware/technique/campaign/tool/vulnerability/…), subtype, canonical_value, display_name, verdict, verdict_reason, first_seen, last_seen |
| Evidence | id, node_id or edge_id, document_id, location, evidence_text, confidence, extracted_by, created_at |
| Edge | id, src_node_id, dst_node_id, relation_type, explanation, confidence, first_seen, last_seen |
| Verdict | enum: malicious, suspicious, benign, example, unknown. `malicious` requires at least one cited Evidence row |
| AttackTechnique | stix_id, technique_id, name, tactic(s), attack_version |
| TechniqueMapping | node_id, technique_id, status (suggested/accepted/rejected), reviewer, reviewed_at |
| EnrichmentResult | id, node_id, provider, payload, retrieved_at, expires_at |
| AuditLog | id, user_id, action, target, ip, timestamp |
| Report | id, title, status (draft/final), document_ids, conclusions (text + evidence ids + author), snapshot (set on finalize), created/finalized by and at |
| SavedGraphView | id, user_id, name, filters, layout |
| ~~CorrelationFinding~~ | Not built: findings are derived on request (see ASSUMPTIONS, Phase 6), so they cannot go stale |

Date separation (Phase 6): the timeline keeps the event date (read from the evidence text), `published_at` and
`collected_at` as distinct values and never substitutes one for another.

## 4. API surface (initial)

- `POST /auth/login`, `POST /auth/logout`, `GET /me`, user admin (admin only)
- `GET /health`
- `POST /documents` (upload), `POST /documents/url`, `GET /documents`, `GET /documents/{id}`
- `GET /iocs`, `GET /iocs/{id}` (with evidence), `PATCH /iocs/{id}/verdict`
- `GET /graph/nodes`, `GET /graph/nodes/{id}`, `GET /graph/nodes/{id}/neighbors`, `GET /graph/subgraph`,
  `GET /graph/edges/{id}`, `GET /graph/relation-types`, `GET /graph/shared-infrastructure`
- `POST /graph/views`, `GET /graph/views`, `GET /graph/views/{id}`, `DELETE /graph/views/{id}`, `GET /graph/export`
- `GET /enrichment/providers`, `GET /enrichment/iocs/{id}`, `POST /enrichment/iocs/{id}` (analyst/admin)
- `GET /attack/status`, `/attack/versions`, `/attack/tactics`, `/attack/techniques`, `/attack/techniques/{id}`,
  `GET /attack/mappings`; `POST /attack/import` (admin); `POST /attack/documents/{id}/suggest` and
  `POST /attack/mappings/{id}/decision` (analyst/admin)
- `GET /ai/status`; `POST /ai/ask`, `POST /ai/summarize/{document_id}` (analyst/admin); `GET /ai/history`,
  `GET /ai/queries/{id}` (owner or admin)
- `GET /analytics/rules`, `GET /analytics/correlations` (rule, min_score, include_simulated, limit, offset),
  `GET /analytics/timeline` (axis=event|published|collected, from, to, node_id, document_id, subtype, order, limit, offset);
  all read-only and open to any signed-in user
- `POST /reports`, `GET /reports` (status, limit, offset), `GET /reports/{id}`, `POST /reports/{id}/conclusions`,
  `DELETE /reports/{id}/conclusions/{cid}`, `POST /reports/{id}/finalize`, `GET /reports/{id}/export?format=md|json`
  (create/edit/finalize: analyst/admin; read and export: any signed-in user; `DELETE /reports/{id}`: admin)
- `GET /learn/lessons`, `/learn/lessons/{slug}`, `/learn/glossary`, `/learn/labs`, `/learn/labs/{n}`,
  `GET /learn/labs/{n}/check` (progress for the signed-in user); `POST /learn/labs/{n}/load` (analyst/admin)
- `GET /dashboard/stats` (real queries only)
- `GET /audit` (admin only)

## 5. Phases

| Phase | Name | Core deliverables |
|---|---|---|
| 1 | Foundation | Repo, auth, RBAC, audit log, health, migrations, CI skeleton, Docker, dashboard with real counts |
| 2 | Ingestion | Test corpus first, extractor, defang, validation, dedup, ingestion logs, SIMULATED samples |
| 3 | Graph | Evidence-carrying edges, neighbor expansion, shared-infrastructure queries, filters, save/export |
| 4 | Enrichment and ATT&CK | STIX import with version tracking, pluggable cached providers, accept/reject mappings |
| 5 | AI Analyst | RAG over own DB, evidence-ID citations, refusal on missing evidence, injection test suite |
| 6 | Analytics | Transparent correlation rules, timeline with three date types |
| 7 | Reports and Education | Reports separating facts/external/AI/analyst, Learning Center, Labs 01-12 |
| 8 | Release | Security review, dependency audit, performance check, CONTRIBUTING/SECURITY, v0.1.0 |

Each phase ends with a report (works / partial / pending / risks / next) and a stop.

## 6. Security design notes

- Uploads: extension allowlist, size cap, magic-byte sniffing, stored outside web root, never executed.
- URL ingestion: resolve DNS first, block private/loopback/link-local/metadata ranges, re-validate every redirect, cap size and time.
- Prompt injection: untrusted text only inside delimited data blocks; system prompt states it is data; AI output schema-validated; citations must resolve to real evidence IDs.
- Rendering: all imported text escaped; no raw HTML from documents.
- Auth: argon2 hashing, role checks on every route, login rate limiting, audit entries for auth and mutation events.
