// Thin API client. Cookies carry the session; state-changing calls add the CSRF header the
// backend requires.

export type Role = "admin" | "analyst" | "viewer";

export interface User {
  id: number;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface DashboardStats {
  generated_at: string;
  counts: { documents: number; iocs: number; nodes: number; edges: number; evidence: number };
  ioc_verdicts: Record<string, number>;
  simulated_nodes: number;
  simulated_documents: number;
}

export interface AuditEntry {
  id: number;
  user_id: number | null;
  actor_email: string | null;
  action: string;
  target: string | null;
  ip: string | null;
  detail: string | null;
  timestamp: string;
}

export interface AuditPage {
  total: number;
  limit: number;
  offset: number;
  items: AuditEntry[];
}

export type Verdict = "malicious" | "suspicious" | "benign" | "example" | "unknown";
export const VERDICTS: Verdict[] = ["unknown", "example", "benign", "suspicious", "malicious"];
export type DocStatus = "pending" | "processing" | "processed" | "failed";

export interface DocumentItem {
  id: number;
  title: string;
  source_type: string;
  source_ref: string | null;
  sha256: string | null;
  mime: string | null;
  size: number | null;
  kind: string | null;
  status: DocStatus;
  error: string | null;
  simulated: boolean;
  published_at: string | null;
  collected_at: string;
  submitted_by_email: string | null;
  indicator_count: number;
}
export interface DocumentCreated extends DocumentItem {
  duplicate: boolean;
}
export interface IngestionLogEntry {
  id: number;
  stage: string;
  outcome: "ok" | "warn" | "error";
  detail: string | null;
  timestamp: string;
}
export interface Suppressed {
  raw: string;
  start: number;
  end: number;
  reason: string;
  type_guess: string | null;
}
export interface Extraction {
  unique_by_type?: Record<string, number>;
  suppressed_by_reason?: Record<string, number>;
  suppressed?: Suppressed[];
  evidence_not_stored?: number;
  [key: string]: unknown;
}
export interface DocumentDetail extends DocumentItem {
  log: IngestionLogEntry[];
  extraction: Extraction | null;
  text_length: number;
  text_preview: string;
}
export interface DocumentPage {
  total: number;
  limit: number;
  offset: number;
  items: DocumentItem[];
}
export interface IocItem {
  id: number;
  type: string;
  subtype: string | null;
  value: string;
  verdict: Verdict;
  tags: string[];
  simulated: boolean;
  first_seen: string | null;
  last_seen: string | null;
  evidence_count: number;
  document_count: number;
}
export interface IocPage {
  total: number;
  limit: number;
  offset: number;
  items: IocItem[];
}
export interface EvidenceItem {
  id: number;
  document_id: number | null;
  document_title: string | null;
  location: { raw?: string; start?: number; end?: number; page?: number; defanged?: boolean; derived_from?: string } | null;
  evidence_text: string;
  confidence: number;
  extracted_by: string;
  created_at: string;
}
export interface IocDetail extends IocItem {
  verdict_reason: string | null;
  verdict_evidence_ids: number[];
  verdict_set_by: string | null;
  verdict_set_at: string | null;
  evidence_total: number;
  evidence: EvidenceItem[];
}
export interface DocumentDeleted {
  document_id: number;
  evidence_deleted: number;
  indicators_deleted: number;
  verdicts_reset: number;
}
export interface SampleResult {
  document_id: number;
  title: string;
  status: string;
  detail: string;
}
export interface IocQuery {
  subtype?: string;
  verdict?: string;
  q?: string;
  document_id?: number;
  simulated?: string;
  sort?: string;
  limit: number;
  offset: number;
}

export interface GraphNode {
  id: number;
  type: string;
  subtype: string | null;
  value: string;
  verdict: Verdict;
  tags: string[];
  simulated: boolean;
  first_seen: string | null;
  last_seen: string | null;
  degree: number;
  evidence_count: number;
}
export interface GraphEdge {
  id: number;
  source: number;
  target: number;
  relation_type: string;
  relation_label: string;
  kind: "structural" | "correlation" | "other";
  confidence: number;
  explanation: string;
  first_seen: string | null;
  last_seen: string | null;
  evidence_count: number;
  document_count: number;
  simulated: boolean;
}
export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
  notes: string[];
}
export interface NodePage {
  total: number;
  limit: number;
  offset: number;
  items: GraphNode[];
}
export interface RelationType {
  relation_type: string;
  label: string;
  kind: string;
  rule: string;
}
export interface EdgeEvidence {
  id: number;
  document_id: number | null;
  document_title: string | null;
  location: {
    src?: { start: number; end: number; raw: string };
    dst?: { start: number; end: number; raw: string };
    page?: number;
    same_line?: boolean;
  } | null;
  evidence_text: string;
  confidence: number;
  extracted_by: string;
  created_at: string;
}
export interface EdgeDetail extends GraphEdge {
  source_node: GraphNode;
  target_node: GraphNode;
  rule: string;
  evidence: EdgeEvidence[];
  evidence_shown: number;
}
export interface PivotNeighbor {
  id: number;
  value: string;
  subtype: string | null;
  verdict: Verdict;
  relation_types: string[];
}
export interface PivotDocument {
  id: number;
  title: string;
  published_at: string | null;
  collected_at: string;
  simulated: boolean;
  neighbors: PivotNeighbor[];
}
export interface Pivot {
  node: GraphNode;
  document_count: number;
  documents: PivotDocument[];
  neighbor_total: number;
  score: number;
  explanation: string;
}
export interface SharedInfrastructure {
  min_documents: number;
  pivots: Pivot[];
  excluded_non_public: number;
  note: string;
}
export interface ViewFilters {
  relation_type: string[];
  subtype: string[];
  verdict: Verdict[];
  min_confidence: number;
}
export interface ViewLayout {
  node_ids: number[];
  positions: Record<string, { x: number; y: number }>;
}
export interface SavedView {
  id: number;
  name: string;
  filters: ViewFilters;
  layout: ViewLayout;
  created_at: string;
  updated_at: string;
}
export interface LoadedView extends SavedView {
  graph: Graph;
  missing_node_ids: number[];
}
export interface GraphFilterParams {
  relation_type?: string[];
  subtype?: string[];
  verdict?: string[];
  min_confidence?: number;
}

// ---------------------------------------------------------------- ATT&CK and enrichment
export interface AttackVersion {
  id: number;
  domain: string;
  version: string;
  spec_version: string | null;
  bundle_modified: string | null;
  sha256: string;
  source_name: string | null;
  imported_at: string;
  imported_by_email: string | null;
  is_current: boolean;
  stats: Record<string, unknown> | null;
}
export interface AttackStatus {
  loaded: boolean;
  current: AttackVersion[];
  techniques: number;
  subtechniques: number;
  inactive: number;
  tactics: number;
  attribution: string;
}
export interface AttackImportResult {
  created: boolean;
  version: AttackVersion;
}
export interface AttackTactic {
  shortname: string;
  attack_id: string | null;
  name: string;
  domain: string;
}
export interface AttackTechnique {
  attack_id: string;
  name: string;
  domain: string;
  tactics: string[];
  platforms: string[];
  is_subtechnique: boolean;
  parent_attack_id: string | null;
  deprecated: boolean;
  revoked: boolean;
  is_current: boolean;
  url: string | null;
  object_version: string | null;
  modified: string | null;
}
export interface AttackTechniqueDetail extends AttackTechnique {
  description: string;
  accepted_documents: number;
  suggested_documents: number;
}
export interface AttackTechniquePage {
  total: number;
  limit: number;
  offset: number;
  items: AttackTechnique[];
}
export type MappingStatus = "suggested" | "accepted" | "rejected";
export type MappingDecision = "accept" | "reject" | "reopen";
export interface TechniqueMapping {
  id: number;
  document_id: number;
  document_title: string;
  document_simulated: boolean;
  attack_id: string;
  technique_name: string;
  status: MappingStatus;
  confidence: number;
  method: string;
  explanation: string;
  evidence_text: string;
  location: { start: number; end: number; mentions: number } | null;
  attack_version: string | null;
  decided_by_email: string | null;
  decided_at: string | null;
  note: string | null;
  created_at: string;
}
export interface MappingPage {
  total: number;
  limit: number;
  offset: number;
  items: TechniqueMapping[];
}
export interface SuggestResult {
  created: number;
  refreshed: number;
  kept_decisions: number;
  ignored: { what: string; reason: string }[];
  truncated: boolean;
  attack_version: string | null;
}
export interface EnrichmentProvider {
  name: string;
  label: string;
  available: boolean;
  unavailable_reason: string | null;
  sends_data_to_third_party: boolean;
  subtypes: string[];
  rate_per_minute: number;
  cache_hours: number;
  attribution: string;
}
export interface EnrichmentResult {
  provider: string;
  label: string;
  kind: "external data" | "computed locally";
  status: "ok" | "not_found";
  data: Record<string, unknown>;
  source_url: string | null;
  fetched_at: string;
  expires_at: string;
  stale: boolean;
  cached: boolean;
  requested_by: string | null;
  attribution: string;
  note: string;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body && !(init.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (method !== "GET") headers.set("X-TG-CSRF", "1");
  const res = await fetch(`/api${path}`, { ...init, headers, credentials: "same-origin" });
  if (!res.ok) {
    let message = res.statusText || `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") message = body.detail;
      else if (Array.isArray(body.detail) && body.detail[0]?.msg) message = body.detail[0].msg;
    } catch {
      /* keep default message */
    }
    throw new ApiError(res.status, message);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

// ---------------------------------------------------------------- AI analyst
export type AiMode = "ai" | "extractive" | "refused";
export interface AiStatus {
  ai_available: boolean;
  model: string | null;
  sends_data_to_third_party: boolean;
  unavailable_reason: string | null;
  rate_limit_per_minute: number;
  prompt_version: string;
}
export interface AiEvidence {
  ref: string;
  evidence_id: number;
  kind: "indicator" | "relationship" | "technique";
  subject: string;
  text: string;
  node_id: number | null;
  edge_id: number | null;
  document_id: number | null;
  document_title: string | null;
  simulated: boolean;
  confidence: number;
  verdict: Verdict | null;
  note: string | null;
  cited: boolean;
}
export interface AiAnswer {
  id: number;
  question: string;
  mode: AiMode;
  ai_generated: boolean;
  label: string;
  model: string | null;
  answer: string;
  refused: boolean;
  refusal_reason: string | null;
  citations: number[];
  evidence: AiEvidence[];
  removed_sentences: { sentence: string; reason: string }[];
  notes: string[];
  matched: string[];
  disclaimer: string;
  created_at: string;
}
export interface AiHistoryItem {
  id: number;
  question: string;
  mode: AiMode;
  ai_generated: boolean;
  refused: boolean;
  user_email: string | null;
  created_at: string;
}

// ---------------------------------------------------------------- analytics
export interface AnalyticsRule {
  id: string;
  version: number;
  name: string;
  summary: string;
  method: string;
  scoring: string;
  cap: number;
  applies_to: string;
  does_not_show: string;
}
export interface AnalyticsSubject {
  id: number;
  type: string;
  subtype: string | null;
  value: string;
  verdict: Verdict;
  simulated: boolean;
}
export interface Finding {
  id: string;
  rule_id: string;
  rule_version: number;
  rule_name: string;
  score: number;
  raw_score: number;
  cap: number;
  capped: boolean;
  factors: { name: string; points: number; detail: string }[];
  explanation: string;
  does_not_show: string;
  subjects: AnalyticsSubject[];
  documents: { id: number; title: string; simulated: boolean }[];
  evidence_ids: number[];
  evidence: { evidence_id: number; document_id: number | null; node_id: number | null; edge_id: number | null; text: string }[];
  simulated: boolean;
}
export interface CorrelationsOut {
  total: number;
  limit: number;
  offset: number;
  items: Finding[];
  rules_run: string[];
  excluded: Record<string, number>;
  cap: number;
  note: string;
}
export type TimelineAxisId = "event" | "published" | "collected";
export interface TimelineAxis {
  id: TimelineAxisId;
  label: string;
  meaning: string;
  source: string;
  caveat: string;
}
export interface Sighting {
  evidence_id: number;
  node: AnalyticsSubject;
  document: { id: number; title: string; simulated: boolean };
  quote: string;
  event_dates: { date: string; precision: "day" | "month"; text: string }[];
  published_at: string | null;
  collected_at: string;
  axis_date: string;
  axis_precision: "day" | "month";
  flags: string[];
}
export interface TimelineOut {
  axis: TimelineAxisId;
  axes: TimelineAxis[];
  total: number;
  limit: number;
  offset: number;
  items: Sighting[];
  summary: {
    sightings: number;
    with_event_date: number;
    with_published_date: number;
    with_collected_date: number;
    left_out_no_date: number;
    sightings_with_unread_numeric_dates: number;
    truncated: boolean;
  };
  spans: Record<TimelineAxisId, { first: string | null; last: string | null }>;
  note: string;
}

function graphQuery(base: Record<string, string | number>, f: GraphFilterParams): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(base)) qs.set(k, String(v));
  for (const r of f.relation_type ?? []) qs.append("relation_type", r);
  for (const t of f.subtype ?? []) qs.append("subtype", t);
  for (const v of f.verdict ?? []) qs.append("verdict", v);
  if (f.min_confidence) qs.set("min_confidence", String(f.min_confidence));
  return qs.toString();
}

// ---------------------------------------------------------------- Reports
export interface ReportEvidence {
  id: number;
  document_id: number | null;
  location: { start?: number; end?: number } | null;
  text: string;
  confidence: number;
  extracted_by: string;
}
export interface ReportIndicator {
  id: number;
  subtype: string | null;
  value: string;
  simulated: boolean;
  system_classification: Verdict | null;
  classified_by: string | null;
  evidence_total: number;
  evidence: ReportEvidence[];
}
export interface ReportRelationship {
  id: number;
  relation_type: string;
  explanation: string | null;
  confidence: number;
  src: { id: number | null; type?: string; value?: string };
  dst: { id: number | null; type?: string; value?: string };
  evidence_total: number;
  evidence: ReportEvidence[];
}
export interface ReportSignal {
  id: string;
  rule_id: string;
  rule_version: number;
  rule_name: string;
  score: number;
  cap: number;
  explanation: string;
  does_not_show: string;
  subjects: { id: number; type: string; value: string }[];
  evidence_ids: number[];
  documents_outside_scope: number[];
}
export interface ReportExternal {
  provider: string;
  subtype: string;
  value: string;
  status: string;
  data: Record<string, unknown>;
  source_url: string | null;
  fetched_at: string | null;
  expires_at: string | null;
  requested_by: string | null;
}
export interface ReportAiItem {
  query_id: number;
  question: string;
  answer: string;
  model: string | null;
  citations: number[];
  asked_by: string | null;
  created_at: string | null;
}
export interface ReportVerdict {
  node_id: number;
  subtype: string | null;
  value: string;
  verdict: Verdict;
  reason: string | null;
  evidence_ids: number[];
  set_by: string | null;
  set_at: string | null;
}
export interface ReportTechnique {
  mapping_id: number;
  document_id: number;
  attack_id: string;
  name: string;
  method: string;
  confidence: number;
  quote: string;
  attack_version: string | null;
  decided_by: string | null;
  decided_at: string | null;
}
export interface ReportConclusion {
  id: number;
  text: string;
  evidence_ids: number[];
  author: string;
  created_at: string;
}
export interface ReportSections {
  generated_at: string | null;
  scope: {
    documents: {
      id: number;
      title: string;
      simulated: boolean;
      sha256: string | null;
      published_at: string | null;
      collected_at: string | null;
    }[];
    missing_document_ids: number[];
  };
  observed_facts: {
    description: string;
    indicators: ReportIndicator[];
    indicators_total: number;
    relationships: ReportRelationship[];
    relationships_total: number;
    correlation_signals: ReportSignal[];
    correlation_note: string;
  };
  external_data: { description: string; results: ReportExternal[] };
  ai_assessments: { description: string; items: ReportAiItem[] };
  analyst_conclusions: {
    description: string;
    verdicts: ReportVerdict[];
    accepted_techniques: ReportTechnique[];
    conclusions: ReportConclusion[];
  };
}
export interface ReportSummary {
  id: number;
  title: string;
  status: "draft" | "final";
  document_count: number;
  conclusion_count: number;
  created_by: string | null;
  created_at: string;
  finalized_at: string | null;
}
export interface ReportPage {
  total: number;
  limit: number;
  offset: number;
  items: ReportSummary[];
}
export interface Report {
  id: number;
  title: string;
  status: "draft" | "final";
  document_ids: number[];
  created_by: string | null;
  created_at: string;
  finalized_by: string | null;
  finalized_at: string | null;
  frozen: boolean;
  sections: ReportSections;
}

// ---------------------------------------------------------------- Learning Center
export interface LessonSummary {
  slug: string;
  lab: number;
  title: string;
  summary: string;
}
export interface Lesson extends LessonSummary {
  body: string[];
  key_points: string[];
  common_mistakes: string[];
}
export interface GlossaryItem {
  term: string;
  definition: string;
}
export interface LabSummary {
  number: number;
  slug: string;
  title: string;
  level: string;
  minutes: number;
  objective: string;
  needs: string[];
  loaded: boolean;
}
export interface Lab extends Omit<LabSummary, "loaded"> {
  concepts: string[];
  steps: string[];
  takeaway: string;
  documents: { key: string; title: string; text: string; published_at: string | null }[];
  lesson: string;
  simulated_notice: string;
}
export interface LabCheck {
  id: string;
  expect: string;
  kind: "automatic" | "action";
  status: "pass" | "fail" | "todo";
  observed: string;
}
export interface LabProgress {
  number: number;
  loaded: boolean;
  documents: { key: string; document_id: number | null; title: string | null; status: string | null }[];
  checks: LabCheck[];
  needs: { need: string; met: boolean; message: string }[];
  summary: { total: number; pass: number; fail: number; todo: number; complete: boolean };
}
export interface LabLoaded {
  number: number;
  documents: { key: string; document_id: number; title: string; status: string; processing: string }[];
}

export const api = {
  me: () => request<User>("/me"),
  login: (email: string, password: string) =>
    request<User>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  stats: () => request<DashboardStats>("/dashboard/stats"),
  users: () => request<User[]>("/users"),
  createUser: (email: string, password: string, role: Role) =>
    request<User>("/users", { method: "POST", body: JSON.stringify({ email, password, role }) }),
  updateUser: (id: number, patch: { role?: Role; is_active?: boolean }) =>
    request<User>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  documents: (limit: number, offset: number, status?: string) =>
    request<DocumentPage>(
      `/documents?limit=${limit}&offset=${offset}${status ? `&status=${encodeURIComponent(status)}` : ""}`,
    ),
  document: (id: number) => request<DocumentDetail>(`/documents/${id}`),
  uploadDocument: (file: File, title: string, publishedAt: string) => {
    const form = new FormData();
    form.append("file", file);
    if (title.trim()) form.append("title", title.trim());
    if (publishedAt) form.append("published_at", publishedAt);
    return request<DocumentCreated>("/documents", { method: "POST", body: form });
  },
  ingestUrl: (url: string, title: string) =>
    request<DocumentCreated>("/documents/url", {
      method: "POST",
      body: JSON.stringify({ url, title: title.trim() || null }),
    }),
  deleteDocument: (id: number) => request<DocumentDeleted>(`/documents/${id}`, { method: "DELETE" }),
  loadSamples: () => request<SampleResult[]>("/samples/load", { method: "POST" }),
  iocs: (query: IocQuery) => {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== "") params.set(k, String(v));
    return request<IocPage>(`/iocs?${params.toString()}`);
  },
  ioc: (id: number) => request<IocDetail>(`/iocs/${id}`),
  setVerdict: (id: number, verdict: Verdict, reason: string, evidenceIds: number[]) =>
    request<IocDetail>(`/iocs/${id}/verdict`, {
      method: "PATCH",
      body: JSON.stringify({ verdict, reason: reason.trim() || null, evidence_ids: evidenceIds }),
    }),
  graphNodes: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) qs.set(k, String(v));
    return request<NodePage>(`/graph/nodes?${qs.toString()}`);
  },
  graphNode: (id: number) => request<GraphNode>(`/graph/nodes/${id}`),
  neighbors: (id: number, depth: number, limit: number, f: GraphFilterParams) =>
    request<Graph>(`/graph/nodes/${id}/neighbors?${graphQuery({ depth, limit }, f)}`),
  subgraph: (ids: number[], f: GraphFilterParams) =>
    request<Graph>(`/graph/subgraph?${graphQuery({ node_ids: ids.join(",") }, f)}`),
  edge: (id: number) => request<EdgeDetail>(`/graph/edges/${id}`),
  relationTypes: () => request<RelationType[]>("/graph/relation-types"),
  sharedInfrastructure: (minDocuments: number) =>
    request<SharedInfrastructure>(`/graph/shared-infrastructure?min_documents=${minDocuments}`),
  views: () => request<SavedView[]>("/graph/views"),
  saveView: (name: string, filters: ViewFilters, layout: ViewLayout, overwrite: boolean) =>
    request<SavedView>("/graph/views", {
      method: "POST",
      body: JSON.stringify({ name, filters, layout, overwrite }),
    }),
  loadView: (id: number) => request<LoadedView>(`/graph/views/${id}`),
  deleteView: (id: number) => request<void>(`/graph/views/${id}`, { method: "DELETE" }),
  exportUrl: (format: "json" | "csv", ids: number[] | null, f: GraphFilterParams) =>
    `/api/graph/export?${graphQuery({ format, ...(ids ? { node_ids: ids.join(",") } : {}) }, f)}`,
  attackStatus: () => request<AttackStatus>("/attack/status"),
  attackVersions: () => request<AttackVersion[]>("/attack/versions"),
  attackTactics: () => request<AttackTactic[]>("/attack/tactics"),
  importAttack: (file: File, allowOlder: boolean) => {
    const form = new FormData();
    form.append("file", file);
    return request<AttackImportResult>(`/attack/import${allowOlder ? "?allow_older=true" : ""}`, {
      method: "POST",
      body: form,
    });
  },
  attackTechniques: (params: Record<string, string | number | boolean>) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== "") qs.set(k, String(v));
    return request<AttackTechniquePage>(`/attack/techniques?${qs.toString()}`);
  },
  attackTechnique: (id: string) =>
    request<AttackTechniqueDetail>(`/attack/techniques/${encodeURIComponent(id)}`),
  mappings: (params: Record<string, string | number>) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== "") qs.set(k, String(v));
    return request<MappingPage>(`/attack/mappings?${qs.toString()}`);
  },
  suggestTechniques: (documentId: number) =>
    request<SuggestResult>(`/attack/documents/${documentId}/suggest`, { method: "POST" }),
  decideMapping: (id: number, decision: MappingDecision, note: string) =>
    request<TechniqueMapping>(`/attack/mappings/${id}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, note: note.trim() || null }),
    }),
  enrichmentProviders: () => request<EnrichmentProvider[]>("/enrichment/providers"),
  enrichmentResults: (iocId: number) => request<EnrichmentResult[]>(`/enrichment/iocs/${iocId}`),
  enrich: (iocId: number, provider: string, refresh: boolean) =>
    request<EnrichmentResult>(`/enrichment/iocs/${iocId}`, {
      method: "POST",
      body: JSON.stringify({ provider, refresh }),
    }),
  analyticsRules: () => request<AnalyticsRule[]>("/analytics/rules"),
  analyticsCorrelations: (p: { rule: string; minScore: number; includeSimulated: boolean; limit: number; offset: number }) => {
    const qs = new URLSearchParams({
      min_score: String(p.minScore),
      include_simulated: String(p.includeSimulated),
      limit: String(p.limit),
      offset: String(p.offset),
    });
    if (p.rule) qs.set("rule", p.rule);
    return request<CorrelationsOut>(`/analytics/correlations?${qs.toString()}`);
  },
  analyticsTimeline: (p: { axis: TimelineAxisId; from: string; to: string; order: "asc" | "desc"; limit: number; offset: number }) => {
    const qs = new URLSearchParams({ axis: p.axis, order: p.order, limit: String(p.limit), offset: String(p.offset) });
    if (p.from) qs.set("from", p.from);
    if (p.to) qs.set("to", p.to);
    return request<TimelineOut>(`/analytics/timeline?${qs.toString()}`);
  },
  aiStatus: () => request<AiStatus>("/ai/status"),
  aiAsk: (question: string, documentId: number | null, useAi: boolean) =>
    request<AiAnswer>("/ai/ask", {
      method: "POST",
      body: JSON.stringify({ question, document_id: documentId, use_ai: useAi }),
    }),
  aiSummarize: (documentId: number, useAi: boolean) =>
    request<AiAnswer>(`/ai/summarize/${documentId}?use_ai=${useAi}`, { method: "POST" }),
  aiHistory: (all: boolean) => request<AiHistoryItem[]>(`/ai/history${all ? "?all=true" : ""}`),
  aiQuery: (id: number) => request<AiAnswer>(`/ai/queries/${id}`),
  reports: (limit: number, offset: number, status?: "draft" | "final") =>
    request<ReportPage>(`/reports?limit=${limit}&offset=${offset}${status ? `&status=${status}` : ""}`),
  report: (id: number) => request<Report>(`/reports/${id}`),
  createReport: (title: string, documentIds: number[]) =>
    request<Report>("/reports", { method: "POST", body: JSON.stringify({ title, document_ids: documentIds }) }),
  addConclusion: (id: number, text: string, evidenceIds: number[]) =>
    request<Report>(`/reports/${id}/conclusions`, {
      method: "POST",
      body: JSON.stringify({ text, evidence_ids: evidenceIds }),
    }),
  deleteConclusion: (id: number, conclusionId: number) =>
    request<Report>(`/reports/${id}/conclusions/${conclusionId}`, { method: "DELETE" }),
  finalizeReport: (id: number) => request<Report>(`/reports/${id}/finalize`, { method: "POST" }),
  deleteReport: (id: number) => request<void>(`/reports/${id}`, { method: "DELETE" }),
  reportExportUrl: (id: number, format: "md" | "json") => `/api/reports/${id}/export?format=${format}`,
  lessons: () => request<LessonSummary[]>("/learn/lessons"),
  lesson: (slug: string) => request<Lesson>(`/learn/lessons/${encodeURIComponent(slug)}`),
  glossary: () => request<GlossaryItem[]>("/learn/glossary"),
  labs: () => request<LabSummary[]>("/learn/labs"),
  lab: (n: number) => request<Lab>(`/learn/labs/${n}`),
  loadLab: (n: number) => request<LabLoaded>(`/learn/labs/${n}/load`, { method: "POST" }),
  labProgress: (n: number) => request<LabProgress>(`/learn/labs/${n}/check`),
  audit: (limit: number, offset: number) =>
    request<AuditPage>(`/audit?limit=${limit}&offset=${offset}`),
};
