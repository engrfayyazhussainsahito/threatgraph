import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AttackStatus,
  AttackVersion,
  DocumentDetail,
  EnrichmentProvider,
  EnrichmentResult,
  IocDetail,
  TechniqueMapping,
  User,
} from "./api";
import { AuthProvider } from "./auth";
import AttackPage from "./pages/AttackPage";
import DocumentDetailPage from "./pages/DocumentDetailPage";
import IndicatorDetailPage from "./pages/IndicatorDetailPage";

type Handler = (init?: RequestInit) => { status?: number; body?: unknown };

function mockApi(role: User["role"], routes: Record<string, Handler>) {
  const calls: { key: string; init?: RequestInit }[] = [];
  const me: User = { id: 1, email: `${role}@example.com`, role, is_active: true, created_at: "2026-01-01T00:00:00Z" };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const key = `${(init?.method ?? "GET").toUpperCase()} ${url}`;
      calls.push({ key, init });
      if (key === "GET /api/me") return new Response(JSON.stringify(me), { status: 200 });
      const handler = routes[key];
      if (!handler) return new Response(JSON.stringify({ detail: `unmocked ${key}` }), { status: 500 });
      const { status = 200, body } = handler(init);
      return new Response(body === undefined ? null : JSON.stringify(body), { status });
    }),
  );
  return calls;
}

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>
        <Routes>
          <Route path="/attack" element={<AttackPage />} />
          <Route path="/documents/:id" element={<DocumentDetailPage />} />
          <Route path="/indicators/:id" element={<IndicatorDetailPage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

const version = (over: Partial<AttackVersion> = {}): AttackVersion => ({
  id: 1, domain: "enterprise-att-ck", version: "20.1", spec_version: "3.3.0", bundle_modified: null, sha256: "ab".repeat(32),
  source_name: "enterprise-attack.json", imported_at: "2026-11-29T10:00:00Z", imported_by_email: "admin@example.com",
  is_current: true,
  stats: { added: 867, changed: 0, unchanged: 0, newly_deprecated_or_revoked: 0, no_longer_in_bundle: 0 }, ...over,
});
const loaded = (): AttackStatus => ({
  loaded: true, current: [version()], techniques: 370, subtechniques: 497, inactive: 161, tactics: 15,
  attribution: "Technique data: MITRE ATT&CK®, © The MITRE Corporation, under the ATT&CK Terms of Use",
});
const mapping = (over: Partial<TechniqueMapping> = {}): TechniqueMapping => ({
  id: 5, document_id: 1, document_title: "Loader write-up", document_simulated: false, attack_id: "T1566.001",
  technique_name: "Spearphishing Attachment", status: "suggested", confidence: 0.95, method: "attack_id+name",
  explanation: "The report cites T1566.001 and also names the technique. A mention is not proof the behavior occurred.",
  evidence_text: "Initial access used Spearphishing Attachment (T1566.001).", location: { start: 40, end: 64, mentions: 2 },
  attack_version: "20.1", decided_by_email: null, decided_at: null, note: null, created_at: "2026-11-29T10:00:00Z", ...over,
});
const tactics = [{ shortname: "initial-access", attack_id: "TA0001", name: "Initial Access", domain: "enterprise-att-ck" }];
const page = <T,>(items: T[]) => ({ total: items.length, limit: 25, offset: 0, items });
const base = (): Record<string, Handler> => ({
  "GET /api/attack/status": () => ({ body: loaded() }),
  "GET /api/attack/tactics": () => ({ body: tactics }),
  "GET /api/attack/versions": () => ({ body: [version()] }),
});

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("ATT&CK page", () => {
  it("shows the loaded release, counts and the MITRE attribution", async () => {
    mockApi("viewer", { ...base(), "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([]) }) });
    renderAt("/attack");
    expect(await screen.findByText(/Loaded: enterprise-att-ck 20.1 · 370 techniques, 497 sub-techniques, 15 tactics \(161 deprecated or revoked\)/)).toBeInTheDocument();
    expect(screen.getByText(/© The MITRE Corporation/)).toBeInTheDocument();
    expect(screen.queryByText(/Import an ATT&CK release/)).not.toBeInTheDocument(); // admin only
    expect(await screen.findByText(/Nothing here/)).toBeInTheDocument();
  });

  it("says plainly when nothing is loaded", async () => {
    mockApi("analyst", {
      ...base(),
      "GET /api/attack/status": () => ({ body: { ...loaded(), loaded: false, current: [], techniques: 0, subtechniques: 0, inactive: 0, tactics: 0 } }),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([]) }),
    });
    renderAt("/attack");
    expect(await screen.findByRole("status")).toHaveTextContent("No ATT&CK release is loaded, so no technique suggestions can be made. Ask an admin to import one.");
  });

  it("lists suggestions with confidence, method, the quoted evidence and the not-proof caveat", async () => {
    mockApi("viewer", { ...base(), "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([mapping(), mapping({ id: 6, attack_id: "T1059.001", technique_name: "PowerShell", confidence: 0.3, method: "name" })]) }) });
    renderAt("/attack");
    expect(await screen.findByText("T1566.001", { selector: "span" })).toBeInTheDocument();
    expect(screen.getByText(/confidence 0.95 · ID and name cited · ATT&CK 20.1/)).toBeInTheDocument();
    expect(screen.getByText(/confidence 0.30 · name only/)).toBeInTheDocument();
    expect(screen.getAllByText(/not proof/).length).toBeGreaterThan(0);
    const mark = document.querySelector("mark");
    expect(mark?.textContent).toBe("T1566.001");
    const links = screen.getAllByRole("link", { name: "Loader write-up" });
    expect(links).toHaveLength(2); // one per suggestion
    expect(links[0]).toHaveAttribute("href", "/documents/1");
    expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument(); // viewers cannot decide
  });

  it("an analyst accepts with a note and the list reloads", async () => {
    let status: TechniqueMapping["status"] = "suggested";
    const calls = mockApi("analyst", {
      ...base(),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page(status === "suggested" ? [mapping()] : []) }),
      "POST /api/attack/mappings/5/decision": () => {
        status = "accepted";
        return { body: mapping({ status: "accepted", decided_by_email: "analyst@example.com", decided_at: "2026-11-29T11:00:00Z" }) };
      },
    });
    renderAt("/attack");
    await userEvent.type(await screen.findByLabelText("Note for T1566.001"), "matches section 2");
    await userEvent.click(screen.getByRole("button", { name: "Accept T1566.001" }));
    await waitFor(() => expect(screen.getByText(/Nothing here/)).toBeInTheDocument());
    const post = calls.find((c) => c.key === "POST /api/attack/mappings/5/decision");
    expect(JSON.parse(String(post?.init?.body))).toEqual({ decision: "accept", note: "matches section 2" });
    expect((post?.init?.headers as Headers).get("X-TG-CSRF")).toBe("1");
  });

  it("shows who decided, and offers reopen on a decided mapping", async () => {
    mockApi("analyst", {
      ...base(),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([mapping({ status: "rejected", decided_by_email: "a@example.com", decided_at: "2026-11-29T11:00:00Z", note: "negated in text" })]) }),
    });
    renderAt("/attack");
    expect(await screen.findByText(/rejected by a@example.com/)).toHaveTextContent("“negated in text”");
    expect(screen.getByRole("button", { name: "Reopen T1566.001" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Accept T1566.001" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Reject T1566.001" })).not.toBeInTheDocument();
  });

  it("shows a refused decision's reason", async () => {
    mockApi("analyst", {
      ...base(),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([mapping()]) }),
      "POST /api/attack/mappings/5/decision": () => ({ status: 404, body: { detail: "mapping not found" } }),
    });
    renderAt("/attack");
    await userEvent.click(await screen.findByRole("button", { name: "Reject T1566.001" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("mapping not found");
  });

  it("an admin imports a file and sees the outcome; a duplicate is reported as unchanged", async () => {
    const calls = mockApi("admin", {
      ...base(),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([]) }),
      "POST /api/attack/import": () => ({ body: { created: true, version: version() } }),
    });
    renderAt("/attack");
    const file = new File(["{}"], "enterprise-attack.json", { type: "application/json" });
    await userEvent.upload(await screen.findByLabelText("ATT&CK STIX bundle"), file);
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText("Imported ATT&CK 20.1: 867 added, 0 changed, 0 unchanged.")).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/attack/import");
    expect(post?.init?.body).toBeInstanceOf(FormData);
  });

  it("passes allow_older only when ticked and shows the refusal", async () => {
    const calls = mockApi("admin", {
      ...base(),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([]) }),
      "POST /api/attack/import?allow_older=true": () => ({ status: 409, body: { detail: "older release" } }),
    });
    renderAt("/attack");
    await userEvent.upload(await screen.findByLabelText("ATT&CK STIX bundle"), new File(["{}"], "x.json"));
    await userEvent.click(screen.getByLabelText(/allow an older release/));
    await userEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText("older release")).toBeInTheDocument();
    expect(calls.some((c) => c.key === "POST /api/attack/import?allow_older=true")).toBe(true);
  });

  it("browses techniques by search and opens the description", async () => {
    mockApi("viewer", {
      ...base(),
      "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([]) }),
      "GET /api/attack/techniques?subtechniques=true&include_inactive=false&limit=25&offset=0": () => ({
        body: page([{ attack_id: "T1566", name: "Phishing", domain: "enterprise-att-ck", tactics: ["initial-access"], platforms: ["Linux"], is_subtechnique: false, parent_attack_id: null, deprecated: false, revoked: false, is_current: true, url: "https://attack.mitre.org/techniques/T1566", object_version: "1.0", modified: null }]),
      }),
      "GET /api/attack/techniques/T1566": () => ({ body: { attack_id: "T1566", name: "Phishing", description: "Adversaries send messages.", platforms: ["Linux"], accepted_documents: 2, suggested_documents: 1, tactics: ["initial-access"], domain: "enterprise-att-ck", is_subtechnique: false, parent_attack_id: null, deprecated: false, revoked: false, is_current: true, url: "https://attack.mitre.org/techniques/T1566", object_version: "1.0", modified: null } }),
    });
    renderAt("/attack");
    await userEvent.click(await screen.findByRole("tab", { name: "Techniques" }));
    const table = await screen.findByRole("table");
    expect(within(table).getByText("Initial Access")).toBeInTheDocument(); // tactic shown by name, not slug
    await userEvent.click(within(table).getByRole("button", { name: "Phishing" }));
    expect(await screen.findByText("Adversaries send messages.")).toBeInTheDocument();
    expect(screen.getByText(/accepted in 2 document\(s\), suggested in 1/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Official ATT&CK page" })).toHaveAttribute("rel", "noreferrer noopener");
  });

  it("versions tab shows the history with what changed", async () => {
    mockApi("viewer", { ...base(), "GET /api/attack/mappings?status=suggested&limit=25&offset=0": () => ({ body: page([]) }) });
    renderAt("/attack");
    await userEvent.click(await screen.findByRole("tab", { name: "Versions" }));
    expect(screen.getByText("20.1 (current)")).toBeInTheDocument();
    expect(screen.getByText(/867 added · 0 changed · 0 unchanged/)).toBeInTheDocument();
  });
});

describe("document page: ATT&CK section", () => {
  const detail = (): DocumentDetail => ({
    id: 1, title: "Loader write-up", source_type: "upload", source_ref: null, sha256: "a".repeat(64), mime: "text/plain", size: 10,
    kind: "text", status: "processed", error: null, simulated: false, published_at: null, collected_at: "2026-11-20T00:00:00Z",
    submitted_by_email: "x@example.com", indicator_count: 0, log: [], extraction: null, text_length: 5, text_preview: "hello",
  });

  it("lists this document's mappings and lets an analyst re-run suggestions", async () => {
    const calls = mockApi("analyst", {
      "GET /api/documents/1": () => ({ body: detail() }),
      "GET /api/attack/mappings?document_id=1&limit=200": () => ({ body: page([mapping()]) }),
      "POST /api/attack/documents/1/suggest": () => ({ body: { created: 0, refreshed: 1, kept_decisions: 2, ignored: [{ what: "T9999", reason: "not an ATT&CK ID in the loaded release" }], truncated: false, attack_version: "20.1" } }),
    });
    renderAt("/documents/1");
    expect(await screen.findByText("ATT&CK techniques (1)")).toBeInTheDocument();
    expect(screen.queryByText(/In Loader write-up/)).not.toBeInTheDocument(); // the page is already about that document
    await userEvent.click(screen.getByRole("button", { name: "Suggest techniques" }));
    expect(await screen.findByRole("status")).toHaveTextContent("0 new, 1 refreshed, 2 analyst decision(s) kept. Ignored: T9999 (not an ATT&CK ID in the loaded release).");
    expect(calls.filter((c) => c.key === "GET /api/attack/mappings?document_id=1&limit=200")).toHaveLength(2);
  });

  it("viewers see the suggestions but have no suggest or decision buttons", async () => {
    mockApi("viewer", {
      "GET /api/documents/1": () => ({ body: detail() }),
      "GET /api/attack/mappings?document_id=1&limit=200": () => ({ body: page([mapping()]) }),
    });
    renderAt("/documents/1");
    expect(await screen.findByText("T1566.001", { selector: "span" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Suggest techniques" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Accept/ })).not.toBeInTheDocument();
  });
});

describe("indicator page: enrichment panel", () => {
  const ioc = (): IocDetail => ({
    id: 7, type: "ioc", subtype: "ipv4", value: "45.67.89.10", verdict: "unknown", tags: [], simulated: false, first_seen: null, last_seen: null,
    evidence_count: 0, document_count: 0, verdict_reason: null, verdict_evidence_ids: [], verdict_set_by: null, verdict_set_at: null, evidence_total: 0, evidence: [],
  });
  const local: EnrichmentProvider = { name: "local-facts", label: "Local facts (offline)", available: true, unavailable_reason: null, sends_data_to_third_party: false, subtypes: ["ipv4"], rate_per_minute: 600, cache_hours: 24, attribution: "Computed locally." };
  const vt: EnrichmentProvider = { name: "virustotal", label: "VirusTotal", available: true, unavailable_reason: null, sends_data_to_third_party: true, subtypes: ["ipv4", "sha256"], rate_per_minute: 4, cache_hours: 24, attribution: "Data from VirusTotal." };
  const vtOff: EnrichmentProvider = { ...vt, available: false, unavailable_reason: "not configured (set TG_VIRUSTOTAL_API_KEY)" };
  const result = (over: Partial<EnrichmentResult> = {}): EnrichmentResult => ({
    provider: "virustotal", label: "VirusTotal", kind: "external data", status: "ok", data: { analysis_stats: { malicious: 3 }, reputation: -4 },
    source_url: "https://www.virustotal.com/gui/ip-address/45.67.89.10", fetched_at: "2026-11-29T10:00:00Z", expires_at: "2026-11-30T10:00:00Z",
    stale: false, cached: false, requested_by: "analyst@example.com", attribution: "Data from VirusTotal.",
    note: "External data. It does not set or change the indicator's verdict.", ...over,
  });

  it("labels results as external data with source, time and the no-verdict note", async () => {
    mockApi("viewer", {
      "GET /api/iocs/7": () => ({ body: ioc() }),
      "GET /api/enrichment/providers": () => ({ body: [local, vt] }),
      "GET /api/enrichment/iocs/7": () => ({ body: [result()] }),
    });
    renderAt("/indicators/7");
    expect(await screen.findByText("external data")).toBeInTheDocument();
    expect(screen.getByText(/does not set or change the indicator's verdict/)).toBeInTheDocument();
    expect(screen.getByText("reputation")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open at the provider" })).toHaveAttribute("rel", "noreferrer noopener");
    expect(screen.queryByRole("button", { name: /Look up|Refresh/ })).not.toBeInTheDocument(); // viewers only read
  });

  it("an analyst sees the third-party warning, and an unconfigured provider is disabled with the reason", async () => {
    mockApi("analyst", {
      "GET /api/iocs/7": () => ({ body: ioc() }),
      "GET /api/enrichment/providers": () => ({ body: [local, vtOff] }),
      "GET /api/enrichment/iocs/7": () => ({ body: [] }),
    });
    renderAt("/indicators/7");
    const button = await screen.findByRole("button", { name: "Look up with VirusTotal" });
    expect(button).toBeDisabled();
    expect(screen.getByText(/unavailable: not configured \(set TG_VIRUSTOTAL_API_KEY\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Look up with Local facts (offline)" })).toBeEnabled();
    expect(screen.getByText("No enrichment results stored for this indicator.")).toBeInTheDocument();
  });

  it("looks up, shows the result, then offers refresh; errors are shown with the provider's name", async () => {
    let fail = false;
    const calls = mockApi("analyst", {
      "GET /api/iocs/7": () => ({ body: ioc() }),
      "GET /api/enrichment/providers": () => ({ body: [vt] }),
      "GET /api/enrichment/iocs/7": () => ({ body: [] }),
      "POST /api/enrichment/iocs/7": () => (fail ? { status: 429, body: { detail: "VirusTotal is limited to 4 lookups per minute; try again shortly" } } : { body: result() }),
    });
    renderAt("/indicators/7");
    expect(await screen.findByText(/sends this value to a third party · 4\/min limit/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Look up with VirusTotal" }));
    expect(await screen.findByText("external data")).toBeInTheDocument();
    expect(JSON.parse(String(calls.find((c) => c.key === "POST /api/enrichment/iocs/7")?.init?.body))).toEqual({ provider: "virustotal", refresh: false });
    fail = true;
    await userEvent.click(screen.getByRole("button", { name: "Refresh VirusTotal" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("VirusTotal: VirusTotal is limited to 4 lookups per minute");
    expect(screen.getByText("external data")).toBeInTheDocument(); // the earlier result stays
  });

  it("flags stale cache entries and explains that not-found is not benign", async () => {
    mockApi("viewer", {
      "GET /api/iocs/7": () => ({ body: ioc() }),
      "GET /api/enrichment/providers": () => ({ body: [vt] }),
      "GET /api/enrichment/iocs/7": () => ({ body: [result({ stale: true, status: "not_found", data: {} })] }),
    });
    renderAt("/indicators/7");
    expect(await screen.findByText("stale (cache expired)")).toBeInTheDocument();
    expect(screen.getByText(/That does not make it benign/)).toBeInTheDocument();
  });
});
