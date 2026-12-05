import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DocumentDetail, DocumentItem, EvidenceItem, IocDetail, IocItem, User } from "./api";
import { AuthProvider } from "./auth";
import DocumentDetailPage from "./pages/DocumentDetailPage";
import DocumentsPage from "./pages/DocumentsPage";
import IndicatorDetailPage from "./pages/IndicatorDetailPage";
import IndicatorsPage from "./pages/IndicatorsPage";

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
      // the indicator page also loads enrichment data; these tests are not about it
      if (key === "GET /api/enrichment/providers" || key.startsWith("GET /api/enrichment/iocs/"))
        return new Response("[]", { status: 200 });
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
          <Route path="/documents" element={<DocumentsPage />} />
          <Route path="/documents/:id" element={<DocumentDetailPage />} />
          <Route path="/indicators" element={<IndicatorsPage />} />
          <Route path="/indicators/:id" element={<IndicatorDetailPage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

const doc = (over: Partial<DocumentItem> = {}): DocumentItem => ({
  id: 1, title: "Loader write-up", source_type: "upload", source_ref: null, sha256: "a".repeat(64), mime: "text/plain",
  size: 100, kind: "text", status: "processed", error: null, simulated: false, published_at: null,
  collected_at: "2026-11-20T00:00:00Z", submitted_by_email: "analyst@example.com", indicator_count: 3, ...over,
});
const page = <T,>(items: T[]) => ({ total: items.length, limit: 20, offset: 0, items });
const ioc = (over: Partial<IocItem> = {}): IocItem => ({
  id: 7, type: "ioc", subtype: "ipv4", value: "203.0.113.45", verdict: "example", tags: [], simulated: false,
  first_seen: null, last_seen: null, evidence_count: 1, document_count: 1, ...over,
});
const evidence = (id: number, text: string, raw: string): EvidenceItem => ({
  id, document_id: 1, document_title: "Loader write-up", location: { raw, start: 3, end: 3 + raw.length },
  evidence_text: text, confidence: 0.95, extracted_by: "extractor:v1", created_at: "2026-11-20T00:00:00Z",
});
const iocDetail = (over: Partial<IocDetail> = {}): IocDetail => ({
  ...ioc({ verdict: "unknown" }), verdict_reason: null, verdict_evidence_ids: [], verdict_set_by: null, verdict_set_at: null,
  evidence_total: 2, evidence: [evidence(11, "at 203.0.113.45 the C2", "203.0.113.45"), evidence(12, "also 203.0.113.45 again", "203.0.113.45")], ...over,
});

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("documents page", () => {
  it("lists documents with status and SIMULATED labels; viewers get no upload forms", async () => {
    mockApi("viewer", {
      "GET /api/documents?limit=20&offset=0": () => ({
        body: page([doc(), doc({ id: 2, title: "[SIMULATED] sample", simulated: true }), doc({ id: 3, title: "bad", status: "failed" })]),
      }),
    });
    renderAt("/documents");
    expect(await screen.findByRole("link", { name: "Loader write-up" })).toHaveAttribute("href", "/documents/1");
    expect(screen.getAllByText("SIMULATED")).toHaveLength(1);
    expect(within(screen.getByRole("table")).getByText("failed")).toBeInTheDocument();
    expect(screen.queryByLabelText("Report file")).not.toBeInTheDocument();
    expect(screen.queryByText(/Load SIMULATED sample/)).not.toBeInTheDocument();
  });

  it("shows an honest empty state", async () => {
    mockApi("analyst", { "GET /api/documents?limit=20&offset=0": () => ({ body: page([]) }) });
    renderAt("/documents");
    expect(await screen.findByText(/No documents yet/)).toBeInTheDocument();
  });

  it("uploads a file with the CSRF header and reports a duplicate without claiming it was reprocessed", async () => {
    const calls = mockApi("analyst", {
      "GET /api/documents?limit=20&offset=0": () => ({ body: page([]) }),
      "POST /api/documents": () => ({ status: 202, body: { ...doc({ id: 9 }), duplicate: true } }),
    });
    renderAt("/documents");
    const input = await screen.findByLabelText("Report file");
    await userEvent.upload(input, new File(["hi 198.51.100.1"], "r.txt", { type: "text/plain" }));
    await userEvent.click(screen.getByRole("button", { name: "Upload" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Already ingested as document #9");
    const post = calls.find((c) => c.key === "POST /api/documents")!;
    expect(post.init?.body).toBeInstanceOf(FormData);
    expect(new Headers(post.init?.headers).get("X-TG-CSRF")).toBe("1");
    expect(new Headers(post.init?.headers).has("Content-Type")).toBe(false); // browser sets the multipart boundary
  });

  it("shows the server's rejection message for a bad upload", async () => {
    mockApi("analyst", {
      "GET /api/documents?limit=20&offset=0": () => ({ body: page([]) }),
      "POST /api/documents": () => ({ status: 415, body: { detail: "file content does not match its extension" } }),
    });
    renderAt("/documents");
    await userEvent.upload(await screen.findByLabelText("Report file"), new File(["MZ"], "evil.txt"));
    await userEvent.click(screen.getByRole("button", { name: "Upload" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("does not match its extension");
  });

  it("queues a URL fetch and lets only admins load samples", async () => {
    const calls = mockApi("admin", {
      "GET /api/documents?limit=20&offset=0": () => ({ body: page([]) }),
      "POST /api/documents/url": () => ({ status: 202, body: { ...doc({ id: 4, status: "pending" }), duplicate: false } }),
      "POST /api/samples/load": () => ({
        body: [{ document_id: 1, title: "a", status: "processed", detail: "" }, { document_id: 2, title: "b", status: "skipped", detail: "" }],
      }),
    });
    renderAt("/documents");
    await userEvent.type(await screen.findByLabelText("Report URL"), "https://example.com/report");
    await userEvent.click(screen.getByRole("button", { name: "Fetch" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Fetching queued as document #4");
    expect(JSON.parse(calls.find((c) => c.key === "POST /api/documents/url")!.init!.body as string).url).toBe("https://example.com/report");
    await userEvent.click(screen.getByRole("button", { name: /Load SIMULATED sample reports/ }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("1 loaded, 1 already present"));
  });
});

describe("document detail", () => {
  const detail = (over: Partial<DocumentDetail> = {}): DocumentDetail => ({
    ...doc(), log: [{ id: 1, stage: "load", outcome: "ok", detail: null, timestamp: "2026-11-20T00:00:00Z" },
      { id: 2, stage: "extract_iocs", outcome: "warn", detail: "something odd", timestamp: "2026-11-20T00:00:00Z" }],
    extraction: { unique_by_type: { ipv4: 2 }, suppressed: [{ raw: "2.4.1.7", start: 1, end: 8, reason: "version-like", type_guess: "ipv4" }] },
    text_length: 50, text_preview: "<img src=x onerror=alert(1)> 198.51.100.1", ...over,
  });

  it("shows log, skipped candidates, and renders untrusted text as plain text", async () => {
    mockApi("viewer", { "GET /api/documents/1": () => ({ body: detail() }) });
    const { container } = renderAt("/documents/1");
    expect(await screen.findByText("something odd", { exact: false })).toBeInTheDocument();
    expect(screen.getByText("2.4.1.7")).toBeInTheDocument();
    expect(screen.getByText(/version-like/)).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull(); // markup in the document is shown, never rendered
    expect(screen.getByText(/onerror=alert\(1\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Delete document/ })).not.toBeInTheDocument();
  });

  it("shows the failure reason", async () => {
    mockApi("viewer", { "GET /api/documents/1": () => ({ body: detail({ status: "failed", error: "PDF could not be read", indicator_count: 0 }) }) });
    renderAt("/documents/1");
    expect(await screen.findByRole("alert")).toHaveTextContent("PDF could not be read");
  });

  it("requires an explicit confirmation before an admin deletes, then reports the effect", async () => {
    const calls = mockApi("admin", {
      "GET /api/documents/1": () => ({ body: detail() }),
      "DELETE /api/documents/1": () => ({ body: { document_id: 1, evidence_deleted: 4, indicators_deleted: 2, verdicts_reset: 1 } }),
      "GET /api/documents?limit=20&offset=0": () => ({ body: page([]) }),
    });
    renderAt("/documents/1");
    await userEvent.click(await screen.findByRole("button", { name: /Delete document/ }));
    expect(calls.some((c) => c.key.startsWith("DELETE"))).toBe(false);
    await userEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    expect(calls.some((c) => c.key === "DELETE /api/documents/1")).toBe(true);
  });
});

describe("indicators page", () => {
  it("lists indicators with verdicts and filters through the API", async () => {
    const calls = mockApi("viewer", {
      "GET /api/iocs?sort=recent&limit=25&offset=0": () => ({ body: page([ioc(), ioc({ id: 8, value: "evil.example.net", subtype: "domain", verdict: "unknown", simulated: true })]) }),
      "GET /api/iocs?verdict=example&sort=recent&limit=25&offset=0": () => ({ body: page([ioc()]) }),
    });
    renderAt("/indicators");
    expect(await screen.findByRole("link", { name: "203.0.113.45" })).toHaveAttribute("href", "/indicators/7");
    expect(screen.getByText("SIMULATED")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Verdict"), "example");
    await waitFor(() => expect(screen.queryByText("evil.example.net")).not.toBeInTheDocument());
    expect(calls.some((c) => c.key === "GET /api/iocs?verdict=example&sort=recent&limit=25&offset=0")).toBe(true);
  });

  it("explains the empty state", async () => {
    mockApi("viewer", { "GET /api/iocs?sort=recent&limit=25&offset=0": () => ({ body: page([]) }) });
    renderAt("/indicators");
    expect(await screen.findByText(/No indicators match/)).toBeInTheDocument();
  });
});

describe("indicator detail", () => {
  it("shows every evidence item with its source and highlights the matched text", async () => {
    mockApi("viewer", { "GET /api/iocs/7": () => ({ body: iocDetail() }) });
    const { container } = renderAt("/indicators/7");
    expect(await screen.findByRole("heading", { name: "203.0.113.45" })).toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: "Loader write-up" })).toHaveLength(2);
    expect(container.querySelectorAll("mark")).toHaveLength(2);
    expect(screen.getAllByText(/extractor:v1/)).toHaveLength(2);
    expect(screen.queryByText("Set verdict")).not.toBeInTheDocument(); // viewers cannot edit
  });

  it("surfaces the server's refusal to mark malicious without evidence", async () => {
    mockApi("analyst", {
      "GET /api/iocs/7": () => ({ body: iocDetail() }),
      "PATCH /api/iocs/7/verdict": () => ({ status: 422, body: { detail: "a malicious verdict needs evidence citing at least one" } }),
    });
    renderAt("/indicators/7");
    await userEvent.selectOptions(await screen.findByLabelText("Verdict"), "malicious");
    await userEvent.type(screen.getByLabelText("Reason"), "looks bad");
    await userEvent.click(screen.getByRole("button", { name: "Save verdict" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("citing at least one");
  });

  it("sends exactly the ticked evidence ids when marking malicious", async () => {
    const calls = mockApi("analyst", {
      "GET /api/iocs/7": () => ({ body: iocDetail() }),
      "PATCH /api/iocs/7/verdict": () => ({
        body: iocDetail({ verdict: "malicious", verdict_reason: "named as C2", verdict_evidence_ids: [12], verdict_set_by: "analyst@example.com", verdict_set_at: "2026-11-20T00:00:00Z" }),
      }),
    });
    renderAt("/indicators/7");
    await userEvent.selectOptions(await screen.findByLabelText("Verdict"), "malicious");
    await userEvent.type(screen.getByLabelText("Reason"), "named as C2");
    await userEvent.click(screen.getByLabelText("Cite evidence 12"));
    await userEvent.click(screen.getByRole("button", { name: "Save verdict" }));
    await waitFor(() => expect(screen.getByText(/set by analyst@example.com/)).toBeInTheDocument());
    const patch = calls.find((c) => c.key === "PATCH /api/iocs/7/verdict")!;
    expect(JSON.parse(patch.init!.body as string)).toEqual({ verdict: "malicious", reason: "named as C2", evidence_ids: [12] });
    expect(within(screen.getByRole("heading", { level: 1 }).parentElement!).getByText("malicious")).toBeInTheDocument();
  });
});
