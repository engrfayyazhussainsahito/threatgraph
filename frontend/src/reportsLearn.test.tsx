import type { ReactElement } from "react";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LabProgress, Report, ReportSections, User } from "./api";
import { AuthProvider } from "./auth";
import LabPage from "./pages/LabPage";
import LearnPage from "./pages/LearnPage";
import ReportDetailPage from "./pages/ReportDetailPage";
import ReportsPage from "./pages/ReportsPage";

type Handler = (body?: unknown) => { status?: number; body?: unknown };

function mockApi(routes: Record<string, Handler>, role: User["role"] = "analyst") {
  const calls: { key: string; body?: unknown }[] = [];
  const me: User = { id: 1, email: `${role}@example.com`, role, is_active: true, created_at: "2026-01-01T00:00:00Z" };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const key = `${(init?.method ?? "GET").toUpperCase()} ${url}`;
      const body = init?.body ? JSON.parse(init.body as string) : undefined;
      calls.push({ key, body });
      if (key === "GET /api/me") return new Response(JSON.stringify(me), { status: 200 });
      const h = routes[key];
      if (!h) return new Response(JSON.stringify({ detail: `unmocked ${key}` }), { status: 500 });
      const r = h(body);
      return new Response(r.status === 204 ? null : JSON.stringify(r.body), { status: r.status ?? 200 });
    }),
  );
  return calls;
}

const ev = (id: number, text: string) => ({
  id, document_id: 7, location: { start: 10, end: 22 }, text, confidence: 0.9, extracted_by: "extractor:v1",
});
const sections = (over: Partial<ReportSections> = {}): ReportSections => ({
  generated_at: "2026-12-03T10:00:00Z",
  scope: {
    documents: [{ id: 7, title: "[SIMULATED] Lab 01", simulated: true, sha256: "ab", published_at: null, collected_at: "2026-12-03T09:00:00Z" }],
    missing_document_ids: [],
  },
  observed_facts: {
    description: "What the selected documents say.",
    indicators: [{
      id: 1, subtype: "ipv4", value: "203.0.113.45", simulated: true, system_classification: "example",
      classified_by: "extractor:v1", evidence_total: 1, evidence: [ev(11, "The loader beacons to 203.0.113.45 <b>now</b>.")],
    }],
    indicators_total: 1, relationships: [], relationships_total: 0, correlation_signals: [],
    correlation_note: "Heuristic: it does not say who operates them.",
  },
  external_data: {
    description: "Third-party data.",
    results: [{ provider: "local-facts", subtype: "ipv4", value: "203.0.113.45", status: "ok", data: { note: "computed locally" },
      source_url: null, fetched_at: "2026-12-03T10:00:00Z", expires_at: "2026-12-04T10:00:00Z", requested_by: "analyst@example.com" }],
  },
  ai_assessments: {
    description: "Model-written, validator-checked.",
    items: [{ query_id: 3, question: "What is 203.0.113.45?", answer: "A beacon target [E11].", model: "test-model-1", citations: [11],
      asked_by: "analyst@example.com", created_at: "2026-12-03T10:00:00Z" }],
  },
  analyst_conclusions: { description: "Decisions by named analysts.", verdicts: [], accepted_techniques: [], conclusions: [] },
  ...over,
});
const report = (over: Partial<Report> = {}): Report => ({
  id: 5, title: "Weekly report", status: "draft", document_ids: [7], created_by: "analyst@example.com",
  created_at: "2026-12-03T09:00:00Z", finalized_by: null, finalized_at: null, frozen: false, sections: sections(), ...over,
});

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

function renderAt(path: string, route: string, el: ReactElement) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>
        <Routes>
          <Route path={route} element={el} />
          <Route path="/reports/:id" element={<p>report opened</p>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe("Report detail", () => {
  it("keeps the four sources in four labelled sections, each saying where it came from", async () => {
    mockApi({ "GET /api/reports/5": () => ({ body: report() }) });
    renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    const obs = await screen.findByRole("region", { name: /1\. Observed facts/ });
    const ext = screen.getByRole("region", { name: /2\. External data/ });
    const ai = screen.getByRole("region", { name: /3\. AI assessments/ });
    const human = screen.getByRole("region", { name: /4\. Analyst conclusions/ });
    expect(within(obs).getByText(/Source: the documents, and deterministic rules/)).toBeInTheDocument();
    expect(within(ext).getByText(/Source: optional third-party providers, cached/)).toBeInTheDocument();
    expect(within(ai).getByText(/Source: the AI assistant/)).toBeInTheDocument();
    expect(within(human).getByText(/Source: named analysts/)).toBeInTheDocument();
    // each kind of content appears only in its own section
    expect(within(obs).getByText(/The loader beacons to 203.0.113.45/)).toBeInTheDocument();
    expect(within(obs).queryByText(/computed locally/)).toBeNull();
    expect(within(ext).getByText("local-facts")).toBeInTheDocument();
    expect(within(ai).getByText(/A beacon target \[E11\]\./)).toBeInTheDocument();
    expect(within(ai).getByText(/AI-generated by test-model-1/)).toBeInTheDocument();
    expect(within(human).queryByText(/A beacon target/)).toBeNull();
    expect(within(obs).getByText("example")).toBeInTheDocument();
    expect(within(obs).getByText(/by rule extractor:v1/)).toBeInTheDocument();
  });

  it("renders imported text as text, never as markup", async () => {
    mockApi({ "GET /api/reports/5": () => ({ body: report() }) });
    const { container } = renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    await screen.findByRole("region", { name: /1\. Observed facts/ });
    expect(screen.getByText(/<b>now<\/b>/)).toBeInTheDocument();
    expect(container.querySelector("blockquote b")).toBeNull();
  });

  it("adds a conclusion only with evidence picked, and sends the picked ids", async () => {
    const calls = mockApi({
      "GET /api/reports/5": () => ({ body: report() }),
      "POST /api/reports/5/conclusions": () => ({ status: 201, body: report() }),
    });
    renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    await screen.findByRole("heading", { name: "Add a conclusion" });
    const add = screen.getByRole("button", { name: "Add conclusion" });
    await userEvent.type(screen.getByLabelText("Conclusion"), "Used for C2.");
    expect(add).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "E11" }));
    expect(add).toBeEnabled();
    await userEvent.click(add);
    const post = calls.find((c) => c.key === "POST /api/reports/5/conclusions");
    expect(post?.body).toEqual({ text: "Used for C2.", evidence_ids: [11] });
  });

  it("finalizes only after confirmation", async () => {
    const calls = mockApi({
      "GET /api/reports/5": () => ({ body: report() }),
      "POST /api/reports/5/finalize": () => ({ body: report({ status: "final", frozen: true }) }),
    });
    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    const btn = await screen.findByRole("button", { name: "Finalize report" });
    await userEvent.click(btn);
    expect(calls.some((c) => c.key === "POST /api/reports/5/finalize")).toBe(false);
    await userEvent.click(btn);
    expect(calls.some((c) => c.key === "POST /api/reports/5/finalize")).toBe(true);
    confirm.mockRestore();
  });

  it("a finalized report is shown as frozen with no editing controls", async () => {
    mockApi({
      "GET /api/reports/5": () => ({
        body: report({ status: "final", frozen: true, finalized_by: "analyst@example.com", finalized_at: "2026-12-03T11:00:00Z" }),
      }),
    });
    renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    expect(await screen.findByText(/Final and frozen: finalized by analyst@example.com/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Finalize report" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Add a conclusion" })).toBeNull();
    expect(screen.getByRole("link", { name: "Export Markdown" })).toHaveAttribute("href", "/api/reports/5/export?format=md");
  });

  it("viewers can read and export but not edit or delete", async () => {
    mockApi({ "GET /api/reports/5": () => ({ body: report() }) }, "viewer");
    renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    await screen.findByRole("region", { name: /1\. Observed facts/ });
    expect(screen.queryByRole("button", { name: "Finalize report" })).toBeNull();
    expect(screen.queryByRole("heading", { name: "Add a conclusion" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete report" })).toBeNull();
    expect(screen.getByRole("link", { name: "Export JSON" })).toBeInTheDocument();
  });

  it("shows the server's refusal when a conclusion is rejected", async () => {
    mockApi({
      "GET /api/reports/5": () => ({ body: report() }),
      "POST /api/reports/5/conclusions": () => ({ status: 422, body: { detail: "evidence ids [9] do not belong to this report's documents" } }),
    });
    renderAt("/reports/5", "/reports/:id", <ReportDetailPage />);
    await screen.findByRole("heading", { name: "Add a conclusion" });
    await userEvent.type(screen.getByLabelText("Conclusion"), "x");
    await userEvent.click(screen.getByRole("button", { name: "E11" }));
    await userEvent.click(screen.getByRole("button", { name: "Add conclusion" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("do not belong to this report's documents");
  });
});

describe("Reports list", () => {
  const docs = { total: 1, limit: 100, offset: 0, items: [{ id: 7, title: "[SIMULATED] Lab 01", simulated: true, status: "processed" }] };
  it("creates a report from the chosen documents and opens it", async () => {
    const calls = mockApi({
      "GET /api/reports?limit=20&offset=0": () => ({ body: { total: 0, limit: 20, offset: 0, items: [] } }),
      "GET /api/documents?limit=100&offset=0&status=processed": () => ({ body: docs }),
      "POST /api/reports": () => ({ status: 201, body: report() }),
    });
    renderAt("/reports", "/reports", <ReportsPage />);
    const create = await screen.findByRole("button", { name: "Create draft report" });
    expect(create).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Title"), "Weekly report");
    await userEvent.click(await screen.findByRole("checkbox"));
    await userEvent.click(create);
    expect(calls.find((c) => c.key === "POST /api/reports")?.body).toEqual({ title: "Weekly report", document_ids: [7] });
    expect(await screen.findByText("report opened")).toBeInTheDocument();
  });

  it("lists reports with their status and hides the form from viewers", async () => {
    mockApi(
      {
        "GET /api/reports?limit=20&offset=0": () => ({
          body: { total: 1, limit: 20, offset: 0, items: [{ id: 5, title: "Weekly report", status: "final", document_count: 1, conclusion_count: 2, created_by: "a@example.com", created_at: "2026-12-03T09:00:00Z", finalized_at: null }] },
        }),
      },
      "viewer",
    );
    renderAt("/reports", "/reports", <ReportsPage />);
    expect(await screen.findByRole("link", { name: "Weekly report" })).toHaveAttribute("href", "/reports/5");
    expect(screen.getByText("final (frozen)")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Create draft report" })).toBeNull();
  });
});

describe("Learning Center", () => {
  it("lists labs, lessons and the glossary", async () => {
    mockApi({
      "GET /api/learn/labs": () => ({ body: [{ number: 8, slug: "attack-mapping", title: "Map text to ATT&CK, then decide", level: "Intermediate", minutes: 15, objective: "Review suggestions.", needs: ["attack"], loaded: true }] }),
      "GET /api/learn/lessons": () => ({ body: [{ slug: "verdicts", lab: 4, title: "Verdicts", summary: "A verdict is a person's decision." }] }),
      "GET /api/learn/glossary": () => ({ body: [{ term: "Provenance", definition: "Where a fact came from." }] }),
    });
    renderAt("/learn", "/learn", <LearnPage />);
    const link = await screen.findByRole("link", { name: /Lab 08: Map text to ATT&CK/ });
    expect(link).toHaveAttribute("href", "/learn/labs/8");
    expect(screen.getByText(/needs an ATT&CK import · loaded/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "lessons" }));
    expect(screen.getByRole("link", { name: "Verdicts" })).toHaveAttribute("href", "/learn/lessons/verdicts");
    await userEvent.click(screen.getByRole("tab", { name: "glossary" }));
    expect(screen.getByText("Provenance")).toBeInTheDocument();
  });
});

describe("Lab page", () => {
  const lab = {
    number: 4, slug: "verdicts", title: "Verdicts need a reason", level: "Intermediate", minutes: 15, objective: "Set a verdict.",
    needs: [], concepts: ["verdicts"], steps: ["Load this lab.", "Set the verdict."], takeaway: "A verdict is a decision.",
    documents: [{ key: "a", title: "[SIMULATED] Lab 04", text: "SIMULATED DATA\nhost 203.0.113.88", published_at: null }],
    lesson: "verdicts", simulated_notice: "All data in this lab is SIMULATED.",
  };
  const progress = (loaded: boolean, status: "todo" | "pass"): LabProgress => ({
    number: 4, loaded,
    documents: [{ key: "a", document_id: loaded ? 7 : null, title: loaded ? "[SIMULATED] Lab 04" : null, status: loaded ? "processed" : null }],
    checks: [
      { id: "start", expect: "Starts as example.", kind: "automatic", status: loaded ? "pass" : "todo", observed: loaded ? "ipv4 203.0.113.88, verdict example" : "load the lab first" },
      { id: "set", expect: "You set a verdict.", kind: "action", status, observed: status === "pass" ? "verdict suspicious set by you" : "still example" },
    ],
    needs: [], summary: { total: 2, pass: loaded ? (status === "pass" ? 2 : 1) : 0, fail: 0, todo: 2, complete: status === "pass" },
  });

  it("loads the lab, then re-checks the real state and reports progress", async () => {
    let state = progress(false, "todo");
    const calls = mockApi({
      "GET /api/learn/labs/4": () => ({ body: lab }),
      "GET /api/learn/labs/4/check": () => ({ body: state }),
      "POST /api/learn/labs/4/load": () => {
        state = progress(true, "todo");
        return { body: { number: 4, documents: [{ key: "a", document_id: 7, title: "[SIMULATED] Lab 04", status: "loaded", processing: "processed" }] } };
      },
    });
    renderAt("/learn/labs/4", "/learn/labs/:n", <LabPage />);
    expect(await screen.findByRole("heading", { name: "Lab 04: Verdicts need a reason" })).toBeInTheDocument();
    expect(screen.getByText(/All data in this lab is SIMULATED/)).toBeInTheDocument();
    expect(await screen.findByText("0 of 2 passed")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Load lab data" }));
    expect(await screen.findByText("1 of 2 passed")).toBeInTheDocument();
    expect(screen.getByText("Observed: ipv4 203.0.113.88, verdict example")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open \[SIMULATED\] Lab 04/ })).toHaveAttribute("href", "/documents/7");
    state = progress(true, "pass");
    await userEvent.click(screen.getByRole("button", { name: "Check my progress" }));
    expect(await screen.findByText("2 of 2 passed — lab complete")).toBeInTheDocument();
    expect(calls.filter((c) => c.key === "POST /api/learn/labs/4/load")).toHaveLength(1);
  });

  it("does not offer to load data to a viewer", async () => {
    mockApi({ "GET /api/learn/labs/4": () => ({ body: lab }), "GET /api/learn/labs/4/check": () => ({ body: progress(false, "todo") }) }, "viewer");
    renderAt("/learn/labs/4", "/learn/labs/:n", <LabPage />);
    await screen.findByRole("heading", { name: /Lab 04/ });
    expect(screen.queryByRole("button", { name: /Load lab data/ })).toBeNull();
    expect(screen.getByText(/an analyst or admin loads the data/)).toBeInTheDocument();
  });

  it("tells the learner when ATT&CK data is missing", async () => {
    mockApi({
      "GET /api/learn/labs/4": () => ({ body: { ...lab, needs: ["attack"] } }),
      "GET /api/learn/labs/4/check": () => ({ body: { ...progress(true, "todo"), needs: [{ need: "attack", met: false, message: "No ATT&CK release is imported. An admin imports one on the ATT&CK page." }] } }),
    });
    renderAt("/learn/labs/4", "/learn/labs/:n", <LabPage />);
    expect(await screen.findByText(/No ATT&CK release is imported/)).toBeInTheDocument();
  });
});
