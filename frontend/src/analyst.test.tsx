import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AiAnswer, AiEvidence, AiStatus, DocumentDetail, User } from "./api";
import { AuthProvider } from "./auth";
import AnalystPage from "./pages/AnalystPage";
import DocumentDetailPage from "./pages/DocumentDetailPage";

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
          <Route path="/analyst" element={<AnalystPage />} />
          <Route path="/documents/:id" element={<DocumentDetailPage />} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}

const status = (over: Partial<AiStatus> = {}): AiStatus => ({
  ai_available: false, model: null, sends_data_to_third_party: false,
  unavailable_reason: "not configured (set TG_ANTHROPIC_API_KEY)", rate_limit_per_minute: 10, prompt_version: "1", ...over,
});
const configured = () => status({ ai_available: true, model: "Anthropic claude-sonnet-5-5", sends_data_to_third_party: true, unavailable_reason: null });

const ev = (over: Partial<AiEvidence> = {}): AiEvidence => ({
  ref: "E1", evidence_id: 1, kind: "indicator", subject: "ipv4 203.0.113.45", text: "The loader beacons to 203.0.113.45 every hour.",
  node_id: 3, edge_id: null, document_id: 7, document_title: "Loader report", simulated: true, confidence: 0.9, verdict: "example",
  note: null, cited: false, ...over,
});
const answer = (over: Partial<AiAnswer> = {}): AiAnswer => ({
  id: 11, question: "what is 203.0.113.45", mode: "extractive", ai_generated: false, label: "Retrieved evidence (no AI)", model: null,
  answer: "[E1] ipv4 203.0.113.45: “The loader beacons to 203.0.113.45 every hour.”", refused: false, refusal_reason: null,
  citations: [1], evidence: [ev({ cited: true })], removed_sentences: [], notes: [], matched: ["ipv4 203.0.113.45"],
  disclaimer: "No AI model wrote this. It lists the stored evidence that best matches the question, quoted as it appears in the documents.",
  created_at: "2026-12-01T08:00:00Z", ...over,
});
const docs = { total: 1, limit: 100, offset: 0, items: [{ id: 7, title: "Loader report", source_type: "upload", source_ref: null, sha256: null, mime: null, size: 1, kind: "text", status: "processed", error: null, simulated: true, published_at: null, collected_at: "2026-11-20T00:00:00Z", submitted_by_email: null, indicator_count: 1 }] };
const base = (st: AiStatus = status()): Record<string, Handler> => ({
  "GET /api/ai/status": () => ({ body: st }),
  "GET /api/documents?limit=100&offset=0": () => ({ body: docs }),
  "GET /api/ai/history": () => ({ body: [] }),
});

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

async function ask(text: string) {
  await userEvent.type(await screen.findByLabelText("Question"), text);
  await userEvent.click(screen.getByRole("button", { name: "Ask" }));
}

describe("Analyst page", () => {
  it("is for analysts and admins only, and makes no AI request for a viewer", async () => {
    const calls = mockApi("viewer", base());
    renderAt("/analyst");
    expect(await screen.findByText(/available to analysts and admins/)).toBeInTheDocument();
    expect(calls.some((c) => c.key.includes("/api/ai/ask"))).toBe(false);
  });

  it("says plainly when no model is configured and disables the AI switch", async () => {
    mockApi("analyst", base());
    renderAt("/analyst");
    expect(await screen.findByText(/No AI model is available \(not configured \(set TG_ANTHROPIC_API_KEY\)\)/)).toBeInTheDocument();
    expect(screen.getByLabelText("Use the AI model")).toBeDisabled();
    expect(screen.getByLabelText("Use the AI model")).not.toBeChecked();
  });

  it("warns that evidence is sent to the provider when a model is configured", async () => {
    mockApi("analyst", base(configured()));
    renderAt("/analyst");
    expect(await screen.findByText(/AI model configured: Anthropic claude-sonnet-5-5/)).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("the matching evidence text and your question are sent to that provider");
    expect(screen.getByLabelText("Use the AI model")).toBeChecked();
  });

  it("an evidence-only answer is labelled as such and shows the quoted evidence with its source", async () => {
    const calls = mockApi("analyst", { ...base(), "POST /api/ai/ask": () => ({ body: answer() }) });
    renderAt("/analyst");
    await ask("what is 203.0.113.45");
    const card = await screen.findByRole("region", { name: "Answer" });
    expect(within(card).getByText("Retrieved evidence (no AI)")).toBeInTheDocument();
    expect(within(card).queryByText("AI-generated answer")).not.toBeInTheDocument();
    expect(within(card).getByText(/No AI model wrote this/)).toBeInTheDocument();
    expect(within(card).getByText("The loader beacons to 203.0.113.45 every hour.", { selector: "blockquote" })).toBeInTheDocument();
    expect(within(card).getByRole("link", { name: "Loader report" })).toHaveAttribute("href", "/documents/7");
    expect(within(card).getByText("SIMULATED")).toBeInTheDocument();
    const post = calls.find((c) => c.key === "POST /api/ai/ask");
    expect(JSON.parse(String(post?.init?.body))).toEqual({ question: "what is 203.0.113.45", document_id: null, use_ai: false });
    expect((post?.init?.headers as Headers).get("X-TG-CSRF")).toBe("1");
  });

  it("an AI answer is labelled, names the model, and its citations jump to the evidence", async () => {
    mockApi("analyst", {
      ...base(configured()),
      "POST /api/ai/ask": () => ({
        body: answer({
          mode: "ai", ai_generated: true, label: "AI-generated answer", model: "claude-sonnet-5-5",
          answer: "The report says the loader beacons hourly [E1]. A second host is listed [E2, E3].",
          disclaimer: "AI-generated from the cited evidence items. Check each citation before relying on it.",
          evidence: [ev({ cited: true }), ev({ ref: "E2", evidence_id: 2, subject: "domain update.example.org", text: "update.example.org hosts the stage.", cited: true }), ev({ ref: "E3", evidence_id: 3, subject: "ipv4 198.51.100.7", text: "staging page", cited: false })],
        }),
      }),
    });
    renderAt("/analyst");
    await ask("what is 203.0.113.45");
    const card = await screen.findByRole("region", { name: "Answer" });
    expect(within(card).getByText("AI-generated answer")).toBeInTheDocument();
    expect(within(card).getByText("model: claude-sonnet-5-5")).toBeInTheDocument();
    expect(within(card).getByText(/Check each citation before relying on it/)).toBeInTheDocument();
    for (const id of [1, 2, 3]) expect(within(card).getByRole("button", { name: `Show evidence E${id}` })).toBeInTheDocument();
    expect(within(card).getAllByText("cited")).toHaveLength(2); // E3 was shown to the model but not cited
    const target = document.getElementById("ev-2") as HTMLElement;
    const focus = vi.spyOn(target, "focus");
    await userEvent.click(within(card).getByRole("button", { name: "Show evidence E2" }));
    expect(focus).toHaveBeenCalled();
  });

  it("renders model text as plain text: markup and links in an answer are never live", async () => {
    mockApi("analyst", {
      ...base(configured()),
      "POST /api/ai/ask": () => ({
        body: answer({ mode: "ai", ai_generated: true, label: "AI-generated answer", model: "m", answer: '<img src=x onerror=alert(1)> <a href="http://evil.test">click</a> [E1]' }),
      }),
    });
    renderAt("/analyst");
    await ask("anything here");
    const card = await screen.findByRole("region", { name: "Answer" });
    expect(card.querySelector("img")).toBeNull();
    expect(card.querySelector("a[href='http://evil.test']")).toBeNull();
    expect(within(card).getByText(/<img src=x onerror=alert\(1\)>/)).toBeInTheDocument();
  });

  it("lists sentences the validator removed, with the reason", async () => {
    mockApi("analyst", {
      ...base(configured()),
      "POST /api/ai/ask": () => ({
        body: answer({
          mode: "ai", ai_generated: true, label: "AI-generated answer", model: "m", answer: "Seen once [E1].",
          notes: ["1 sentence(s) from the model were removed: the evidence did not support them."],
          removed_sentences: [{ sentence: "It is malicious and attributed to APT29.", reason: "states a verdict the evidence does not give" }],
        }),
      }),
    });
    renderAt("/analyst");
    await ask("what is it");
    expect(await screen.findByText(/1 sentence\(s\) discarded because the evidence did not support them/)).toBeInTheDocument();
    expect(screen.getByText("It is malicious and attributed to APT29.")).toBeInTheDocument();
    expect(screen.getByText("states a verdict the evidence does not give")).toBeInTheDocument();
    expect(screen.getByText(/1 sentence\(s\) from the model were removed/)).toBeInTheDocument();
  });

  it("a refusal says why and shows no answer text", async () => {
    mockApi("analyst", {
      ...base(),
      "POST /api/ai/ask": () => ({
        body: answer({
          mode: "refused", label: "No answer", answer: "", citations: [], evidence: [], matched: [],
          refused: true, refusal_reason: "No stored evidence in this database matches the question, so there is nothing to answer from.",
          disclaimer: "Nothing was sent to any model.",
        }),
      }),
    });
    renderAt("/analyst");
    await ask("who is behind this");
    const card = await screen.findByRole("region", { name: "Answer" });
    expect(within(card).getByText("No answer")).toBeInTheDocument();
    expect(within(card).getByRole("status")).toHaveTextContent("nothing to answer from");
    expect(within(card).getByText("Nothing was sent to any model.")).toBeInTheDocument();
    expect(within(card).queryByText(/Evidence retrieved/)).not.toBeInTheDocument();
  });

  it("sends the chosen document scope and the AI switch", async () => {
    const calls = mockApi("analyst", { ...base(configured()), "POST /api/ai/ask": () => ({ body: answer() }) });
    renderAt("/analyst");
    await userEvent.selectOptions(await screen.findByLabelText("Limit to document"), "7");
    await ask("what is 203.0.113.45");
    await screen.findByRole("region", { name: "Answer" });
    const post = calls.find((c) => c.key === "POST /api/ai/ask");
    expect(JSON.parse(String(post?.init?.body))).toEqual({ question: "what is 203.0.113.45", document_id: 7, use_ai: true });
  });

  it("shows the rate-limit message from the server", async () => {
    mockApi("analyst", { ...base(), "POST /api/ai/ask": () => ({ status: 429, body: { detail: "limit of 10 questions per minute reached" } }) });
    renderAt("/analyst");
    await ask("what is 203.0.113.45");
    expect(await screen.findByRole("alert")).toHaveTextContent("limit of 10 questions per minute reached");
  });

  it("does not submit a too-short question", async () => {
    mockApi("analyst", base());
    renderAt("/analyst");
    await userEvent.type(await screen.findByLabelText("Question"), "hi");
    expect(screen.getByRole("button", { name: "Ask" })).toBeDisabled();
  });

  it("reopens a past question from the history", async () => {
    const calls = mockApi("analyst", {
      ...base(),
      "GET /api/ai/history": () => ({ body: [{ id: 11, question: "what is 203.0.113.45", mode: "extractive", ai_generated: false, refused: false, user_email: "analyst@example.com", created_at: "2026-12-01T08:00:00Z" }] }),
      "GET /api/ai/queries/11": () => ({ body: answer({ notes: ["Some evidence shown to the model has since been deleted along with its document."] }) }),
    });
    renderAt("/analyst");
    await userEvent.click(await screen.findByRole("button", { name: "what is 203.0.113.45" }));
    expect(await screen.findByText(/has since been deleted along with its document/)).toBeInTheDocument();
    expect(calls.some((c) => c.key === "GET /api/ai/queries/11")).toBe(true);
  });
});

describe("document page: summary", () => {
  const detail = (): DocumentDetail => ({
    id: 7, title: "Loader report", source_type: "upload", source_ref: null, sha256: "a".repeat(64), mime: "text/plain", size: 10,
    kind: "text", status: "processed", error: null, simulated: true, published_at: null, collected_at: "2026-11-20T00:00:00Z",
    submitted_by_email: "x@example.com", indicator_count: 0, log: [], extraction: null, text_length: 5, text_preview: "hello",
  });
  const docRoutes = (): Record<string, Handler> => ({
    "GET /api/documents/7": () => ({ body: detail() }),
    "GET /api/attack/mappings?document_id=7&limit=200": () => ({ body: { total: 0, limit: 200, offset: 0, items: [] } }),
  });

  it("offers both a model summary and an evidence-only view, and labels what comes back", async () => {
    const calls = mockApi("analyst", {
      ...docRoutes(),
      "POST /api/ai/summarize/7?use_ai=false": () => ({ body: answer({ question: "Summarize what the stored evidence says about this document." }) }),
    });
    renderAt("/documents/7");
    expect(await screen.findByText(/sends that evidence to the configured AI model, if there is one/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show evidence only" }));
    expect(await screen.findByText("Retrieved evidence (no AI)")).toBeInTheDocument();
    expect(calls.some((c) => c.key === "POST /api/ai/summarize/7?use_ai=false")).toBe(true);
    expect(calls.some((c) => c.key === "POST /api/ai/summarize/7?use_ai=true")).toBe(false);
  });

  it("'Summarize with AI' requests the model path and surfaces a server error", async () => {
    mockApi("analyst", {
      ...docRoutes(),
      "POST /api/ai/summarize/7?use_ai=true": () => ({ status: 429, body: { detail: "limit of 10 questions per minute reached" } }),
    });
    renderAt("/documents/7");
    await userEvent.click(await screen.findByRole("button", { name: "Summarize with AI" }));
    await waitFor(() => expect(screen.getAllByRole("alert")[0]).toHaveTextContent("limit of 10 questions per minute reached"));
  });

  it("a viewer is not offered the summary", async () => {
    mockApi("viewer", docRoutes());
    renderAt("/documents/7");
    await screen.findByText("Loader report");
    expect(screen.queryByRole("button", { name: "Summarize with AI" })).not.toBeInTheDocument();
  });
});
