import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AnalyticsRule, CorrelationsOut, Finding, Sighting, TimelineOut, User } from "./api";
import { AuthProvider } from "./auth";
import AnalyticsPage from "./pages/AnalyticsPage";

type Handler = () => { status?: number; body?: unknown };

function mockApi(routes: Record<string, Handler>) {
  const calls: string[] = [];
  const me: User = { id: 1, email: "viewer@example.com", role: "viewer", is_active: true, created_at: "2026-01-01T00:00:00Z" };
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const key = `${(init?.method ?? "GET").toUpperCase()} ${url}`;
      calls.push(key);
      if (key === "GET /api/me") return new Response(JSON.stringify(me), { status: 200 });
      const h = routes[key];
      if (!h) return new Response(JSON.stringify({ detail: `unmocked ${key}` }), { status: 500 });
      const { status = 200, body } = h();
      return new Response(JSON.stringify(body), { status });
    }),
  );
  return calls;
}

const rule = (over: Partial<AnalyticsRule> = {}): AnalyticsRule => ({
  id: "shared-infrastructure", version: 1, name: "Shared infrastructure",
  summary: "An IP address or domain that appears in two or more different documents.",
  method: "Counts the distinct documents that contain the address or domain.",
  scoring: "0.30 for two documents, plus 0.10 for each further document, never above 0.60.",
  cap: 0.6, applies_to: "IPv4, IPv6 and domain indicators",
  does_not_show: "A common operator. The same address can be shared hosting.", ...over,
});
const finding = (over: Partial<Finding> = {}): Finding => ({
  id: "shared-infrastructure:node:1", rule_id: "shared-infrastructure", rule_version: 1, rule_name: "Shared infrastructure",
  score: 0.3, raw_score: 0.3, cap: 0.6, capped: false,
  factors: [{ name: "Seen in 2 documents", points: 0.3, detail: "2 documents contain it" }],
  explanation: "The 203.0.113.45 appears in 2 different documents (“Report A”, “Report B”).",
  does_not_show: "A common operator. The same address can be shared hosting.",
  subjects: [{ id: 1, type: "ioc", subtype: "ipv4", value: "203.0.113.45", verdict: "example", simulated: true }],
  documents: [{ id: 7, title: "Report A", simulated: true }, { id: 8, title: "Report B", simulated: true }],
  evidence_ids: [1, 11],
  evidence: [{ evidence_id: 1, document_id: 7, node_id: 1, edge_id: null, text: "The loader beacons to 203.0.113.45." }],
  simulated: true, ...over,
});
const corr = (over: Partial<CorrelationsOut> = {}): CorrelationsOut => ({
  total: 1, limit: 25, offset: 0, items: [finding()], rules_run: ["shared-infrastructure"], excluded: {}, cap: 0.6,
  note: "Correlations are signals for an analyst to look at. They are not proof that indicators or reports share an operator, and they never set a verdict.",
  ...over,
});
const sighting = (over: Partial<Sighting> = {}): Sighting => ({
  evidence_id: 1,
  node: { id: 1, type: "ioc", subtype: "ipv4", value: "203.0.113.45", verdict: "example", simulated: true },
  document: { id: 7, title: "Report A", simulated: true },
  quote: "On 2026-03-01 the loader beaconed to 203.0.113.45.",
  event_dates: [{ date: "2026-03-01", precision: "day", text: "2026-03-01" }],
  published_at: "2026-03-10T00:00:00Z", collected_at: "2026-12-02T10:00:00Z", axis_date: "2026-03-01", axis_precision: "day", flags: [], ...over,
});
const axes = [
  { id: "event", label: "Event date", meaning: "A date the report itself writes in the passage that mentions the indicator.", source: "Read from the quoted text.", caveat: "Only unambiguous forms are read." },
  { id: "published", label: "Publication date", meaning: "When the document was published, as entered when it was added.", source: "Supplied by the person who added the document.", caveat: "Never filled in from another date." },
  { id: "collected", label: "Collection date", meaning: "When this application stored the document.", source: "Recorded automatically.", caveat: "Says when we saw the report." },
] as const;
const tl = (over: Partial<TimelineOut> = {}): TimelineOut => ({
  axis: "event", axes: [...axes], total: 1, limit: 25, offset: 0, items: [sighting()],
  summary: { sightings: 3, with_event_date: 1, with_published_date: 2, with_collected_date: 3, left_out_no_date: 2, sightings_with_unread_numeric_dates: 0, truncated: false },
  spans: { event: { first: "2026-03-01", last: "2026-03-01" }, published: { first: "2026-03-10", last: "2026-03-10" }, collected: { first: "2026-12-02", last: "2026-12-02" } },
  note: "The three dates are kept apart.", ...over,
});

const CORR = "GET /api/analytics/correlations?min_score=0&include_simulated=true&limit=25&offset=0";
const TL = (axis = "event", extra = "") => `GET /api/analytics/timeline?axis=${axis}&order=asc&limit=25&offset=0${extra}`;
const base = (): Record<string, Handler> => ({
  "GET /api/analytics/rules": () => ({ body: [rule()] }),
  [CORR]: () => ({ body: corr() }),
});

function renderPage() {
  return render(
    <MemoryRouter>
      <AuthProvider>
        <AnalyticsPage />
      </AuthProvider>
    </MemoryRouter>,
  );
}
beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("Correlations", () => {
  it("shows a finding with its score, the factors behind it, what it does not show, and where it comes from", async () => {
    mockApi(base());
    renderPage();
    expect(await screen.findByText("The 203.0.113.45 appears in 2 different documents (“Report A”, “Report B”).")).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent("not proof that indicators or reports share an operator");
    expect(screen.getByRole("img", { name: "Score 0.30 out of a maximum of 0.60 for this rule" })).toBeInTheDocument();
    const factors = screen.getByRole("table", { name: "How the score was made up" });
    expect(within(factors).getByText("Seen in 2 documents")).toBeInTheDocument();
    expect(within(factors).getByText("+0.30")).toBeInTheDocument();
    expect(within(factors).getByText("within the limit for this rule")).toBeInTheDocument();
    const card = screen.getByText(/appears in 2 different documents/).closest("li") as HTMLElement;
    expect(within(card).getByText(/Does not show:/).closest("p")).toHaveTextContent("A common operator.");
    expect(within(card).getByRole("link", { name: "Report A" })).toHaveAttribute("href", "/documents/7");
    expect(within(card).getByText("SIMULATED")).toBeInTheDocument();
    expect(within(card).getByText("example")).toBeInTheDocument();
    await userEvent.click(screen.getByText(/Evidence \(2 rows, 1 quoted\)/));
    expect(screen.getByText("The loader beacons to 203.0.113.45.")).toBeInTheDocument();
  });

  it("says when the score was limited by the cap", async () => {
    mockApi({
      ...base(),
      [CORR]: () => ({ body: corr({ items: [finding({ score: 0.6, raw_score: 0.9, capped: true, factors: [
        { name: "Seen in 2 documents", points: 0.3, detail: "8 documents contain it" },
        { name: "6 further documents", points: 0.6, detail: "0.10 each" },
      ] })] }) }),
    });
    renderPage();
    const factors = await screen.findByRole("table", { name: "How the score was made up" });
    expect(within(factors).getByText("0.90")).toBeInTheDocument();
    expect(within(factors).getByText("limited to 0.60, the most this rule can give")).toBeInTheDocument();
  });

  it("lists every rule with its method, scoring and limits", async () => {
    mockApi(base());
    renderPage();
    await userEvent.click(await screen.findByText(/How the rules work \(1\)/));
    expect(screen.getByText(/Score: 0.30 for two documents, plus 0.10 for each further document, never above 0.60./)).toBeInTheDocument();
    expect(screen.getByText(/How: Counts the distinct documents/)).toBeInTheDocument();
    expect(screen.getByText(/fixed heuristics used to rank findings. They are not probabilities/)).toBeInTheDocument();
  });

  it("sends the chosen rule, minimum score and SIMULATED switch to the server", async () => {
    const calls = mockApi({
      ...base(),
      "GET /api/analytics/correlations?min_score=0&include_simulated=true&limit=25&offset=0&rule=shared-infrastructure": () => ({ body: corr() }),
      "GET /api/analytics/correlations?min_score=0.3&include_simulated=true&limit=25&offset=0&rule=shared-infrastructure": () => ({ body: corr() }),
      "GET /api/analytics/correlations?min_score=0.3&include_simulated=false&limit=25&offset=0&rule=shared-infrastructure": () => ({ body: corr({ total: 0, items: [] }) }),
    });
    renderPage();
    await screen.findByText(/Showing 1–1 of 1/);
    await userEvent.selectOptions(screen.getByLabelText("Rule"), "shared-infrastructure");
    await userEvent.selectOptions(screen.getByLabelText("Minimum score"), "0.3");
    await userEvent.click(screen.getByLabelText("Include SIMULATED data"));
    expect(await screen.findByText(/No findings\. Findings need the same indicator in two or more different documents\./)).toBeInTheDocument();
    expect(calls.at(-1)).toBe("GET /api/analytics/correlations?min_score=0.3&include_simulated=false&limit=25&offset=0&rule=shared-infrastructure");
  });

  it("reports what was left out and why", async () => {
    mockApi({ ...base(), [CORR]: () => ({ body: corr({ excluded: { "non-routable address": 2, "hash of empty input": 1 } }) }) });
    renderPage();
    expect(await screen.findByText(/Left out as meaningless to compare: 2 non-routable addresss, 1 hash of empty input\./)).toBeInTheDocument();
  });

  it("pages through findings", async () => {
    const calls = mockApi({
      ...base(),
      [CORR]: () => ({ body: corr({ total: 60 }) }),
      "GET /api/analytics/correlations?min_score=0&include_simulated=true&limit=25&offset=25": () => ({ body: corr({ total: 60, offset: 25 }) }),
    });
    renderPage();
    expect(screen.queryByRole("button", { name: "Next" })).not.toBeInTheDocument();
    await screen.findByText(/Showing 1–1 of 60/);
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText(/Showing 26–26 of 60/)).toBeInTheDocument();
    expect(calls.at(-1)).toContain("offset=25");
  });

  it("shows a server error", async () => {
    mockApi({ ...base(), [CORR]: () => ({ status: 500, body: { detail: "boom" } }) });
    renderPage();
    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
  });
});

describe("Timeline", () => {
  async function openTimeline(extra: Record<string, Handler> = {}) {
    const calls = mockApi({ ...base(), [TL()]: () => ({ body: tl() }), ...extra });
    renderPage();
    await userEvent.click(await screen.findByRole("tab", { name: "Timeline" }));
    return calls;
  }

  it("starts on the event date, explains what each kind of date is, and shows all three side by side", async () => {
    await openTimeline();
    expect(await screen.findByLabelText("Event date")).toBeChecked();
    expect(screen.getByText("A date the report itself writes in the passage that mentions the indicator.")).toBeInTheDocument();
    expect(screen.getByText("Only unambiguous forms are read.")).toBeInTheDocument();
    const spans = screen.getByRole("table", { name: "Range of each kind of date" });
    expect(within(spans).getByText("Publication date").closest("tr")).toHaveTextContent("2026-03-10");
    expect(within(spans).getByText("Collection date").closest("tr")).toHaveTextContent("2026-12-02");
    const row = screen.getByText("203.0.113.45").closest("tr") as HTMLElement;
    expect(within(row).getAllByText("2026-03-01")).toHaveLength(2); // the placed date, and the date written in the text
    expect(within(row).getByText("2026-03-10")).toBeInTheDocument(); // published
    expect(within(row).getByText("2026-12-02")).toBeInTheDocument(); // collected
    expect(within(row).getByRole("link", { name: "Report A" })).toHaveAttribute("href", "/documents/7");
    expect(screen.getByRole("columnheader", { name: "Event date" })).toBeInTheDocument();
  });

  it("states how many sightings were left out for lacking the chosen date", async () => {
    await openTimeline();
    expect(await screen.findByRole("status")).toHaveTextContent(
      "3 sightings in total: 1 have an event date, 2 a publication date, 3 a collection date. 2 left out of this view because they have no event date.",
    );
  });

  it("switching the date kind requests that kind and relabels the column", async () => {
    const calls = await openTimeline({
      [TL("published")]: () => ({ body: tl({ axis: "published", items: [sighting({ axis_date: "2026-03-10" })], total: 1 }) }),
    });
    await userEvent.click(await screen.findByLabelText("Publication date"));
    expect(await screen.findByRole("columnheader", { name: "Publication date" })).toBeInTheDocument();
    expect(screen.getByText("Never filled in from another date.")).toBeInTheDocument();
    expect(calls.at(-1)).toBe(TL("published"));
  });

  it("shows a missing publication date as 'not provided', never as another date", async () => {
    await openTimeline({ [TL()]: () => ({ body: tl({ items: [sighting({ published_at: null })] }) }) });
    expect(await screen.findByText("not provided", { selector: "span" })).toBeInTheDocument();
  });

  it("shows text-based dates, month-only precision, and an empty list as 'none'", async () => {
    await openTimeline({
      [TL()]: () => ({ body: tl({ items: [
        sighting({ evidence_id: 1, axis_precision: "month", event_dates: [{ date: "2026-03-01", precision: "month", text: "March 2026" }] }),
        sighting({ evidence_id: 2, event_dates: [], axis_date: "2026-03-02" }),
      ], total: 2 }) }),
    });
    expect(await screen.findByText("March 2026")).toBeInTheDocument();
    // the placed date is shown at the precision the report gave: a month, not an invented day
    const monthRow = screen.getByText("March 2026").closest("tr") as HTMLElement;
    expect(within(monthRow).getByText("2026-03")).toBeInTheDocument();
    expect(within(monthRow).queryByText("2026-03-01", { selector: "td.font-mono" })).not.toBeInTheDocument();
    expect(within(monthRow).getAllByText("(month only)")).toHaveLength(2); // placed date and the text column
    expect(screen.getByText("none", { selector: "span" })).toBeInTheDocument();
  });

  it("shows clock inconsistencies as notes", async () => {
    await openTimeline({
      [TL()]: () => ({ body: tl({ items: [sighting({ flags: ["event_after_collection", "event_after_publication"] })] }) }),
    });
    expect(await screen.findByText("An event date is later than the collection date")).toBeInTheDocument();
    expect(screen.getByText("An event date is later than the publication date")).toBeInTheDocument();
  });

  it("explains unread numeric dates and truncated scans", async () => {
    await openTimeline({
      [TL()]: () => ({ body: tl({ summary: { ...tl().summary, sightings_with_unread_numeric_dates: 4, truncated: true } }) }),
    });
    expect(await screen.findByText(/4 sightings have a numeric date such as 03\/04\/2026 nearby/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("this view is incomplete");
  });

  it("sends the date range and order", async () => {
    const calls = await openTimeline({
      [TL("event", "&from=2026-03-01")]: () => ({ body: tl() }),
      [TL("event", "&from=2026-03-01&to=2026-04-01")]: () => ({ body: tl() }),
      "GET /api/analytics/timeline?axis=event&order=desc&limit=25&offset=0&from=2026-03-01&to=2026-04-01": () => ({ body: tl() }),
    });
    await screen.findByLabelText("From");
    await userEvent.type(screen.getByLabelText("From"), "2026-03-01");
    await userEvent.type(screen.getByLabelText("To"), "2026-04-01");
    await userEvent.selectOptions(screen.getByLabelText("Order"), "desc");
    await screen.findByRole("columnheader", { name: "Event date" });
    expect(calls.at(-1)).toBe("GET /api/analytics/timeline?axis=event&order=desc&limit=25&offset=0&from=2026-03-01&to=2026-04-01");
  });

  it("says so when there is nothing to show", async () => {
    await openTimeline({ [TL()]: () => ({ body: tl({ items: [], total: 0 }) }) });
    expect(await screen.findByText("Nothing to show for this view.")).toBeInTheDocument();
  });
});
