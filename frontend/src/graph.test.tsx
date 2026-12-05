import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EdgeDetail, Graph, GraphEdge, GraphNode, SavedView, SharedInfrastructure, User } from "./api";
import { AuthProvider } from "./auth";
import { edgeElement, labelFor, mergeGraph, newNodeCount, nodeElement, shapeFor, toElements, VERDICT_COLOR } from "./graphModel";
import GraphPage from "./pages/GraphPage";
import { highlight } from "./pages/graph/EdgePanel";

// The real canvas needs a browser (Cytoscape draws to <canvas>); it is exercised in the live browser check.
vi.mock("./components/GraphCanvas", async () => {
  const React = await import("react");
  return {
    default: (props: {
      nodes: GraphNode[]; edges: GraphEdge[]; positions?: Record<string, unknown>;
      handle?: React.Ref<unknown>; onSelectNode(id: number): void; onSelectEdge(id: number): void; onExpandNode(id: number): void;
    }) => {
      React.useImperativeHandle(props.handle, () => ({
        getPositions: () => Object.fromEntries(props.nodes.map((n) => [String(n.id), { x: n.id * 10, y: n.id }])),
        fit() {},
      }), [props.nodes]);
      return React.createElement("div", { "data-testid": "canvas" },
        ...props.nodes.map((n) => React.createElement("button", { key: `n${n.id}`, onClick: () => props.onSelectNode(n.id), onDoubleClick: () => props.onExpandNode(n.id) }, `canvas-node ${n.value}`)),
        ...props.edges.map((e) => React.createElement("button", { key: `e${e.id}`, onClick: () => props.onSelectEdge(e.id) }, `canvas-edge ${e.id}`)),
        props.positions ? React.createElement("span", { "data-testid": "positions" }, JSON.stringify(props.positions)) : null,
      );
    },
  };
});

type Handler = (init?: RequestInit, url?: string) => { status?: number; body?: unknown };
type Route_ = [string, RegExp, Handler];

function mockApi(role: User["role"], routes: Route_[]) {
  const calls: { method: string; url: string; init?: RequestInit }[] = [];
  const me: User = { id: 1, email: `${role}@example.com`, role, is_active: true, created_at: "2026-01-01T00:00:00Z" };
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ method, url, init });
    if (method === "GET" && url === "/api/me") return new Response(JSON.stringify(me), { status: 200 });
    const hit = routes.find(([m, re]) => m === method && re.test(url));
    if (!hit) return new Response(JSON.stringify({ detail: `unmocked ${method} ${url}` }), { status: 500 });
    const { status = 200, body } = hit[2](init, url);
    return new Response(body === undefined ? null : JSON.stringify(body), { status });
  }));
  return calls;
}

const node = (id: number, value: string, over: Partial<GraphNode> = {}): GraphNode => ({
  id, type: "ioc", subtype: "ipv4", value, verdict: "unknown", tags: [], simulated: false, first_seen: null, last_seen: null,
  degree: 1, evidence_count: 1, ...over,
});
const N1 = node(1, "203.0.113.45", { verdict: "example", simulated: true, degree: 2 });
const N2 = node(2, "http://evil.example.net/g", { subtype: "url", verdict: "example", degree: 2 });
const N3 = node(3, "evil.example.net", { subtype: "domain", verdict: "example" });
const E_CO: GraphEdge = { id: 11, source: 1, target: 2, relation_type: "co_occurs_with", relation_label: "Appear together", kind: "correlation", confidence: 0.34, explanation: "203.0.113.45 and the URL appeared close together. Correlation signal only.", first_seen: null, last_seen: null, evidence_count: 1, document_count: 1, simulated: true };
const E_URL: GraphEdge = { id: 12, source: 2, target: 3, relation_type: "url_host", relation_label: "URL contains host", kind: "structural", confidence: 0.99, explanation: "The URL contains the host evil.example.net.", first_seen: null, last_seen: null, evidence_count: 1, document_count: 1, simulated: false };
const graph = (nodes: GraphNode[], edges: GraphEdge[], over: Partial<Graph> = {}): Graph => ({ nodes, edges, truncated: false, notes: [], ...over });
const REL_TYPES = [
  { relation_type: "url_host", label: "URL contains host", kind: "structural", rule: "Read directly from the URL text." },
  { relation_type: "email_domain", label: "E-mail uses domain", kind: "structural", rule: "Read directly from the e-mail address." },
  { relation_type: "co_occurs_with", label: "Appear together", kind: "correlation", rule: "Within 200 characters." },
];
const edgeDetail = (e: GraphEdge, src: GraphNode, dst: GraphNode): EdgeDetail => ({
  ...e, source_node: src, target_node: dst, rule: "Confidence rule: 0.40 same line, 0.25 same paragraph; never above 0.60.",
  evidence_shown: 1,
  evidence: [{ id: 91, document_id: 7, document_title: "Report one", location: { src: { start: 0, end: 12, raw: "203.0.113.45" }, dst: { start: 20, end: 24, raw: "evil" }, page: 2 }, evidence_text: "203.0.113.45 talks to evil.example.net", confidence: 0.34, extracted_by: "graph:v1", created_at: "2026-11-20T00:00:00Z" }],
});
const base: Route_[] = [["GET", /\/api\/graph\/relation-types$/, () => ({ body: REL_TYPES })]];

function renderPage(path = "/graph") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>
        <Routes>
          <Route path="/graph" element={<GraphPage />} />
          <Route path="/indicators/:id" element={<p>indicator page</p>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}
const urls = (calls: { url: string }[], part: string) => calls.filter((c) => c.url.includes(part)).map((c) => c.url);

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("graph page: starting points", () => {
  it("starts empty with an honest explanation and makes no graph queries on its own", async () => {
    const calls = mockApi("viewer", base);
    renderPage();
    expect(await screen.findByText(/The graph is empty/)).toBeInTheDocument();
    expect(screen.getByText(/Solid arrows are facts read from the text/)).toBeInTheDocument();
    expect(calls.filter((c) => c.url.includes("/graph/") && !c.url.includes("relation-types"))).toHaveLength(0);
    expect(screen.getByRole("button", { name: "Clear" })).toBeDisabled();
  });

  it("finds an indicator, adds it with its neighbors and draws the relationships among them", async () => {
    const calls = mockApi("viewer", [
      ...base,
      ["GET", /\/api\/graph\/nodes\?q=203&limit=10&sort=degree$/, () => ({ body: { total: 1, limit: 10, offset: 0, items: [N1] } })],
      ["GET", /\/api\/graph\/nodes\/1\/neighbors\?depth=1&limit=50$/, () => ({ body: graph([N1, N2], [E_CO]) })],
      ["GET", /\/api\/graph\/subgraph\?node_ids=1%2C2$/, () => ({ body: graph([N1, N2], [E_CO]) })],
    ]);
    renderPage();
    await userEvent.type(await screen.findByLabelText("Find an indicator"), "203");
    await userEvent.click(screen.getByRole("button", { name: "Find" }));
    expect(await screen.findByText("2 relationships")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Add with neighbors" }));
    expect(await screen.findByText("canvas-node 203.0.113.45")).toBeInTheDocument();
    expect(screen.getByText("canvas-node http://evil.example.net/g")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Added 2 nodes.");
    expect(screen.getByText("2 nodes · 1 relationships")).toBeInTheDocument();
    expect(urls(calls, "/subgraph")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "On graph" })).toBeDisabled();
  });

  it("adds the most connected indicators", async () => {
    const calls = mockApi("viewer", [
      ...base,
      ["GET", /\/api\/graph\/nodes\?limit=10&sort=degree&min_degree=1$/, () => ({ body: { total: 2, limit: 10, offset: 0, items: [N1, N2] } })],
      ["GET", /\/api\/graph\/subgraph\?node_ids=1%2C2$/, () => ({ body: graph([N1, N2], [E_CO]) })],
    ]);
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Add most connected" }));
    expect(await screen.findByText("canvas-node 203.0.113.45")).toBeInTheDocument();
    expect(urls(calls, "/graph/nodes?")).toHaveLength(1);
  });

  it("says so when nothing is connected yet", async () => {
    mockApi("viewer", [...base, ["GET", /\/graph\/nodes\?/, () => ({ body: { total: 0, limit: 10, offset: 0, items: [] } })]]);
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Add most connected" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Nothing is connected yet");
  });

  it("opens straight onto a node from an indicator page link", async () => {
    const calls = mockApi("viewer", [
      ...base,
      ["GET", /\/graph\/nodes\/5\/neighbors\?depth=1&limit=50$/, () => ({ body: graph([N1], []) })],
      ["GET", /\/graph\/subgraph\?node_ids=1$/, () => ({ body: graph([N1], []) })],
    ]);
    renderPage("/graph?node=5");
    expect(await screen.findByText("canvas-node 203.0.113.45")).toBeInTheDocument();
    expect(urls(calls, "/nodes/5/neighbors")).toHaveLength(1);
  });

  it("refuses to draw more than the node limit and does not call the drawing endpoint", async () => {
    const many = Array.from({ length: 301 }, (_, i) => node(i + 1, `198.51.100.${i % 250}-${i}`));
    const calls = mockApi("viewer", [...base, ["GET", /\/graph\/nodes\/1\/neighbors/, () => ({ body: graph(many, []) })]]);
    renderPage("/graph?node=1");
    expect(await screen.findByRole("alert")).toHaveTextContent("limited to 300 nodes");
    expect(urls(calls, "/subgraph")).toHaveLength(0);
  });
});

describe("graph page: selection and evidence", () => {
  const loaded: Route_[] = [
    ...base,
    ["GET", /\/graph\/nodes\?limit=10&sort=degree&min_degree=1$/, () => ({ body: { total: 3, limit: 10, offset: 0, items: [N1, N2, N3] } })],
    ["GET", /\/graph\/subgraph\?node_ids=1%2C2%2C3/, () => ({ body: graph([N1, N2, N3], [E_CO, E_URL]) })],
  ];
  async function open() {
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Add most connected" }));
    await screen.findByText("canvas-node evil.example.net");
  }

  it("shows a node's facts, the SIMULATED label and a link to its indicator page", async () => {
    mockApi("viewer", loaded);
    await open();
    await userEvent.click(screen.getByText("canvas-node 203.0.113.45"));
    const panel = screen.getByLabelText("Selected node");
    expect(within(panel).getByText("SIMULATED")).toBeInTheDocument();
    expect(within(panel).getByText("example")).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: /Open indicator page/ })).toHaveAttribute("href", "/indicators/1");
  });

  it("expands neighbors with the chosen hops and the active filters", async () => {
    const calls = mockApi("viewer", [
      ...loaded,
      ["GET", /\/graph\/nodes\/1\/neighbors\?depth=2&limit=50&subtype=ipv4&verdict=unknown&min_confidence=0\.3$/, () => ({ body: graph([N1, N2, N3], [E_CO, E_URL]) })],
    ]);
    await open();
    await userEvent.selectOptions(screen.getByLabelText("Neighbor type"), "ipv4");
    await userEvent.selectOptions(screen.getByLabelText("Neighbor verdict"), "unknown");
    await userEvent.selectOptions(screen.getByLabelText("Min confidence"), "0.3");
    await userEvent.click(screen.getByText("canvas-node 203.0.113.45"));
    await userEvent.selectOptions(screen.getByLabelText("Hops"), "2");
    await userEvent.click(screen.getByRole("button", { name: "Expand neighbors" }));
    await waitFor(() => expect(urls(calls, "/neighbors")).toHaveLength(1));
    expect(await screen.findByRole("status")).toHaveTextContent("No new neighbors match the current filters.");
  });

  it("double-clicking a node expands it", async () => {
    const calls = mockApi("viewer", [...loaded, ["GET", /\/graph\/nodes\/3\/neighbors\?depth=1&limit=50$/, () => ({ body: graph([N3, N2], [E_URL]) })]]);
    await open();
    await userEvent.dblClick(screen.getByText("canvas-node evil.example.net"));
    await waitFor(() => expect(urls(calls, "/nodes/3/neighbors")).toHaveLength(1));
  });

  it("explains a correlation relationship, its evidence and how its confidence is computed", async () => {
    mockApi("viewer", [...loaded, ["GET", /\/graph\/edges\/11$/, () => ({ body: edgeDetail(E_CO, N1, N2) })]]);
    await open();
    await userEvent.click(screen.getByText("canvas-edge 11"));
    const panel = await screen.findByLabelText("Selected relationship");
    expect(within(panel).getByText("Correlation signal, not proof")).toBeInTheDocument();
    expect(within(panel).getByText(/Correlation signal only\./)).toBeInTheDocument();
    expect(within(panel).getByText("confidence 0.34")).toBeInTheDocument();
    expect(within(panel).getByText(/Confidence rule: 0\.40 same line/)).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: "Report one" })).toHaveAttribute("href", "/documents/7");
    expect(within(panel).getByText("page 2")).toBeInTheDocument();
    expect(panel.querySelectorAll("mark")).toHaveLength(2);
  });

  it("labels structural relationships as facts, not correlation", async () => {
    mockApi("viewer", [...loaded, ["GET", /\/graph\/edges\/12$/, () => ({ body: edgeDetail(E_URL, N2, N3) })]]);
    await open();
    await userEvent.click(screen.getByText("canvas-edge 12"));
    expect(await screen.findByText("Structural fact")).toBeInTheDocument();
    expect(screen.queryByText("Correlation signal, not proof")).not.toBeInTheDocument();
  });

  it("shows API failures instead of an empty panel", async () => {
    mockApi("viewer", [...loaded, ["GET", /\/graph\/edges\/11$/, () => ({ status: 404, body: { detail: "relationship not found" } })]]);
    await open();
    await userEvent.click(screen.getByText("canvas-edge 11"));
    expect(await screen.findByRole("alert")).toHaveTextContent("relationship not found");
  });

  it("removes a node and its relationships from the view only", async () => {
    mockApi("viewer", loaded);
    await open();
    await userEvent.click(screen.getByText("canvas-node http://evil.example.net/g"));
    await userEvent.click(screen.getByRole("button", { name: "Remove from view" }));
    expect(screen.queryByText("canvas-node http://evil.example.net/g")).not.toBeInTheDocument();
    expect(screen.queryByText("canvas-edge 11")).not.toBeInTheDocument();
    expect(screen.queryByText("canvas-edge 12")).not.toBeInTheDocument();
    expect(screen.getByText("2 nodes · 0 relationships")).toBeInTheDocument();
  });

  it("offers the same content as accessible tables", async () => {
    mockApi("viewer", [...loaded, ["GET", /\/graph\/edges\/12$/, () => ({ body: edgeDetail(E_URL, N2, N3) })]]);
    await open();
    await userEvent.click(screen.getByText(/Nodes and relationships as a list/));
    const edgesTable = screen.getByRole("table", { name: "Relationships on the graph" });
    expect(within(edgesTable).getByText(/Appear together \(correlation\)/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Select relationship 12" }));
    expect(await screen.findByText("Structural fact")).toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Nodes on the graph" })).getAllByRole("button")).toHaveLength(3);
  });
});

describe("graph page: filters", () => {
  it("redraws relationships when a relationship type is switched off, and keeps at least one on", async () => {
    const calls = mockApi("viewer", [
      ...base,
      ["GET", /\/graph\/nodes\?limit=10&sort=degree&min_degree=1$/, () => ({ body: { total: 2, limit: 10, offset: 0, items: [N2, N3] } })],
      ["GET", /\/graph\/subgraph\?node_ids=2%2C3$/, () => ({ body: graph([N2, N3], [E_URL]) })],
      ["GET", /\/graph\/subgraph\?node_ids=2%2C3&relation_type=url_host&relation_type=email_domain$/, () => ({ body: graph([N2, N3], [E_URL]) })],
    ]);
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Add most connected" }));
    await screen.findByText("canvas-node evil.example.net");
    await userEvent.click(await screen.findByLabelText("Appear together"));
    await waitFor(() => expect(urls(calls, "/subgraph").some((u) => u.includes("relation_type=url_host&relation_type=email_domain"))).toBe(true));
    await userEvent.click(screen.getByLabelText("URL contains host"));
    await userEvent.click(screen.getByLabelText("E-mail uses domain")); // last one: refused
    expect(screen.getByLabelText("E-mail uses domain")).toBeChecked();
  });
});

describe("shared infrastructure", () => {
  const shared = (over: Partial<SharedInfrastructure> = {}): SharedInfrastructure => ({
    min_documents: 2, excluded_non_public: 1, note: "Shared infrastructure is a correlation signal, not proof of the same operator.",
    pivots: [{
      node: N1, document_count: 3, neighbor_total: 4, score: 0.4,
      explanation: "203.0.113.45 appears in 3 different documents. This is a correlation signal only.",
      documents: [
        { id: 1, title: "Report one", published_at: "2026-01-10T00:00:00Z", collected_at: "2026-11-20T00:00:00Z", simulated: true, neighbors: [{ id: 2, value: "evil.example.net", subtype: "domain", verdict: "example", relation_types: ["co_occurs_with"] }] },
        { id: 2, title: "Report two", published_at: null, collected_at: "2026-11-20T00:00:00Z", simulated: true, neighbors: [] },
      ],
    }],
    ...over,
  });

  it("lists overlaps with the caveat up front and lets you jump to the graph", async () => {
    const calls = mockApi("viewer", [
      ...base,
      ["GET", /\/graph\/shared-infrastructure\?min_documents=2$/, () => ({ body: shared() })],
      ["GET", /\/graph\/nodes\/1\/neighbors\?depth=1&limit=50$/, () => ({ body: graph([N1, N2], [E_CO]) })],
      ["GET", /\/graph\/subgraph\?node_ids=1%2C2$/, () => ({ body: graph([N1, N2], [E_CO]) })],
    ]);
    renderPage();
    await userEvent.click(await screen.findByRole("tab", { name: "Shared infrastructure" }));
    expect(await screen.findByText(/Correlation signal, not proof\./)).toBeInTheDocument();
    expect(screen.getByText(/does not show a common operator/)).toBeInTheDocument();
    expect(screen.getByText(/3 documents · signal 0\.40 · 4 related indicators/)).toBeInTheDocument();
    expect(screen.getByText(/appears with evil\.example\.net/)).toBeInTheDocument();
    expect(screen.getByText(/no related indicators recorded/)).toBeInTheDocument();
    expect(screen.getByText(/1 non-routable value\(s\)/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Show in graph" }));
    expect(await screen.findByText("canvas-node 203.0.113.45")).toBeInTheDocument();
    expect(urls(calls, "/nodes/1/neighbors")).toHaveLength(1);
  });

  it("requests a stricter threshold and explains an empty result", async () => {
    const calls = mockApi("viewer", [
      ...base,
      ["GET", /min_documents=2$/, () => ({ body: shared() })],
      ["GET", /min_documents=5$/, () => ({ body: shared({ pivots: [], excluded_non_public: 0 }) })],
    ]);
    renderPage();
    await userEvent.click(await screen.findByRole("tab", { name: "Shared infrastructure" }));
    await screen.findByText(/3 documents/);
    await userEvent.selectOptions(screen.getByLabelText("Minimum documents"), "5");
    expect(await screen.findByText(/No address or domain appears in 5 or more documents yet/)).toBeInTheDocument();
    expect(urls(calls, "min_documents=5")).toHaveLength(1);
  });
});

describe("saved views and export", () => {
  const SAVED: SavedView = { id: 4, name: "Case A", filters: { relation_type: ["url_host"], subtype: [], verdict: [], min_confidence: 0.3 }, layout: { node_ids: [1, 2], positions: { "1": { x: 5, y: 6 }, "2": { x: 7, y: 8 } } }, created_at: "2026-11-20T00:00:00Z", updated_at: "2026-11-20T00:00:00Z" };
  const seed: Route_[] = [
    ...base,
    ["GET", /\/graph\/nodes\?limit=10&sort=degree&min_degree=1$/, () => ({ body: { total: 2, limit: 10, offset: 0, items: [N1, N2] } })],
    ["GET", /\/graph\/subgraph\?node_ids=1%2C2$/, () => ({ body: graph([N1, N2], [E_CO]) })],
    ["GET", /\/graph\/views$/, () => ({ body: [SAVED] })],
  ];
  async function openViews() {
    renderPage();
    await userEvent.click(await screen.findByRole("button", { name: "Add most connected" }));
    await screen.findByText("canvas-node 203.0.113.45");
    await userEvent.click(screen.getByRole("tab", { name: "Saved views" }));
  }

  it("saves the current nodes, filters and positions", async () => {
    const calls = mockApi("viewer", [...seed, ["POST", /\/graph\/views$/, () => ({ status: 201, body: SAVED })]]);
    await openViews();
    await userEvent.type(screen.getByLabelText("View name"), "  Case B ");
    await userEvent.click(screen.getByRole("button", { name: "Save current view" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    const post = calls.find((c) => c.method === "POST")!;
    expect(new Headers(post.init?.headers).get("X-TG-CSRF")).toBe("1");
    expect(JSON.parse(post.init!.body as string)).toEqual({
      name: "Case B", overwrite: false,
      filters: { relation_type: [], subtype: [], verdict: [], min_confidence: 0 },
      layout: { node_ids: [1, 2], positions: { "1": { x: 10, y: 1 }, "2": { x: 20, y: 2 } } },
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Saved view “Case B”.");
  });

  it("asks before replacing a view with the same name", async () => {
    let first = true;
    const calls = mockApi("viewer", [...seed, ["POST", /\/graph\/views$/, () => {
      if (first) { first = false; return { status: 409, body: { detail: "a view with that name already exists" } }; }
      return { status: 201, body: SAVED };
    }]]);
    await openViews();
    await userEvent.type(screen.getByLabelText("View name"), "Case A");
    await userEvent.click(screen.getByRole("button", { name: "Save current view" }));
    await userEvent.click(await screen.findByRole("button", { name: "Replace it" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(2));
    expect(JSON.parse(calls.filter((c) => c.method === "POST")[1].init!.body as string).overwrite).toBe(true);
  });

  it("loads a view with its filters and positions and reports nodes that no longer exist", async () => {
    mockApi("viewer", [...seed, ["GET", /\/graph\/views\/4$/, () => ({ body: { ...SAVED, graph: graph([N1, N2], [E_CO]), missing_node_ids: [9] } })]]);
    await openViews();
    await userEvent.click(await screen.findByRole("button", { name: "Load view Case A" }));
    expect(await screen.findByRole("status")).toHaveTextContent("1 node(s) no longer exist");
    await waitFor(() => expect(screen.getByLabelText("Min confidence")).toHaveValue("0.3"));
    expect(screen.getByLabelText("Appear together")).not.toBeChecked();
    expect(screen.getByLabelText("URL contains host")).toBeChecked();
  });

  it("deletes a view and shows the empty state", async () => {
    let views: SavedView[] = [SAVED];
    const calls = mockApi("viewer", [
      ...seed.filter((r) => !r[1].source.includes("views")),
      ["GET", /\/graph\/views$/, () => ({ body: views })],
      ["DELETE", /\/graph\/views\/4$/, () => { views = []; return { status: 204 }; }],
    ]);
    await openViews();
    await userEvent.click(await screen.findByRole("button", { name: "Delete view Case A" }));
    expect(await screen.findByText(/No saved views yet/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === "DELETE")).toBe(true);
  });

  it("cannot save an empty graph", async () => {
    mockApi("viewer", [...base, ["GET", /\/graph\/views$/, () => ({ body: [] })]]);
    renderPage();
    await userEvent.click(await screen.findByRole("tab", { name: "Saved views" }));
    expect(screen.getByText(/Add nodes to the graph before saving/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save current view" })).toBeDisabled();
  });

  it("exports exactly what is on screen, plus the whole graph", async () => {
    mockApi("viewer", seed);
    renderPage();
    expect(await screen.findByRole("link", { name: "This view (JSON)" })).toHaveClass("pointer-events-none");
    await userEvent.click(screen.getByRole("button", { name: "Add most connected" }));
    await screen.findByText("canvas-node 203.0.113.45");
    expect(screen.getByRole("link", { name: "This view (JSON)" })).toHaveAttribute("href", "/api/graph/export?format=json&node_ids=1%2C2");
    expect(screen.getByRole("link", { name: "This view (CSV)" })).toHaveAttribute("href", "/api/graph/export?format=csv&node_ids=1%2C2");
    expect(screen.getByRole("link", { name: "Everything (CSV)" })).toHaveAttribute("href", "/api/graph/export?format=csv");
    expect(screen.getByRole("link", { name: "This view (JSON)" })).not.toHaveClass("pointer-events-none");
  });
});

describe("graph model helpers", () => {
  it("picks a distinct shape per indicator type and colours nodes by verdict, never by a guess", () => {
    expect(shapeFor(N1)).toBe("ellipse");
    expect(shapeFor(N2)).toBe("diamond");
    expect(shapeFor(N3)).toBe("round-rectangle");
    expect(shapeFor(node(9, "a@b.example", { subtype: "email" }))).toBe("hexagon");
    expect(shapeFor(node(9, "CVE-2024-1", { subtype: "cve", type: "vulnerability" }))).toBe("triangle");
    expect(shapeFor(node(9, "ab".repeat(16), { subtype: "md5" }))).toBe("rectangle");
    expect(nodeElement(node(1, "x", { verdict: "malicious" })).data.color).toBe(VERDICT_COLOR.malicious);
    expect(nodeElement(node(1, "x")).data.color).toBe(VERDICT_COLOR.unknown);
    expect(new Set(Object.values(VERDICT_COLOR)).size).toBe(5);
  });

  it("shortens long labels but keeps the full value, and flags SIMULATED nodes", () => {
    const long = node(1, "https://very-long-hostname.example.org/some/really/long/path/index.php");
    expect(labelFor(long).length).toBeLessThanOrEqual(26);
    expect(labelFor(long).endsWith("…")).toBe(true);
    expect(labelFor(long).startsWith("https")).toBe(false);
    expect(nodeElement(long).data.full).toBe(long.value);
    expect(nodeElement(N1).data.simulated).toBe(1);
    expect(nodeElement(N2).data.simulated).toBe(0);
  });

  it("draws thicker lines for higher confidence and drops edges whose endpoints are not on screen", () => {
    expect(edgeElement(E_URL).data.width).toBeGreaterThan(edgeElement(E_CO).data.width);
    const els = toElements([N1, N2], [E_CO, E_URL]);
    expect(els.filter((e) => e.group === "edges").map((e) => e.data.id)).toEqual(["e11"]);
    const placed = toElements([N1], [], { "1": { x: 3, y: 4 } });
    expect((placed[0] as { position?: unknown }).position).toEqual({ x: 3, y: 4 });
  });

  it("merges graphs without duplicating and counts what is new", () => {
    const cur = { nodes: new Map([[1, N1]]), edges: new Map<number, GraphEdge>() };
    const merged = mergeGraph(cur, graph([N1, N2], [E_CO]));
    expect([...merged.nodes.keys()]).toEqual([1, 2]);
    expect([...merged.edges.keys()]).toEqual([11]);
    expect(newNodeCount(cur.nodes, graph([N1, N2, N3], []))).toBe(2);
  });

  it("highlights evidence as plain text, without overlapping or parsing markup", () => {
    const parts = highlight("see <b>203.0.113.45</b> and evil.example.net", ["203.0.113.45", "evil.example.net", "evil", "missing"]);
    const { container } = render(<p>{parts}</p>);
    expect(container.querySelectorAll("mark")).toHaveLength(2);
    expect(container.querySelector("b")).toBeNull();
    expect(container.textContent).toBe("see <b>203.0.113.45</b> and evil.example.net");
  });
});
