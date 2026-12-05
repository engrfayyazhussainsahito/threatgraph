import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  api, VERDICTS, type Graph, type GraphEdge, type GraphFilterParams, type GraphNode,
  type RelationType, type Verdict, type ViewFilters,
} from "../api";
import { btn, input, SimulatedBadge, VerdictBadge } from "../components/badges";
import GraphCanvas, { type CanvasHandle } from "../components/GraphCanvas";
import { MAX_GRAPH_NODES, VERDICT_COLOR } from "../graphModel";
import { getTheme } from "../theme";
import EdgePanel from "./graph/EdgePanel";
import NodePanel from "./graph/NodePanel";
import SharedPanel from "./graph/SharedPanel";
import ViewsPanel from "./graph/ViewsPanel";

type Tab = "selection" | "shared" | "views";
type Selection = { kind: "node" | "edge"; id: number } | null;
const SUBTYPES = ["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "cve"];
const EXPAND_LIMIT = 50;
const DEFAULT_FILTERS: ViewFilters = { relation_type: [], subtype: [], verdict: [], min_confidence: 0 };

export default function GraphPage() {
  const [params] = useSearchParams();
  const [nodes, setNodes] = useState<Map<number, GraphNode>>(new Map());
  const [edges, setEdges] = useState<Map<number, GraphEdge>>(new Map());
  const [pendingPositions, setPendingPositions] = useState<Record<string, { x: number; y: number }> | undefined>();
  const [selected, setSelected] = useState<Selection>(null);
  const [filters, setFilters] = useState<ViewFilters>(DEFAULT_FILTERS);
  const [relationTypes, setRelationTypes] = useState<RelationType[]>([]);
  const [tab, setTab] = useState<Tab>("selection");
  const [message, setMessage] = useState<{ kind: "info" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<GraphNode[] | null>(null);
  const canvas = useRef<CanvasHandle>(null);
  const filtersKey = `${filters.relation_type.join(",")}|${filters.min_confidence}`;
  const lastFiltersKey = useRef(filtersKey);

  const expandFilters: GraphFilterParams = useMemo(
    () => ({ relation_type: filters.relation_type, subtype: filters.subtype, verdict: filters.verdict, min_confidence: filters.min_confidence }),
    [filters],
  );
  const edgeFilters: GraphFilterParams = useMemo(
    () => ({ relation_type: filters.relation_type, min_confidence: filters.min_confidence }),
    [filters.relation_type, filters.min_confidence],
  );

  const fail = (e: unknown) => setMessage({ kind: "error", text: (e as Error).message });

  useEffect(() => {
    api.relationTypes().then(setRelationTypes).catch(fail);
  }, []);

  // Positions from a loaded view are applied once by the canvas, then forgotten so dragging is never undone.
  useEffect(() => {
    if (pendingPositions) setPendingPositions(undefined);
  }, [pendingPositions]);

  /** Fetch the authoritative set of relationships among these nodes and show them. */
  const show = useCallback(
    async (ids: number[]) => {
      const unique = [...new Set(ids)];
      if (unique.length > MAX_GRAPH_NODES) {
        setMessage({ kind: "error", text: `The view is limited to ${MAX_GRAPH_NODES} nodes. Remove some before adding more.` });
        return false;
      }
      const sub = await api.subgraph(unique, edgeFilters);
      setNodes(new Map(sub.nodes.map((n) => [n.id, n])));
      setEdges(new Map(sub.edges.map((e) => [e.id, e])));
      return true;
    },
    [edgeFilters],
  );

  const addAndExpand = useCallback(
    async (id: number, depth: number) => {
      setBusy(true);
      setMessage(null);
      try {
        const g: Graph = await api.neighbors(id, depth, EXPAND_LIMIT, expandFilters);
        const before = nodes.size;
        const ids = [...nodes.keys(), ...g.nodes.map((n) => n.id)];
        const ok = await show(ids);
        if (ok) {
          const added = new Set(ids).size - before;
          setMessage({
            kind: "info",
            text: added === 0 ? "No new neighbors match the current filters." : `Added ${added} node${added === 1 ? "" : "s"}.${g.notes.length ? " " + g.notes.join(" ") : ""}`,
          });
        }
      } catch (e) {
        fail(e);
      } finally {
        setBusy(false);
      }
    },
    [expandFilters, nodes, show],
  );

  // Deep link from an indicator page: /graph?node=ID
  const deepLinked = useRef(false);
  useEffect(() => {
    const raw = params.get("node");
    if (!raw || deepLinked.current) return;
    deepLinked.current = true;
    const id = Number(raw);
    if (Number.isInteger(id) && id > 0) {
      setSelected({ kind: "node", id });
      void addAndExpand(id, 1);
    }
  }, [params, addAndExpand]);

  // Changing relationship filters redraws the relationships among nodes already on screen.
  useEffect(() => {
    if (lastFiltersKey.current === filtersKey) return;
    lastFiltersKey.current = filtersKey;
    if (nodes.size) void show([...nodes.keys()]).catch(fail);
  }, [filtersKey, nodes, show]);

  async function search() {
    setMessage(null);
    try {
      const page = await api.graphNodes({ q: query.trim(), limit: 10, sort: "degree" });
      setResults(page.items);
    } catch (e) {
      fail(e);
    }
  }

  async function addNodes(ids: number[]) {
    setBusy(true);
    try {
      await show([...nodes.keys(), ...ids]);
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  async function mostConnected() {
    setMessage(null);
    try {
      const page = await api.graphNodes({ limit: 10, sort: "degree", min_degree: 1 });
      if (!page.items.length) setMessage({ kind: "info", text: "Nothing is connected yet. Ingest a report first." });
      else await addNodes(page.items.map((n) => n.id));
    } catch (e) {
      fail(e);
    }
  }

  function removeNode(id: number) {
    setNodes((m) => { const n = new Map(m); n.delete(id); return n; });
    setEdges((m) => new Map([...m].filter(([, e]) => e.source !== id && e.target !== id)));
    setSelected(null);
  }

  function clearAll() {
    setNodes(new Map());
    setEdges(new Map());
    setSelected(null);
    setMessage(null);
  }

  async function saveView(name: string, overwrite: boolean) {
    const positions = canvas.current?.getPositions() ?? {};
    await api.saveView(name, filters, { node_ids: [...nodes.keys()], positions }, overwrite);
    setMessage({ kind: "info", text: `Saved view “${name}”.` });
  }

  async function loadView(id: number) {
    setBusy(true);
    setMessage(null);
    try {
      const v = await api.loadView(id);
      setFilters({ ...DEFAULT_FILTERS, ...v.filters });
      lastFiltersKey.current = `${v.filters.relation_type.join(",")}|${v.filters.min_confidence}`;
      setNodes(new Map(v.graph.nodes.map((n) => [n.id, n])));
      setEdges(new Map(v.graph.edges.map((e) => [e.id, e])));
      setPendingPositions(v.layout.positions);
      setSelected(null);
      setMessage({
        kind: "info",
        text: v.missing_node_ids.length
          ? `Loaded “${v.name}”. ${v.missing_node_ids.length} node(s) no longer exist (their documents were deleted) and were left out.`
          : `Loaded “${v.name}”.`,
      });
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  }

  const nodeList = [...nodes.values()];
  const edgeList = [...edges.values()];
  const selectedNode = selected?.kind === "node" ? nodes.get(selected.id) : undefined;
  const ids = [...nodes.keys()];
  const checkedRelations = filters.relation_type.length ? filters.relation_type : relationTypes.map((r) => r.relation_type);

  function toggleRelation(rt: string) {
    const all = relationTypes.map((r) => r.relation_type);
    const next = checkedRelations.includes(rt) ? checkedRelations.filter((x) => x !== rt) : [...checkedRelations, rt];
    if (next.length === 0) return; // at least one relationship type must stay selected
    setFilters({ ...filters, relation_type: next.length === all.length ? [] : next });
  }

  const tabBtn = (t: Tab, label: string) => (
    <button
      role="tab" aria-selected={tab === t} onClick={() => setTab(t)}
      className={`rounded-md px-3 py-1 text-sm ${tab === t ? "bg-slate-200 dark:bg-slate-800" : "text-slate-600 dark:text-slate-400"}`}
    >
      {label}
    </button>
  );

  return (
    <section className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Graph</h1>
        <p className="text-xs text-slate-500">
          Solid arrows are facts read from the text (a URL contains a host). Dashed lines are correlation signals:
          two indicators appeared close together. Neither proves malicious intent or a common operator. Double-click a
          node to expand it.
        </p>
      </div>

      <div className="flex flex-wrap items-end gap-3 text-sm">
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void search(); }}>
          <input aria-label="Find an indicator" placeholder="Find an indicator…" className={input} value={query} onChange={(e) => setQuery(e.target.value)} />
          <button className={btn} type="submit">Find</button>
        </form>
        <button className={btn} onClick={() => void mostConnected()} disabled={busy}>Add most connected</button>
        <button className={btn} onClick={clearAll} disabled={nodes.size === 0}>Clear</button>
        <span className="text-xs text-slate-500">{nodes.size} nodes · {edges.size} relationships</span>
      </div>

      {results && (
        <div className="rounded-md border border-slate-200 p-2 text-sm dark:border-slate-800">
          {results.length === 0 ? (
            <p className="text-slate-500">No indicators match.</p>
          ) : (
            <ul className="space-y-1">
              {results.map((n) => (
                <li key={n.id} className="flex flex-wrap items-center gap-2">
                  <span className="break-all font-mono text-xs">{n.value}</span>
                  <VerdictBadge verdict={n.verdict} />
                  {n.simulated && <SimulatedBadge />}
                  <span className="text-xs text-slate-500">{n.degree} relationships</span>
                  <button className={btn} disabled={nodes.has(n.id) || busy} onClick={() => void addAndExpand(n.id, 1)}>
                    {nodes.has(n.id) ? "On graph" : "Add with neighbors"}
                  </button>
                </li>
              ))}
            </ul>
          )}
          <button className={`${btn} mt-2`} onClick={() => setResults(null)}>Close results</button>
        </div>
      )}

      <fieldset className="flex flex-wrap items-center gap-4 rounded-md border border-slate-200 p-3 text-sm dark:border-slate-800">
        <legend className="px-1 text-xs text-slate-500">Filters (used when expanding; relationship filters also redraw the view)</legend>
        {relationTypes.map((r) => (
          <label key={r.relation_type} className="flex items-center gap-1" title={r.rule}>
            <input type="checkbox" checked={checkedRelations.includes(r.relation_type)} onChange={() => toggleRelation(r.relation_type)} />
            {r.label}
          </label>
        ))}
        <label className="flex items-center gap-1">
          Min confidence
          <select className={input} value={filters.min_confidence} onChange={(e) => setFilters({ ...filters, min_confidence: Number(e.target.value) })}>
            {[0, 0.2, 0.3, 0.5, 0.8, 0.9].map((v) => <option key={v} value={v}>{v === 0 ? "any" : v}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1">
          Neighbor type
          <select className={input} value={filters.subtype[0] ?? ""} onChange={(e) => setFilters({ ...filters, subtype: e.target.value ? [e.target.value] : [] })}>
            <option value="">any</option>
            {SUBTYPES.map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1">
          Neighbor verdict
          <select className={input} value={filters.verdict[0] ?? ""} onChange={(e) => setFilters({ ...filters, verdict: e.target.value ? [e.target.value as Verdict] : [] })}>
            <option value="">any</option>
            {VERDICTS.map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
      </fieldset>

      {message && (
        <p role={message.kind === "error" ? "alert" : "status"} className={`text-sm ${message.kind === "error" ? "text-red-600 dark:text-red-400" : "text-slate-600 dark:text-slate-300"}`}>
          {message.text}
        </p>
      )}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="space-y-3">
          {nodes.size === 0 ? (
            <div className="flex h-[34rem] items-center justify-center rounded-md border border-dashed border-slate-300 p-6 text-center text-sm text-slate-500 dark:border-slate-700">
              The graph is empty. Find an indicator above, or add the most connected ones. Nodes and relationships
              come only from documents you have ingested.
            </div>
          ) : (
            <GraphCanvas
              nodes={nodeList} edges={edgeList} positions={pendingPositions} selected={selected} dark={getTheme() === "dark"}
              handle={canvas}
              onSelectNode={(id) => { setSelected({ kind: "node", id }); setTab("selection"); }}
              onSelectEdge={(id) => { setSelected({ kind: "edge", id }); setTab("selection"); }}
              onExpandNode={(id) => void addAndExpand(id, 1)}
              onClear={() => setSelected(null)}
            />
          )}
          {nodes.size > 0 && (
            <ul aria-label="Legend" className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-500">
              <li>Border colour = verdict:</li>
              {VERDICTS.map((v) => (
                <li key={v} className="flex items-center gap-1">
                  <span className="inline-block h-2.5 w-2.5 rounded-full border-2" style={{ borderColor: VERDICT_COLOR[v] }} aria-hidden />
                  {v}
                </li>
              ))}
              <li>Shape = type (circle address, rounded square domain, diamond URL, hexagon e-mail, triangle CVE, square hash)</li>
              <li>Purple glow = SIMULATED</li>
              <li>Solid arrow = fact from the text · dashed line = correlation only · thicker = higher confidence</li>
            </ul>
          )}
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span>Export:</span>
            <a className={`${btn} ${ids.length ? "" : "pointer-events-none opacity-40"}`} href={api.exportUrl("json", ids, edgeFilters)} download>This view (JSON)</a>
            <a className={`${btn} ${ids.length ? "" : "pointer-events-none opacity-40"}`} href={api.exportUrl("csv", ids, edgeFilters)} download>This view (CSV)</a>
            <a className={btn} href={api.exportUrl("json", null, {})} download>Everything (JSON)</a>
            <a className={btn} href={api.exportUrl("csv", null, {})} download>Everything (CSV)</a>
          </div>
          <details className="text-sm">
            <summary className="cursor-pointer">Nodes and relationships as a list ({nodes.size} / {edges.size})</summary>
            <table className="mt-2 w-full text-left text-xs">
              <caption className="sr-only">Nodes on the graph</caption>
              <thead className="text-slate-500"><tr><th>Node</th><th>Type</th><th>Verdict</th><th>Links</th><th /></tr></thead>
              <tbody>
                {nodeList.map((n) => (
                  <tr key={n.id} className="border-t border-slate-200 dark:border-slate-800">
                    <td className="break-all py-1 font-mono">{n.value} {n.simulated && <SimulatedBadge />}</td>
                    <td>{n.subtype ?? n.type}</td><td><VerdictBadge verdict={n.verdict} /></td><td>{n.degree}</td>
                    <td><button className={btn} onClick={() => { setSelected({ kind: "node", id: n.id }); setTab("selection"); }} aria-label={`Select ${n.value}`}>Select</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <table className="mt-3 w-full text-left text-xs">
              <caption className="sr-only">Relationships on the graph</caption>
              <thead className="text-slate-500"><tr><th>From</th><th>Relationship</th><th>To</th><th>Confidence</th><th /></tr></thead>
              <tbody>
                {edgeList.map((e) => (
                  <tr key={e.id} className="border-t border-slate-200 dark:border-slate-800">
                    <td className="break-all py-1 font-mono">{nodes.get(e.source)?.value}</td>
                    <td>{e.relation_label}{e.kind === "correlation" ? " (correlation)" : ""}</td>
                    <td className="break-all font-mono">{nodes.get(e.target)?.value}</td>
                    <td>{e.confidence.toFixed(2)}</td>
                    <td><button className={btn} onClick={() => { setSelected({ kind: "edge", id: e.id }); setTab("selection"); }} aria-label={`Select relationship ${e.id}`}>Select</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </div>

        <aside className="space-y-3 rounded-md border border-slate-200 p-3 dark:border-slate-800">
          <div role="tablist" className="flex gap-1">
            {tabBtn("selection", "Selection")}
            {tabBtn("shared", "Shared infrastructure")}
            {tabBtn("views", "Saved views")}
          </div>
          {tab === "selection" && (
            <>
              {!selected && <p className="text-sm text-slate-500">Click a node or a line to see what it is and the evidence behind it.</p>}
              {selectedNode && (
                <NodePanel node={selectedNode} busy={busy} onExpand={(d) => void addAndExpand(selectedNode.id, d)} onRemove={() => removeNode(selectedNode.id)} />
              )}
              {selected?.kind === "edge" && <EdgePanel edgeId={selected.id} />}
            </>
          )}
          {tab === "shared" && (
            <SharedPanel onShow={(id) => { setSelected({ kind: "node", id }); void addAndExpand(id, 1); }} />
          )}
          {tab === "views" && (
            <ViewsPanel canSave={nodes.size > 0} onSave={saveView} onLoad={loadView} />
          )}
        </aside>
      </div>
    </section>
  );
}

