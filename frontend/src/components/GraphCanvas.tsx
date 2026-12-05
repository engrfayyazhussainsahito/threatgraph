import cytoscape, { type Core } from "cytoscape";
import { useEffect, useImperativeHandle, useRef, type Ref } from "react";
import type { GraphEdge, GraphNode } from "../api";
import { toElements } from "../graphModel";

export interface CanvasHandle {
  getPositions(): Record<string, { x: number; y: number }>;
  fit(): void;
}

export interface CanvasProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  positions?: Record<string, { x: number; y: number }>; // when set for every node, layout is skipped
  selected: { kind: "node" | "edge"; id: number } | null;
  dark: boolean;
  onSelectNode(id: number): void;
  onSelectEdge(id: number): void;
  onExpandNode(id: number): void;
  onClear(): void;
  handle?: Ref<CanvasHandle>;
}

function stylesheet(dark: boolean): cytoscape.StylesheetJson {
  const text = dark ? "#e2e8f0" : "#0f172a";
  const fill = dark ? "#1e293b" : "#f1f5f9";
  return [
    {
      selector: "node",
      style: {
        label: "data(label)", shape: "data(shape)" as unknown as "ellipse", "background-color": fill,
        "border-width": 3, "border-color": "data(color)", color: text, "font-size": 10,
        "text-valign": "bottom", "text-margin-y": 5, width: 26, height: 26, "text-wrap": "none",
        "text-background-color": dark ? "#020617" : "#ffffff", "text-background-opacity": 0.85,
        "text-background-padding": "2px", "min-zoomed-font-size": 6,
        "underlay-color": "#8b5cf6", "underlay-opacity": 0, "underlay-padding": 6,
      },
    },
    { selector: "node[simulated = 1]", style: { "underlay-opacity": 0.35 } },
    {
      selector: "edge",
      style: {
        width: "data(width)", "line-color": dark ? "#64748b" : "#94a3b8", "curve-style": "bezier",
        opacity: 0.85,
      },
    },
    // Structural links are facts about syntax: solid with an arrow. Correlation links are dashed.
    {
      selector: "edge[kind = 'structural']",
      style: { "target-arrow-shape": "triangle", "target-arrow-color": dark ? "#64748b" : "#94a3b8" },
    },
    { selector: "edge[kind = 'correlation']", style: { "line-style": "dashed" } },
    { selector: ":selected", style: { "overlay-color": "#facc15", "overlay-opacity": 0.35, "overlay-padding": 6 } },
  ] as cytoscape.StylesheetJson;
}

export default function GraphCanvas(props: CanvasProps) {
  const box = useRef<HTMLDivElement>(null);
  const cy = useRef<Core | null>(null);
  const cb = useRef(props);
  cb.current = props;

  useImperativeHandle(
    props.handle,
    () => ({
      getPositions() {
        const out: Record<string, { x: number; y: number }> = {};
        cy.current?.nodes().forEach((n) => {
          const p = n.position();
          out[String(n.data("nodeId"))] = { x: Math.round(p.x * 10) / 10, y: Math.round(p.y * 10) / 10 };
        });
        return out;
      },
      fit() {
        cy.current?.fit(undefined, 30);
      },
    }),
    [],
  );

  useEffect(() => {
    if (!box.current) return;
    const core = cytoscape({ container: box.current, elements: [], minZoom: 0.15, maxZoom: 3, wheelSensitivity: 0.3 });
    cy.current = core;
    core.on("tap", "node", (e) => cb.current.onSelectNode(e.target.data("nodeId")));
    core.on("tap", "edge", (e) => cb.current.onSelectEdge(e.target.data("edgeId")));
    core.on("dbltap", "node", (e) => cb.current.onExpandNode(e.target.data("nodeId")));
    core.on("tap", (e) => e.target === core && cb.current.onClear());
    return () => {
      core.destroy();
      cy.current = null;
    };
  }, []);

  useEffect(() => {
    cy.current?.style(stylesheet(props.dark));
  }, [props.dark]);

  // Sync the drawing with the data without discarding positions the user dragged nodes to.
  useEffect(() => {
    const core = cy.current;
    if (!core) return;
    const want = toElements(props.nodes, props.edges, props.positions);
    const wantIds = new Set(want.map((e) => e.data.id));
    let addedNodes = 0;
    core.batch(() => {
      core.elements().filter((el) => !wantIds.has(el.id())).remove();
      const added = want.filter((e) => core.getElementById(e.data.id).empty());
      addedNodes = added.filter((e) => e.group === "nodes").length;
      if (added.length) core.add(added);
    });
    const everyNodePlaced = props.nodes.length > 0 && props.nodes.every((n) => props.positions?.[String(n.id)]);
    if (everyNodePlaced) {
      core.nodes().forEach((n) => {
        const p = props.positions?.[String(n.data("nodeId"))];
        if (p) n.position(p);
      });
      core.fit(undefined, 30);
    } else if (addedNodes > 0) {  // edge-only changes (filters) must not rearrange the picture
      core
        .layout({
          name: "cose", animate: false, fit: true, padding: 40, nodeRepulsion: () => 60000,
          idealEdgeLength: () => 100, nodeOverlap: 30, componentSpacing: 50, gravity: 1.2, numIter: 1500,
        } as cytoscape.LayoutOptions)
        .run();
    }
    // Only structure changes matter here; positions are applied as part of loading a saved view.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.nodes, props.edges]);

  useEffect(() => {
    const core = cy.current;
    if (!core) return;
    core.elements().unselect();
    if (props.selected) core.getElementById(props.selected.kind === "node" ? `n${props.selected.id}` : `e${props.selected.id}`).select();
  }, [props.selected, props.nodes, props.edges]);

  return (
    <div
      ref={box}
      role="img"
      aria-label="Knowledge graph. The same nodes and relationships are listed in the tables below."
      className="h-[34rem] w-full rounded-md border border-slate-200 dark:border-slate-800"
    />
  );
}
