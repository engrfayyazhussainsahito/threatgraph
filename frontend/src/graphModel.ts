// Pure helpers that turn API graph data into what the canvas draws. No DOM, so they are unit-tested.
import type { Graph, GraphEdge, GraphNode, Verdict } from "./api";

export const MAX_GRAPH_NODES = 300;

export const VERDICT_COLOR: Record<Verdict, string> = {
  malicious: "#dc2626",
  suspicious: "#d97706",
  benign: "#16a34a",
  example: "#0284c7",
  unknown: "#64748b",
};

export function shapeFor(node: GraphNode): string {
  switch (node.subtype) {
    case "ipv4":
    case "ipv6":
      return "ellipse";
    case "domain":
      return "round-rectangle";
    case "url":
      return "diamond";
    case "email":
      return "hexagon";
    case "cve":
      return "triangle";
    default:
      return "rectangle"; // hashes and everything else
  }
}

export function labelFor(node: GraphNode, max = 22): string {
  const text = node.value.replace(/^https?:\/\//, "");
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function nodeElement(node: GraphNode, position?: { x: number; y: number }) {
  return {
    group: "nodes" as const,
    data: {
      id: `n${node.id}`,
      nodeId: node.id,
      label: labelFor(node),
      full: node.value,
      shape: shapeFor(node),
      color: VERDICT_COLOR[node.verdict],
      simulated: node.simulated ? 1 : 0,
    },
    ...(position ? { position } : {}),
  };
}

export function edgeElement(edge: GraphEdge) {
  return {
    group: "edges" as const,
    data: {
      id: `e${edge.id}`,
      edgeId: edge.id,
      source: `n${edge.source}`,
      target: `n${edge.target}`,
      kind: edge.kind,
      width: 1 + Math.round(edge.confidence * 4),
      confidence: edge.confidence,
    },
  };
}

export function toElements(nodes: GraphNode[], edges: GraphEdge[], positions: Record<string, { x: number; y: number }> = {}) {
  const present = new Set(nodes.map((n) => n.id));
  return [
    ...nodes.map((n) => nodeElement(n, positions[String(n.id)])),
    ...edges.filter((e) => present.has(e.source) && present.has(e.target)).map(edgeElement),
  ];
}

export function mergeGraph(
  current: { nodes: Map<number, GraphNode>; edges: Map<number, GraphEdge> },
  incoming: Graph,
): { nodes: Map<number, GraphNode>; edges: Map<number, GraphEdge> } {
  const nodes = new Map(current.nodes);
  for (const n of incoming.nodes) nodes.set(n.id, n);
  const edges = new Map(current.edges);
  for (const e of incoming.edges) edges.set(e.id, e);
  return { nodes, edges };
}

/** Nodes that would be added if this graph were merged in; used to enforce the on-screen limit. */
export function newNodeCount(current: Map<number, GraphNode>, incoming: Graph): number {
  return incoming.nodes.filter((n) => !current.has(n.id)).length;
}
