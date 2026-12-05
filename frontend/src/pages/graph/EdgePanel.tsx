import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type EdgeDetail } from "../../api";
import { VerdictBadge } from "../../components/badges";

/** Mark the first occurrence of each given string. Plain React text nodes: nothing is parsed as HTML. */
export function highlight(text: string, needles: (string | undefined)[]): ReactNode[] {
  const spans: [number, number][] = [];
  for (const n of needles) {
    if (!n) continue;
    const at = text.indexOf(n);
    if (at >= 0 && !spans.some(([a, b]) => at < b && at + n.length > a)) spans.push([at, at + n.length]);
  }
  spans.sort((a, b) => a[0] - b[0]);
  const out: ReactNode[] = [];
  let pos = 0;
  spans.forEach(([a, b], i) => {
    out.push(text.slice(pos, a));
    out.push(
      <mark key={i} className="rounded bg-yellow-200 px-0.5 text-slate-900">
        {text.slice(a, b)}
      </mark>,
    );
    pos = b;
  });
  out.push(text.slice(pos));
  return out;
}

export default function EdgePanel({ edgeId }: { edgeId: number }) {
  const [edge, setEdge] = useState<EdgeDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setEdge(null);
    setError(null);
    api.edge(edgeId).then(setEdge).catch((e: Error) => setError(e.message));
  }, [edgeId]);

  if (error) return <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>;
  if (!edge) return <p className="text-sm text-slate-500">Loading relationship…</p>;
  const correlation = edge.kind === "correlation";
  return (
    <div className="space-y-2 text-sm" aria-label="Selected relationship">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold">{edge.relation_label}</span>
        <span
          className={`rounded border px-1.5 py-0.5 text-xs ${
            correlation ? "border-amber-500 text-amber-700 dark:text-amber-300" : "border-slate-400 text-slate-600 dark:text-slate-300"
          }`}
        >
          {correlation ? "Correlation signal, not proof" : "Structural fact"}
        </span>
        <span className="text-xs text-slate-500">confidence {edge.confidence.toFixed(2)}</span>
      </div>
      <p className="flex flex-wrap items-center gap-1 text-xs">
        <span className="break-all font-mono">{edge.source_node.value}</span>
        <VerdictBadge verdict={edge.source_node.verdict} />
        <span aria-hidden>{correlation ? "↔" : "→"}</span>
        <span className="break-all font-mono">{edge.target_node.value}</span>
        <VerdictBadge verdict={edge.target_node.verdict} />
      </p>
      <p>{edge.explanation}</p>
      <details className="text-xs text-slate-500">
        <summary className="cursor-pointer">How the confidence is computed</summary>
        <p className="mt-1">{edge.rule}</p>
      </details>
      <p className="text-xs text-slate-500">
        {edge.document_count} document(s), {edge.evidence_count} passage(s) ·{" "}
        {edge.first_seen ? new Date(edge.first_seen).toLocaleDateString() : "—"} to{" "}
        {edge.last_seen ? new Date(edge.last_seen).toLocaleDateString() : "—"}
      </p>
      <div>
        <h3 className="mb-1 text-xs font-semibold">Evidence ({edge.evidence_shown} of {edge.evidence_count})</h3>
        <ul className="space-y-2">
          {edge.evidence.map((ev) => (
            <li key={ev.id} className="rounded border border-slate-200 p-2 dark:border-slate-800">
              <div className="mb-1 flex flex-wrap gap-2 text-xs text-slate-500">
                <span>#{ev.id}</span>
                {ev.document_id && (
                  <Link className="underline" to={`/documents/${ev.document_id}`}>
                    {ev.document_title ?? `document ${ev.document_id}`}
                  </Link>
                )}
                {ev.location?.page != null && <span>page {ev.location.page}</span>}
                <span>confidence {ev.confidence.toFixed(2)} · {ev.extracted_by}</span>
              </div>
              <p className="whitespace-pre-wrap break-words font-mono text-xs">
                {highlight(ev.evidence_text, [ev.location?.src?.raw, ev.location?.dst?.raw])}
              </p>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
