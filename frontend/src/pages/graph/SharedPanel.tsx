import { useEffect, useState } from "react";
import { api, type SharedInfrastructure } from "../../api";
import { btn, input, SimulatedBadge, VerdictBadge } from "../../components/badges";

export default function SharedPanel({ onShow }: { onShow(nodeId: number): void }) {
  const [min, setMin] = useState(2);
  const [data, setData] = useState<SharedInfrastructure | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setData(null);
    setError(null);
    api.sharedInfrastructure(min).then(setData).catch((e: Error) => setError(e.message));
  }, [min]);

  return (
    <div className="space-y-3 text-sm">
      <p className="rounded border border-amber-500/60 p-2 text-xs">
        <strong>Correlation signal, not proof.</strong> The same address or domain in several reports can mean
        related activity, but also shared hosting, a CDN, a public service or coincidence. It does not show a common
        operator.
      </p>
      <label className="flex items-center gap-2 text-xs">
        Seen in at least
        <select className={input} value={min} onChange={(e) => setMin(Number(e.target.value))} aria-label="Minimum documents">
          {[2, 3, 5].map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
        documents
      </label>
      {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
      {!data && !error && <p className="text-slate-500">Loading…</p>}
      {data && data.pivots.length === 0 && (
        <p className="text-slate-500">
          No address or domain appears in {min} or more documents yet. Ingest more reports to find overlaps.
        </p>
      )}
      {data && data.excluded_non_public > 0 && (
        <p className="text-xs text-slate-500">
          {data.excluded_non_public} non-routable value(s) (private, loopback, link-local) were left out.
        </p>
      )}
      <ul className="space-y-3">
        {data?.pivots.map((p) => (
          <li key={p.node.id} className="rounded border border-slate-200 p-3 dark:border-slate-800">
            <div className="flex flex-wrap items-center gap-2">
              <span className="break-all font-mono text-xs font-semibold">{p.node.value}</span>
              <VerdictBadge verdict={p.node.verdict} />
              {p.node.simulated && <SimulatedBadge />}
              <span className="text-xs text-slate-500">
                {p.document_count} documents · signal {p.score.toFixed(2)} · {p.neighbor_total} related indicators
              </span>
              <button className={btn} onClick={() => onShow(p.node.id)}>
                Show in graph
              </button>
            </div>
            <p className="mt-1 text-xs">{p.explanation}</p>
            <ul className="mt-2 space-y-1 text-xs">
              {p.documents.map((d) => (
                <li key={d.id}>
                  <span className="font-medium">{d.title}</span>
                  {d.published_at && <span className="text-slate-500"> ({new Date(d.published_at).toLocaleDateString()})</span>}
                  {d.neighbors.length > 0 ? (
                    <span className="text-slate-500"> — appears with {d.neighbors.map((n) => n.value).join(", ")}</span>
                  ) : (
                    <span className="text-slate-500"> — no related indicators recorded</span>
                  )}
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
    </div>
  );
}
