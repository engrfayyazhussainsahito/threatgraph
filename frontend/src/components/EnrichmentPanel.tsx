import { useCallback, useEffect, useState } from "react";
import { api, type EnrichmentProvider, type EnrichmentResult } from "../api";
import { useAuth } from "../auth";
import { btn } from "./badges";

function Result({ r }: { r: EnrichmentResult }) {
  return (
    <li className="rounded-md border border-slate-200 p-3 text-sm dark:border-slate-800">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold">{r.label}</span>
        <span className="inline-block rounded border border-slate-400 px-1.5 py-0.5 text-xs">{r.kind}</span>
        {r.stale && <span className="text-xs text-amber-700 dark:text-amber-300">stale (cache expired)</span>}
        <span className="text-xs text-slate-500">
          retrieved {new Date(r.fetched_at).toLocaleString()}
          {r.requested_by ? ` by ${r.requested_by}` : ""}
        </span>
      </div>
      {r.status === "not_found" ? (
        <p className="mt-1 text-xs">The provider has no record of this value. That does not make it benign.</p>
      ) : (
        <dl className="mt-1 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-0.5 text-xs">
          {Object.entries(r.data).map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-slate-500">{k.replace(/_/g, " ")}</dt>
              <dd className="break-all font-mono">{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
            </div>
          ))}
        </dl>
      )}
      <p className="mt-1 text-xs text-slate-500">{r.attribution} {r.note}</p>
      {r.source_url && (
        <p className="text-xs">
          <a className="underline" href={r.source_url} target="_blank" rel="noreferrer noopener">Open at the provider</a>
        </p>
      )}
    </li>
  );
}

/** Outside data about an indicator. Kept visually separate from observed facts, and never changes the verdict. */
export default function EnrichmentPanel({ iocId, subtype }: { iocId: number; subtype: string | null }) {
  const { user } = useAuth();
  const canLookUp = user?.role === "admin" || user?.role === "analyst";
  const [providers, setProviders] = useState<EnrichmentProvider[]>([]);
  const [results, setResults] = useState<EnrichmentResult[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    Promise.all([api.enrichmentProviders(), api.enrichmentResults(iocId)])
      .then(([p, r]) => {
        setProviders(p);
        setResults(r);
      })
      .catch((e: Error) => setError(e.message));
  }, [iocId]);
  useEffect(load, [load]);

  async function run(p: EnrichmentProvider, refresh: boolean) {
    setBusy(p.name);
    setError(null);
    try {
      const r = await api.enrich(iocId, p.name, refresh);
      setResults((cur) => [...cur.filter((x) => x.provider !== r.provider), r].sort((a, b) => a.provider.localeCompare(b.provider)));
    } catch (e) {
      setError(`${p.label}: ${(e as Error).message}`);
    } finally {
      setBusy(null);
    }
  }

  const usable = providers.filter((p) => subtype && p.subtypes.includes(subtype));

  return (
    <div className="space-y-2">
      <h2 className="text-sm font-semibold">Enrichment (outside data)</h2>
      <p className="text-xs text-slate-500">
        Lookups are manual, cached and rate-limited. Results are labelled with their source and time, are not
        observations from your reports, and never set the verdict.
      </p>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {canLookUp && (
        <ul className="space-y-1">
          {usable.map((p) => {
            const have = results.find((r) => r.provider === p.name);
            return (
              <li key={p.name} className="flex flex-wrap items-center gap-2 text-sm">
                <button
                  className={btn}
                  disabled={!p.available || busy !== null}
                  onClick={() => void run(p, Boolean(have))}
                  aria-label={`${have ? "Refresh" : "Look up with"} ${p.label}`}
                >
                  {have ? "Refresh" : "Look up"}: {p.label}
                </button>
                {p.sends_data_to_third_party && p.available && (
                  <span className="text-xs text-amber-700 dark:text-amber-300">
                    sends this value to a third party · {p.rate_per_minute}/min limit
                  </span>
                )}
                {!p.available && <span className="text-xs text-slate-500">unavailable: {p.unavailable_reason}</span>}
              </li>
            );
          })}
          {usable.length === 0 && providers.length > 0 && (
            <li className="text-xs text-slate-500">No provider supports this indicator type.</li>
          )}
        </ul>
      )}
      {results.length === 0 ? (
        <p className="text-sm text-slate-500">No enrichment results stored for this indicator.</p>
      ) : (
        <ul className="space-y-2">{results.map((r) => <Result key={r.provider} r={r} />)}</ul>
      )}
    </div>
  );
}
