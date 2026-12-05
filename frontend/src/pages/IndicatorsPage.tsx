import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, VERDICTS, type IocPage } from "../api";
import { btn, input, SimulatedBadge, VerdictBadge } from "../components/badges";

const LIMIT = 25;
const SUBTYPES = ["ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256", "cve"];

export default function IndicatorsPage() {
  const [params, setParams] = useSearchParams();
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<IocPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState(params.get("q") ?? "");
  const subtype = params.get("subtype") ?? "";
  const verdict = params.get("verdict") ?? "";
  const q = params.get("q") ?? "";
  const sort = params.get("sort") ?? "recent";
  const documentId = params.get("document_id") ?? "";

  useEffect(() => {
    setError(null);
    api
      .iocs({ subtype, verdict, q, sort, document_id: documentId ? Number(documentId) : undefined, limit: LIMIT, offset })
      .then(setPage)
      .catch((e: Error) => setError(e.message));
  }, [subtype, verdict, q, sort, documentId, offset]);

  const set = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setOffset(0);
    setParams(next, { replace: true });
  };

  return (
    <section className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Indicators</h1>
      <div className="flex flex-wrap items-end gap-3 text-sm">
        <form onSubmit={(e) => { e.preventDefault(); set("q", search.trim()); }} className="flex gap-2">
          <input aria-label="Search indicators" placeholder="Search value…" className={input} value={search}
            onChange={(e) => setSearch(e.target.value)} />
          <button className={btn} type="submit">Search</button>
        </form>
        <label className="flex items-center gap-1">Type
          <select className={input} value={subtype} onChange={(e) => set("subtype", e.target.value)}>
            <option value="">all</option>
            {SUBTYPES.map((s) => <option key={s}>{s}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1">Verdict
          <select className={input} value={verdict} onChange={(e) => set("verdict", e.target.value)}>
            <option value="">all</option>
            {VERDICTS.map((v) => <option key={v}>{v}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1">Sort
          <select className={input} value={sort} onChange={(e) => set("sort", e.target.value)}>
            <option value="recent">last seen</option>
            <option value="evidence">most evidence</option>
            <option value="value">value</option>
          </select>
        </label>
        {documentId && (
          <button className={btn} onClick={() => set("document_id", "")}>Document #{documentId} ✕</button>
        )}
      </div>

      {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
      {!page ? (
        <p className="text-slate-500">Loading…</p>
      ) : page.items.length === 0 ? (
        <p className="text-slate-500">No indicators match. Indicators appear after a document is ingested.</p>
      ) : (
        <table className="w-full text-left text-sm">
          <thead className="text-slate-500">
            <tr><th className="py-2">Value</th><th>Type</th><th>Verdict</th><th>Evidence</th><th>Documents</th><th>Last seen</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {page.items.map((i) => (
              <tr key={i.id}>
                <td className="max-w-md break-all py-2 font-mono text-xs">
                  <Link className="underline" to={`/indicators/${i.id}`}>{i.value}</Link>{" "}
                  {i.simulated && <SimulatedBadge />}
                </td>
                <td>{i.subtype}</td>
                <td><VerdictBadge verdict={i.verdict} /></td>
                <td>{i.evidence_count}</td>
                <td>{i.document_count}</td>
                <td className="whitespace-nowrap">{i.last_seen ? new Date(i.last_seen).toLocaleDateString() : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {page && page.total > 0 && (
        <div className="flex items-center gap-3 text-sm">
          <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>Previous</button>
          <span className="text-slate-500">{offset + 1}–{Math.min(offset + LIMIT, page.total)} of {page.total}</span>
          <button className={btn} disabled={offset + LIMIT >= page.total} onClick={() => setOffset(offset + LIMIT)}>Next</button>
        </div>
      )}
    </section>
  );
}
