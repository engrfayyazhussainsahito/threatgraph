import { useEffect, useState } from "react";
import { api, type AuditPage as Page } from "../api";

const LIMIT = 25;

export default function AuditPage() {
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<Page | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.audit(LIMIT, offset).then(setPage).catch((e: Error) => setError(e.message));
  }, [offset]);

  if (error) return <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>;
  if (!page) return <p className="text-slate-500">Loading…</p>;

  const last = Math.min(offset + LIMIT, page.total);
  const btn = "rounded-md border border-slate-300 px-2.5 py-1 text-sm disabled:opacity-40 dark:border-slate-700";

  return (
    <section className="space-y-4">
      <h1 className="text-xl font-semibold tracking-tight">Audit log</h1>
      <table className="w-full text-left text-sm">
        <thead className="text-slate-500">
          <tr>
            <th className="py-2">Time</th>
            <th>Actor</th>
            <th>Action</th>
            <th>Target</th>
            <th>IP</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
          {page.items.map((a) => (
            <tr key={a.id}>
              <td className="whitespace-nowrap py-2">{new Date(a.timestamp).toLocaleString()}</td>
              <td>{a.actor_email ?? "—"}</td>
              <td className="font-mono text-xs">{a.action}</td>
              <td>{a.target ?? "—"}</td>
              <td>{a.ip ?? "—"}</td>
              <td className="max-w-xs truncate">{a.detail ?? ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex items-center gap-3 text-sm">
        <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>
          Newer
        </button>
        <span className="text-slate-500">
          {page.total === 0 ? "No entries" : `${offset + 1}–${last} of ${page.total}`}
        </span>
        <button className={btn} disabled={last >= page.total} onClick={() => setOffset(offset + LIMIT)}>
          Older
        </button>
      </div>
    </section>
  );
}
