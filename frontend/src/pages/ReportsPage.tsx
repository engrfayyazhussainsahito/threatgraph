import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, type DocumentItem, type ReportPage } from "../api";
import { useAuth } from "../auth";
import { btn, input, SimulatedBadge } from "../components/badges";

const LIMIT = 20;
export const fmt = (iso: string | null | undefined) => (iso ? `${iso.replace("T", " ").slice(0, 16)} UTC` : "unknown");

export default function ReportsPage() {
  const { user } = useAuth();
  const canWrite = user?.role === "admin" || user?.role === "analyst";
  const navigate = useNavigate();
  const [page, setPage] = useState<ReportPage | null>(null);
  const [offset, setOffset] = useState(0);
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [chosen, setChosen] = useState<number[]>([]);
  const [title, setTitle] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    () => api.reports(LIMIT, offset).then(setPage).catch((e: Error) => setError(e.message)),
    [offset],
  );
  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => {
    if (canWrite) api.documents(100, 0, "processed").then((p) => setDocs(p.items)).catch((e: Error) => setError(e.message));
  }, [canWrite]);

  const toggle = (id: number) => setChosen((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id]));

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.createReport(title.trim(), chosen);
      navigate(`/reports/${r.id}`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold">Reports</h1>
        <p className="text-sm text-slate-500">
          A report keeps four kinds of content apart: what the documents say, what outside providers say, what the
          AI assistant wrote, and what an analyst concluded.
        </p>
      </div>
      {error && (
        <p role="alert" className="rounded-md border border-red-300 p-2 text-sm text-red-700 dark:text-red-300">
          {error}
        </p>
      )}
      {canWrite && (
        <form onSubmit={create} className="space-y-3 rounded-md border border-slate-200 p-4 dark:border-slate-800">
          <h2 className="font-medium">New report</h2>
          <label className="block text-sm">
            Title
            <input
              className={`${input} mt-1 block w-full`}
              value={title}
              maxLength={300}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>
          <fieldset>
            <legend className="text-sm">Documents to include ({chosen.length} selected)</legend>
            {docs.length === 0 ? (
              <p className="text-sm text-slate-500">No processed documents yet. Add one on the Documents page.</p>
            ) : (
              <ul className="mt-1 max-h-48 space-y-1 overflow-auto text-sm">
                {docs.map((d) => (
                  <li key={d.id}>
                    <label className="flex items-center gap-2">
                      <input type="checkbox" checked={chosen.includes(d.id)} onChange={() => toggle(d.id)} />
                      <span>{d.title}</span>
                      {d.simulated && <SimulatedBadge />}
                    </label>
                  </li>
                ))}
              </ul>
            )}
          </fieldset>
          <button className={btn} disabled={busy || !title.trim() || chosen.length === 0}>
            Create draft report
          </button>
        </form>
      )}
      <section aria-label="All reports">
        {!page ? (
          <p className="text-slate-500">Loading…</p>
        ) : page.items.length === 0 ? (
          <p className="text-slate-500">No reports yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="text-slate-500">
              <tr>
                <th className="py-1 pr-3">Title</th>
                <th className="pr-3">Status</th>
                <th className="pr-3">Documents</th>
                <th className="pr-3">Conclusions</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((r) => (
                <tr key={r.id} className="border-t border-slate-200 dark:border-slate-800">
                  <td className="py-1 pr-3">
                    <Link className="underline" to={`/reports/${r.id}`}>
                      {r.title}
                    </Link>
                  </td>
                  <td className="pr-3">{r.status === "final" ? "final (frozen)" : "draft"}</td>
                  <td className="pr-3">{r.document_count}</td>
                  <td className="pr-3">{r.conclusion_count}</td>
                  <td>
                    {fmt(r.created_at)} · {r.created_by ?? "unknown"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {page && page.total > LIMIT && (
          <div className="mt-3 flex items-center gap-2 text-sm">
            <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>
              Previous
            </button>
            <span>
              {offset + 1}-{Math.min(offset + LIMIT, page.total)} of {page.total}
            </span>
            <button className={btn} disabled={offset + LIMIT >= page.total} onClick={() => setOffset(offset + LIMIT)}>
              Next
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
