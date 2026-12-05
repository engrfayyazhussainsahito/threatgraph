import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, type DocumentPage } from "../api";
import { useAuth } from "../auth";
import { btn, input, SimulatedBadge, StatusBadge } from "../components/badges";

const LIMIT = 20;

export default function DocumentsPage() {
  const { user } = useAuth();
  const canIngest = user?.role === "admin" || user?.role === "analyst";
  const [offset, setOffset] = useState(0);
  const [status, setStatus] = useState("");
  const [page, setPage] = useState<DocumentPage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const location = useLocation();
  const [notice, setNotice] = useState<string | null>((location.state as { notice?: string } | null)?.notice ?? null);
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [published, setPublished] = useState("");
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    () => api.documents(LIMIT, offset, status || undefined).then(setPage).catch((e: Error) => setError(e.message)),
    [offset, status],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const active = page?.items.some((d) => d.status === "pending" || d.status === "processing") ?? false;
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => void load(), 2000);
    return () => clearInterval(t);
  }, [active, load]);

  async function run(action: () => Promise<string>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setNotice(await action());
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const submitFile = (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    void run(async () => {
      const doc = await api.uploadDocument(file, title, published);
      setFile(null);
      setTitle("");
      (e.target as HTMLFormElement).reset();
      return doc.duplicate ? `Already ingested as document #${doc.id}; nothing was reprocessed.` : `Uploaded as document #${doc.id}.`;
    });
  };
  const submitUrl = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      const doc = await api.ingestUrl(url, "");
      setUrl("");
      return `Fetching queued as document #${doc.id}.`;
    });
  };
  const loadSamples = () =>
    void run(async () => {
      const r = await api.loadSamples();
      return `Sample reports: ${r.filter((x) => x.status === "processed").length} loaded, ${r.filter((x) => x.status === "skipped").length} already present.`;
    });

  return (
    <section className="space-y-5">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold tracking-tight">Documents</h1>
        {user?.role === "admin" && (
          <button className={btn} disabled={busy} onClick={loadSamples}>
            Load SIMULATED sample reports
          </button>
        )}
      </div>

      {canIngest && (
        <div className="grid gap-4 rounded-md border border-slate-200 p-4 dark:border-slate-800 md:grid-cols-2">
          <form onSubmit={submitFile} className="space-y-2">
            <h2 className="text-sm font-semibold">Upload a report</h2>
            <p className="text-xs text-slate-500">txt, md, csv, log, json, html or pdf; checked on the server.</p>
            <input aria-label="Report file" type="file" accept=".txt,.md,.csv,.log,.json,.html,.htm,.pdf"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="block w-full text-sm" />
            <div className="flex flex-wrap gap-2">
              <input aria-label="Title (optional)" placeholder="Title (optional)" className={input} value={title}
                onChange={(e) => setTitle(e.target.value)} maxLength={200} />
              <input aria-label="Published date" type="date" className={input} value={published}
                onChange={(e) => setPublished(e.target.value)} />
            </div>
            <button className={btn} type="submit" disabled={!file || busy}>Upload</button>
          </form>
          <form onSubmit={submitUrl} className="space-y-2">
            <h2 className="text-sm font-semibold">Fetch a web page</h2>
            <p className="text-xs text-slate-500">
              Fetched by the server with SSRF protection: only public http(s) addresses on ports 80, 443, 8080, 8443.
            </p>
            <input aria-label="Report URL" type="url" required placeholder="https://…" className={`${input} w-full`}
              value={url} onChange={(e) => setUrl(e.target.value)} />
            <button className={btn} type="submit" disabled={!url || busy}>Fetch</button>
          </form>
        </div>
      )}

      {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
      {notice && <p role="status" className="text-sm text-green-700 dark:text-green-400">{notice}</p>}

      <div className="flex items-center gap-2 text-sm">
        <label htmlFor="status-filter">Status</label>
        <select id="status-filter" className={input} value={status}
          onChange={(e) => { setOffset(0); setStatus(e.target.value); }}>
          <option value="">all</option>
          {["pending", "processing", "processed", "failed"].map((s) => <option key={s}>{s}</option>)}
        </select>
      </div>

      {!page ? (
        <p className="text-slate-500">Loading…</p>
      ) : page.items.length === 0 ? (
        <p className="text-slate-500">No documents yet.{canIngest ? " Upload a report or fetch a URL to begin." : ""}</p>
      ) : (
        <table className="w-full text-left text-sm">
          <thead className="text-slate-500">
            <tr><th className="py-2">Title</th><th>Status</th><th>Indicators</th><th>Source</th><th>Added</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {page.items.map((d) => (
              <tr key={d.id}>
                <td className="py-2">
                  <Link className="underline" to={`/documents/${d.id}`}>{d.title}</Link>{" "}
                  {d.simulated && <SimulatedBadge />}
                </td>
                <td><StatusBadge status={d.status} /></td>
                <td>{d.indicator_count}</td>
                <td>{d.source_type}</td>
                <td className="whitespace-nowrap">{new Date(d.collected_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {page && page.total > LIMIT && (
        <div className="flex items-center gap-3 text-sm">
          <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))}>Newer</button>
          <span className="text-slate-500">{offset + 1}–{Math.min(offset + LIMIT, page.total)} of {page.total}</span>
          <button className={btn} disabled={offset + LIMIT >= page.total} onClick={() => setOffset(offset + LIMIT)}>Older</button>
        </div>
      )}
    </section>
  );
}
