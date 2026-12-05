import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, type AiAnswer, type DocumentDetail, type SuggestResult, type TechniqueMapping } from "../api";
import { useAuth } from "../auth";
import { btn, SimulatedBadge, StatusBadge } from "../components/badges";
import AnswerCard from "../components/AnswerCard";
import MappingList from "../components/MappingList";

export default function DocumentDetailPage() {
  const { id } = useParams();
  const docId = Number(id);
  const { user } = useAuth();
  const navigate = useNavigate();
  const [doc, setDoc] = useState<DocumentDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);

  useEffect(() => {
    let stop = false;
    const tick = () =>
      api.document(docId).then((d) => {
        if (stop) return;
        setDoc(d);
        if (d.status === "pending" || d.status === "processing") timer = setTimeout(tick, 2000);
      }).catch((e: Error) => !stop && setError(e.message));
    let timer: ReturnType<typeof setTimeout> | undefined;
    void tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [docId]);

  async function remove() {
    try {
      const r = await api.deleteDocument(docId);
      navigate("/documents", {
        state: { notice: `Deleted: ${r.evidence_deleted} evidence rows, ${r.indicators_deleted} indicators, ${r.verdicts_reset} verdicts reset.` },
      });
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const [mappings, setMappings] = useState<TechniqueMapping[]>([]);
  const [suggest, setSuggest] = useState<SuggestResult | null>(null);
  const [mapError, setMapError] = useState<string | null>(null);
  const status = doc?.status;
  useEffect(() => {
    if (status !== "processed") return;
    api.mappings({ document_id: docId, limit: 200 }).then((p) => setMappings(p.items)).catch(() => setMappings([]));
  }, [docId, status]);

  const [summary, setSummary] = useState<AiAnswer | null>(null);
  const [summaryBusy, setSummaryBusy] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);
  async function summarize(useAi: boolean) {
    setSummaryBusy(true);
    setSummaryError(null);
    try {
      setSummary(await api.aiSummarize(docId, useAi));
    } catch (e) {
      setSummaryError((e as Error).message);
    } finally {
      setSummaryBusy(false);
    }
  }

  async function suggestTechniques() {
    setMapError(null);
    try {
      setSuggest(await api.suggestTechniques(docId));
      setMappings((await api.mappings({ document_id: docId, limit: 200 })).items);
    } catch (e) {
      setMapError((e as Error).message);
    }
  }

  if (error) return <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>;
  if (!doc) return <p className="text-slate-500">Loading…</p>;

  const ex = doc.extraction;
  const suppressed = ex?.suppressed ?? [];

  return (
    <section className="space-y-5">
      <p className="text-sm"><Link className="underline" to="/documents">← Documents</Link></p>
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-semibold tracking-tight">{doc.title}</h1>
        <StatusBadge status={doc.status} />
        {doc.simulated && <SimulatedBadge />}
      </div>
      {doc.error && <p role="alert" className="text-red-600 dark:text-red-400">Failed: {doc.error}</p>}

      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-slate-500">Source</dt>
        <dd>{doc.source_type}{doc.source_ref ? ` · ${doc.source_ref}` : ""}</dd>
        <dt className="text-slate-500">Type / size</dt>
        <dd>{doc.kind ?? "—"} · {doc.mime ?? "—"} · {doc.size ?? "—"} bytes</dd>
        <dt className="text-slate-500">SHA-256</dt>
        <dd className="break-all font-mono text-xs">{doc.sha256 ?? "—"}</dd>
        <dt className="text-slate-500">Submitted by</dt>
        <dd>{doc.submitted_by_email ?? "—"}</dd>
        <dt className="text-slate-500">Published / collected</dt>
        <dd>{doc.published_at ? new Date(doc.published_at).toLocaleDateString() : "not given"} · {new Date(doc.collected_at).toLocaleString()}</dd>
        <dt className="text-slate-500">Indicators</dt>
        <dd>
          {doc.indicator_count > 0 ? (
            <Link className="underline" to={`/indicators?document_id=${doc.id}`}>{doc.indicator_count} found</Link>
          ) : "0"}
          {ex?.unique_by_type && Object.keys(ex.unique_by_type).length > 0 && (
            <span className="text-slate-500"> ({Object.entries(ex.unique_by_type).map(([k, v]) => `${k}: ${v}`).join(", ")})</span>
          )}
        </dd>
      </dl>

      <div>
        <h2 className="mb-1 text-sm font-semibold">Ingestion log</h2>
        <ol className="space-y-1 text-sm">
          {doc.log.map((l) => (
            <li key={l.id}>
              <span className="font-mono text-xs">{l.stage}</span>{" "}
              <span className={l.outcome === "error" ? "text-red-600" : l.outcome === "warn" ? "text-amber-600" : "text-green-700 dark:text-green-400"}>{l.outcome}</span>
              {l.detail && <span className="text-slate-500"> — {l.detail}</span>}
            </li>
          ))}
        </ol>
      </div>

      {doc.status === "processed" && (
        <div>
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold">ATT&CK techniques ({mappings.length})</h2>
            {(user?.role === "admin" || user?.role === "analyst") && (
              <button className={btn} onClick={() => void suggestTechniques()}>Suggest techniques</button>
            )}
          </div>
          <p className="mb-2 text-xs text-slate-500">
            Suggested from technique IDs and names written in this document. Review each one; only accepted mappings reach the graph.
          </p>
          {mapError && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{mapError}</p>}
          {suggest && (
            <p role="status" className="mb-2 text-xs text-slate-500">
              {suggest.created} new, {suggest.refreshed} refreshed, {suggest.kept_decisions} analyst decision(s) kept.
              {suggest.ignored.length > 0 && ` Ignored: ${suggest.ignored.map((i) => `${i.what} (${i.reason})`).join("; ")}.`}
            </p>
          )}
          {mappings.length === 0 ? (
            <p className="text-sm text-slate-500">No technique suggestions for this document.</p>
          ) : (
            <MappingList
              showDocument={false}
              items={mappings}
              onChange={(u) => setMappings((cur) => cur.map((m) => (m.id === u.id ? u : m)))}
            />
          )}
        </div>
      )}

      {doc.status === "processed" && (user?.role === "admin" || user?.role === "analyst") && (
        <div className="space-y-2">
          <h2 className="text-sm font-semibold">Summary of stored evidence</h2>
          <p className="text-xs text-slate-500">
            Built only from the evidence extracted from this document. &ldquo;Summarize with AI&rdquo; sends that
            evidence to the configured AI model, if there is one; &ldquo;Show evidence only&rdquo; never sends anything.
          </p>
          <div className="flex gap-2">
            <button className={btn} disabled={summaryBusy} onClick={() => void summarize(true)}>
              Summarize with AI
            </button>
            <button className={btn} disabled={summaryBusy} onClick={() => void summarize(false)}>
              Show evidence only
            </button>
          </div>
          {summaryError && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{summaryError}</p>}
          {summary && <AnswerCard a={summary} />}
        </div>
      )}

      <div>
        <h2 className="mb-1 text-sm font-semibold">Skipped candidates ({suppressed.length})</h2>
        <p className="mb-1 text-xs text-slate-500">Text that looked like an indicator but was rejected, with the reason. Nothing is silently dropped.</p>
        {suppressed.length === 0 ? (
          <p className="text-sm text-slate-500">None.</p>
        ) : (
          <ul className="space-y-0.5 text-sm">
            {suppressed.map((s, i) => (
              <li key={i}><code className="font-mono text-xs">{s.raw}</code> <span className="text-slate-500">— {s.reason}</span></li>
            ))}
          </ul>
        )}
      </div>

      <div>
        <h2 className="mb-1 text-sm font-semibold">Extracted text ({doc.text_length} characters)</h2>
        <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-md border border-slate-200 p-3 text-xs dark:border-slate-800">{doc.text_preview}</pre>
        {doc.text_length > doc.text_preview.length && <p className="text-xs text-slate-500">Preview only; the full text is stored.</p>}
      </div>

      {user?.role === "admin" && (
        <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
          {!confirming ? (
            <button className={btn} onClick={() => setConfirming(true)}>Delete document…</button>
          ) : (
            <div className="space-y-2 text-sm">
              <p>This removes the document, its evidence and any indicator seen only here. Verdicts that cited this evidence are reset to unknown.</p>
              <button className={`${btn} border-red-400 text-red-700 dark:text-red-300`} onClick={() => void remove()}>Confirm delete</button>{" "}
              <button className={btn} onClick={() => setConfirming(false)}>Cancel</button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
