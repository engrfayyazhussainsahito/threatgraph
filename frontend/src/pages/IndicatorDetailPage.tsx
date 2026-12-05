import { useEffect, useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { api, VERDICTS, type EvidenceItem, type IocDetail, type Verdict } from "../api";
import { useAuth } from "../auth";
import { btn, input, SimulatedBadge, VerdictBadge } from "../components/badges";
import EnrichmentPanel from "../components/EnrichmentPanel";

/** Render the evidence text with the matched value marked. Plain React text nodes: nothing is parsed as HTML. */
function Highlighted({ ev }: { ev: EvidenceItem }) {
  const raw = ev.location?.raw;
  const at = raw ? ev.evidence_text.indexOf(raw) : -1;
  if (!raw || at < 0) return <>{ev.evidence_text}</>;
  return (
    <>
      {ev.evidence_text.slice(0, at)}
      <mark className="rounded bg-yellow-200 px-0.5 text-slate-900">{raw}</mark>
      {ev.evidence_text.slice(at + raw.length)}
    </>
  );
}

export default function IndicatorDetailPage() {
  const { id } = useParams();
  const iocId = Number(id);
  const { user } = useAuth();
  const canEdit = user?.role === "admin" || user?.role === "analyst";
  const [ioc, setIoc] = useState<IocDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [verdict, setVerdict] = useState<Verdict>("unknown");
  const [reason, setReason] = useState("");
  const [cited, setCited] = useState<number[]>([]);

  useEffect(() => {
    api.ioc(iocId).then((d) => { setIoc(d); setVerdict(d.verdict); setReason(d.verdict_reason ?? ""); setCited(d.verdict_evidence_ids); })
      .catch((e: Error) => setError(e.message));
  }, [iocId]);

  async function save(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    try {
      const d = await api.setVerdict(iocId, verdict, reason, verdict === "malicious" ? cited : []);
      setIoc(d);
      setCited(d.verdict_evidence_ids);
    } catch (err) {
      setFormError((err as Error).message);
    }
  }

  if (error) return <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>;
  if (!ioc) return <p className="text-slate-500">Loading…</p>;

  const toggle = (evId: number) => setCited((c) => (c.includes(evId) ? c.filter((x) => x !== evId) : [...c, evId]));

  return (
    <section className="space-y-5">
      <p className="text-sm"><Link className="underline" to="/indicators">← Indicators</Link></p>
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="break-all font-mono text-lg font-semibold">{ioc.value}</h1>
        <VerdictBadge verdict={ioc.verdict} />
        {ioc.simulated && <SimulatedBadge />}
      </div>
      <p className="text-sm">
        <Link className="underline" to={`/graph?node=${ioc.id}`}>View in graph</Link>
      </p>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-slate-500">Type</dt><dd>{ioc.subtype ?? ioc.type}</dd>
        <dt className="text-slate-500">Tags</dt><dd>{ioc.tags.length ? ioc.tags.join(", ") : "none"}</dd>
        <dt className="text-slate-500">First / last seen</dt>
        <dd>{ioc.first_seen ? new Date(ioc.first_seen).toLocaleDateString() : "—"} / {ioc.last_seen ? new Date(ioc.last_seen).toLocaleDateString() : "—"}</dd>
        <dt className="text-slate-500">Seen in</dt><dd>{ioc.document_count} document(s), {ioc.evidence_total} occurrence(s)</dd>
        <dt className="text-slate-500">Verdict basis</dt>
        <dd>
          {ioc.verdict_reason ?? "No analyst reasoning recorded."}
          {ioc.verdict_set_by && <span className="text-slate-500"> — set by {ioc.verdict_set_by}{ioc.verdict_set_at ? ` on ${new Date(ioc.verdict_set_at).toLocaleString()}` : ""}</span>}
          {ioc.verdict_evidence_ids.length > 0 && <span className="text-slate-500"> · cites evidence #{ioc.verdict_evidence_ids.join(", #")}</span>}
        </dd>
      </dl>

      {canEdit && (
        <form onSubmit={(e) => void save(e)} className="space-y-2 rounded-md border border-slate-200 p-4 dark:border-slate-800">
          <h2 className="text-sm font-semibold">Set verdict</h2>
          <p className="text-xs text-slate-500">
            Verdicts are analyst judgments. “malicious” needs a reason and at least one cited evidence item below.
            Being seen in a report, or sharing infrastructure with something else, does not by itself prove anything.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-sm" htmlFor="verdict">Verdict</label>
            <select id="verdict" className={input} value={verdict} onChange={(e) => setVerdict(e.target.value as Verdict)}>
              {VERDICTS.map((v) => <option key={v}>{v}</option>)}
            </select>
          </div>
          <textarea aria-label="Reason" className={`${input} w-full`} rows={2} maxLength={2000} placeholder="Reason (required for malicious, suspicious, benign)"
            value={reason} onChange={(e) => setReason(e.target.value)} />
          {verdict === "malicious" && <p className="text-xs">{cited.length} evidence item(s) cited — tick them in the list below.</p>}
          {formError && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{formError}</p>}
          <button className={btn} type="submit">Save verdict</button>
        </form>
      )}

      <EnrichmentPanel iocId={ioc.id} subtype={ioc.subtype} />

      <div>
        <h2 className="mb-2 text-sm font-semibold">Evidence ({ioc.evidence.length}{ioc.evidence_total > ioc.evidence.length ? ` of ${ioc.evidence_total}` : ""})</h2>
        <ul className="space-y-3">
          {ioc.evidence.map((ev) => (
            <li key={ev.id} className="rounded-md border border-slate-200 p-3 text-sm dark:border-slate-800">
              <div className="mb-1 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                {canEdit && verdict === "malicious" && (
                  <input type="checkbox" aria-label={`Cite evidence ${ev.id}`} checked={cited.includes(ev.id)} onChange={() => toggle(ev.id)} />
                )}
                <span>#{ev.id}</span>
                {ev.document_id && <Link className="underline" to={`/documents/${ev.document_id}`}>{ev.document_title ?? `document ${ev.document_id}`}</Link>}
                {ev.location?.page != null && <span>page {ev.location.page}</span>}
                {ev.location?.start != null && <span>chars {ev.location.start}–{ev.location.end}</span>}
                {ev.location?.defanged && <span>defanged in source</span>}
                {ev.location?.derived_from && <span>derived from {ev.location.derived_from}</span>}
                <span>confidence {ev.confidence.toFixed(2)} · {ev.extracted_by}</span>
              </div>
              <p className="whitespace-pre-wrap break-words font-mono text-xs"><Highlighted ev={ev} /></p>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
