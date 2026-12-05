import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, type Report, type ReportEvidence } from "../api";
import { useAuth } from "../auth";
import { btn, input, SimulatedBadge, VerdictBadge } from "../components/badges";
import { fmt } from "./ReportsPage";

function Section({ n, label, source, tone, description, children }: {
  n: number;
  label: string;
  source: string;
  tone: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={`sec-${n}`} className={`rounded-md border border-l-4 border-slate-200 p-4 dark:border-slate-800 ${tone}`}>
      <h2 id={`sec-${n}`} className="text-lg font-semibold">
        {n}. {label}
      </h2>
      <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Source: {source}</p>
      <p className="mb-3 mt-1 text-sm text-slate-600 dark:text-slate-400">{description}</p>
      <div className="space-y-4">{children}</div>
    </section>
  );
}

function Quote({ ev }: { ev: ReportEvidence }) {
  const where = ev.location?.start !== undefined ? `chars ${ev.location.start}-${ev.location.end}` : "position unknown";
  return (
    <blockquote className="border-l-2 border-slate-300 pl-3 text-sm dark:border-slate-700">
      <span className="font-mono text-xs text-slate-500">
        [E{ev.id}] doc {ev.document_id ?? "?"} · {where} · confidence {ev.confidence}
      </span>
      <p className="whitespace-pre-wrap break-words">{ev.text}</p>
    </blockquote>
  );
}

const Empty = ({ children }: { children: ReactNode }) => <p className="text-sm text-slate-500">{children}</p>;

export default function ReportDetailPage() {
  const { id } = useParams();
  const rid = Number(id);
  const { user } = useAuth();
  const navigate = useNavigate();
  const canWrite = user?.role === "admin" || user?.role === "analyst";
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [picked, setPicked] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    () => api.report(rid).then(setReport).catch((e: Error) => setError(e.message)),
    [rid],
  );
  useEffect(() => {
    void load();
  }, [load]);

  async function run(action: () => Promise<unknown>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function addConclusion(e: FormEvent) {
    e.preventDefault();
    await run(async () => {
      await api.addConclusion(rid, text.trim(), picked);
      setText("");
      setPicked([]);
    });
  }

  if (error && !report) return <p role="alert" className="text-red-700 dark:text-red-300">{error}</p>;
  if (!report) return <p className="text-slate-500">Loading…</p>;

  const s = report.sections;
  const draft = report.status === "draft";
  const obs = s.observed_facts;
  const evidencePool = [
    ...obs.indicators.flatMap((i) => i.evidence),
    ...obs.relationships.flatMap((r) => r.evidence),
  ].filter((e, i, all) => all.findIndex((x) => x.id === e.id) === i);

  return (
    <div className="space-y-6">
      <div>
        <Link to="/reports" className="text-sm underline">
          All reports
        </Link>
        <h1 className="mt-1 text-xl font-semibold">{report.title}</h1>
        <p className="text-sm text-slate-500">
          {draft
            ? "Draft: rebuilt from the database each time you open it."
            : `Final and frozen: finalized by ${report.finalized_by ?? "unknown"} at ${fmt(report.finalized_at)}. Later changes to the data do not change it.`}{" "}
          Created by {report.created_by ?? "unknown"} at {fmt(report.created_at)}. Sections generated {fmt(s.generated_at)}.
        </p>
        <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
          <a className={btn} href={api.reportExportUrl(report.id, "md")} download>
            Export Markdown
          </a>
          <a className={btn} href={api.reportExportUrl(report.id, "json")} download>
            Export JSON
          </a>
          {canWrite && draft && (
            <button
              className={btn}
              disabled={busy}
              onClick={() => {
                if (window.confirm("Finalize this report? Its four sections will be frozen and cannot be edited.")) {
                  void run(() => api.finalizeReport(rid));
                }
              }}
            >
              Finalize report
            </button>
          )}
          {user?.role === "admin" && (
            <button
              className={btn}
              disabled={busy}
              onClick={() => {
                if (window.confirm("Delete this report permanently?")) {
                  void api.deleteReport(rid).then(() => navigate("/reports")).catch((e: Error) => setError(e.message));
                }
              }}
            >
              Delete report
            </button>
          )}
        </div>
      </div>
      {error && (
        <p role="alert" className="rounded-md border border-red-300 p-2 text-sm text-red-700 dark:text-red-300">
          {error}
        </p>
      )}

      <section aria-labelledby="scope" className="text-sm">
        <h2 id="scope" className="font-medium">
          Scope
        </h2>
        <ul className="list-disc pl-5">
          {s.scope.documents.map((d) => (
            <li key={d.id}>
              <Link className="underline" to={`/documents/${d.id}`}>
                {d.title}
              </Link>{" "}
              {d.simulated && <SimulatedBadge />} · published {d.published_at?.slice(0, 10) ?? "unknown"} · collected{" "}
              {d.collected_at?.slice(0, 10) ?? "unknown"}
            </li>
          ))}
        </ul>
        {s.scope.missing_document_ids.length > 0 && (
          <p className="text-amber-700 dark:text-amber-300">
            Documents no longer present: {s.scope.missing_document_ids.join(", ")}
          </p>
        )}
      </section>

      <Section n={1} label="Observed facts" source="the documents, and deterministic rules" tone="border-l-sky-500!" description={obs.description}>
        <div>
          <h3 className="font-medium">
            Indicators ({obs.indicators.length} of {obs.indicators_total} shown)
          </h3>
          {obs.indicators.length === 0 && <Empty>No indicators in these documents.</Empty>}
          <ul className="space-y-3">
            {obs.indicators.map((i) => (
              <li key={i.id}>
                <span className="font-mono text-sm">{i.value}</span> <span className="text-xs text-slate-500">({i.subtype})</span>{" "}
                {i.simulated && <SimulatedBadge />}{" "}
                {i.system_classification && (
                  <span title={`Classified by the extractor rule ${i.classified_by}`}>
                    <VerdictBadge verdict={i.system_classification} /> <span className="text-xs text-slate-500">by rule {i.classified_by}</span>
                  </span>
                )}
                <div className="mt-1 space-y-1">
                  {i.evidence.map((e) => (
                    <Quote key={e.id} ev={e} />
                  ))}
                  {i.evidence_total > i.evidence.length && (
                    <p className="text-xs text-slate-500">
                      {i.evidence_total - i.evidence.length} more evidence row(s) not shown.
                    </p>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="font-medium">
            Relationships ({obs.relationships.length} of {obs.relationships_total} shown)
          </h3>
          {obs.relationships.length === 0 && <Empty>No relationships in these documents.</Empty>}
          <ul className="space-y-3">
            {obs.relationships.map((r) => (
              <li key={r.id}>
                <span className="font-mono text-sm">
                  {r.src.value} → {r.dst.value}
                </span>{" "}
                <span className="text-xs text-slate-500">
                  {r.relation_type} · confidence {r.confidence}
                </span>
                <div className="mt-1 space-y-1">
                  {r.evidence.map((e) => (
                    <Quote key={e.id} ev={e} />
                  ))}
                </div>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="font-medium">Heuristic correlation signals</h3>
          <p className="text-sm italic text-slate-600 dark:text-slate-400">{obs.correlation_note}</p>
          {obs.correlation_signals.length === 0 && <Empty>No signals for these documents.</Empty>}
          <ul className="space-y-2">
            {obs.correlation_signals.map((f) => (
              <li key={f.id} className="text-sm">
                <strong>{f.rule_name}</strong> v{f.rule_version} · score {f.score} (cap {f.cap}) · {f.explanation}
                <br />
                <span className="text-slate-500">Does not show: {f.does_not_show}</span>
                {f.documents_outside_scope.length > 0 && (
                  <span className="text-slate-500"> Also involves documents outside this report: {f.documents_outside_scope.join(", ")}.</span>
                )}
              </li>
            ))}
          </ul>
        </div>
      </Section>

      <Section n={2} label="External data" source="optional third-party providers, cached" tone="border-l-amber-500!" description={s.external_data.description}>
        {s.external_data.results.length === 0 && <Empty>No enrichment results are stored for these indicators.</Empty>}
        <ul className="space-y-2">
          {s.external_data.results.map((r) => (
            <li key={`${r.provider}-${r.value}`} className="text-sm">
              <span className="font-mono">{r.value}</span> via <strong>{r.provider}</strong>: {r.status}. Fetched {fmt(r.fetched_at)}, expires{" "}
              {fmt(r.expires_at)}, requested by {r.requested_by ?? "unknown"}.
              {r.source_url && <span className="block break-all text-xs text-slate-500">Source: {r.source_url}</span>}
              <pre className="mt-1 max-h-40 overflow-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-900">
                {JSON.stringify(r.data, null, 2)}
              </pre>
            </li>
          ))}
        </ul>
      </Section>

      <Section n={3} label="AI assessments" source="the AI assistant (validated against stored evidence)" tone="border-l-violet-500!" description={s.ai_assessments.description}>
        {s.ai_assessments.items.length === 0 && <Empty>No validated AI answers relate to these documents.</Empty>}
        <ul className="space-y-3">
          {s.ai_assessments.items.map((q) => (
            <li key={q.query_id} className="text-sm">
              <p className="font-medium">Q: {q.question}</p>
              <p className="whitespace-pre-wrap">A: {q.answer}</p>
              <p className="text-xs text-slate-500">
                AI-generated by {q.model ?? "unknown model"} · {fmt(q.created_at)} · asked by {q.asked_by ?? "unknown"} · cites{" "}
                {q.citations.map((c) => `E${c}`).join(", ") || "nothing"}
              </p>
            </li>
          ))}
        </ul>
      </Section>

      <Section n={4} label="Analyst conclusions" source="named analysts" tone="border-l-emerald-500!" description={s.analyst_conclusions.description}>
        <div>
          <h3 className="font-medium">Verdicts</h3>
          {s.analyst_conclusions.verdicts.length === 0 && <Empty>No analyst verdicts for these indicators.</Empty>}
          <ul className="space-y-1 text-sm">
            {s.analyst_conclusions.verdicts.map((v) => (
              <li key={v.node_id}>
                <span className="font-mono">{v.value}</span> <VerdictBadge verdict={v.verdict} /> by {v.set_by} at {fmt(v.set_at)}: {v.reason}{" "}
                <span className="text-xs text-slate-500">(evidence {v.evidence_ids.map((e) => `E${e}`).join(", ") || "none"})</span>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="font-medium">Accepted ATT&amp;CK mappings</h3>
          {s.analyst_conclusions.accepted_techniques.length === 0 && <Empty>None accepted.</Empty>}
          <ul className="space-y-1 text-sm">
            {s.analyst_conclusions.accepted_techniques.map((t) => (
              <li key={t.mapping_id}>
                <strong>
                  {t.attack_id} {t.name}
                </strong>{" "}
                ({t.attack_version ?? "release unknown"}) accepted by {t.decided_by}: “{t.quote}”
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="font-medium">Conclusions</h3>
          {s.analyst_conclusions.conclusions.length === 0 && <Empty>No conclusions recorded.</Empty>}
          <ul className="space-y-2 text-sm">
            {s.analyst_conclusions.conclusions.map((c) => (
              <li key={c.id} className="flex items-start justify-between gap-3">
                <span>
                  <span className="whitespace-pre-wrap">{c.text}</span>
                  <span className="block text-xs text-slate-500">
                    {c.author} · {fmt(c.created_at)} · evidence {c.evidence_ids.map((e) => `E${e}`).join(", ")}
                  </span>
                </span>
                {canWrite && draft && (
                  <button className={btn} disabled={busy} aria-label={`Delete conclusion ${c.id}`} onClick={() => void run(() => api.deleteConclusion(rid, c.id))}>
                    Remove
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
        {canWrite && draft && (
          <form onSubmit={addConclusion} className="space-y-2 rounded-md border border-slate-200 p-3 dark:border-slate-800">
            <h3 className="font-medium">Add a conclusion</h3>
            <label className="block text-sm">
              Conclusion
              <textarea className={`${input} mt-1 block w-full`} rows={3} maxLength={2000} value={text} onChange={(e) => setText(e.target.value)} />
            </label>
            <fieldset>
              <legend className="text-sm">Evidence it rests on (required: pick at least one)</legend>
              <div className="mt-1 flex max-h-32 flex-wrap gap-1 overflow-auto">
                {evidencePool.slice(0, 60).map((e) => (
                  <button
                    key={e.id}
                    type="button"
                    aria-pressed={picked.includes(e.id)}
                    title={e.text.slice(0, 160)}
                    onClick={() => setPicked((p) => (p.includes(e.id) ? p.filter((x) => x !== e.id) : [...p, e.id]))}
                    className={`rounded border px-1.5 py-0.5 font-mono text-xs ${picked.includes(e.id) ? "bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900" : "border-slate-300 dark:border-slate-700"}`}
                  >
                    E{e.id}
                  </button>
                ))}
              </div>
            </fieldset>
            <button className={btn} disabled={busy || !text.trim() || picked.length === 0}>
              Add conclusion
            </button>
          </form>
        )}
      </Section>
    </div>
  );
}
