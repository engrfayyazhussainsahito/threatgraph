import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Lab, type LabProgress } from "../api";
import { useAuth } from "../auth";
import { btn, SimulatedBadge } from "../components/badges";

const mark = { pass: "PASS", fail: "FAIL", todo: "TO DO" } as const;
const tone = {
  pass: "text-green-700 dark:text-green-300",
  fail: "text-red-700 dark:text-red-300",
  todo: "text-slate-500",
} as const;

export default function LabPage() {
  const { n } = useParams();
  const number = Number(n);
  const { user } = useAuth();
  const canLoad = user?.role === "admin" || user?.role === "analyst";
  const [lab, setLab] = useState<Lab | null>(null);
  const [progress, setProgress] = useState<LabProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const refresh = useCallback(
    () => api.labProgress(number).then(setProgress).catch((e: Error) => setError(e.message)),
    [number],
  );
  useEffect(() => {
    api.lab(number).then(setLab).catch((e: Error) => setError(e.message));
    void refresh();
  }, [number, refresh]);

  async function load() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.loadLab(number);
      setNotice(
        r.documents.map((d) => `${d.title}: ${d.status}`).join(" · "),
      );
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (error && !lab) return <p role="alert" className="text-red-700 dark:text-red-300">{error}</p>;
  if (!lab) return <p className="text-slate-500">Loading…</p>;

  return (
    <div className="max-w-3xl space-y-5">
      <Link to="/learn" className="text-sm underline">
        Learning Center
      </Link>
      <div>
        <h1 className="text-xl font-semibold">
          Lab {String(lab.number).padStart(2, "0")}: {lab.title}
        </h1>
        <p className="text-xs text-slate-500">
          {lab.level} · about {lab.minutes} min · <SimulatedBadge />
        </p>
        <p className="mt-2 text-sm">{lab.objective}</p>
        <p className="mt-1 text-xs text-slate-500">{lab.simulated_notice}</p>
      </div>
      {error && (
        <p role="alert" className="rounded-md border border-red-300 p-2 text-sm text-red-700 dark:text-red-300">
          {error}
        </p>
      )}
      {progress?.needs.map((x) => (
        <p key={x.need} className={`text-sm ${x.met ? "text-green-700 dark:text-green-300" : "text-amber-700 dark:text-amber-300"}`}>
          {x.message}
        </p>
      ))}
      <section>
        <h2 className="font-medium">Steps</h2>
        <ol className="list-decimal space-y-1 pl-5 text-sm">
          {lab.steps.map((s) => (
            <li key={s}>{s}</li>
          ))}
        </ol>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {canLoad ? (
            <button className={btn} disabled={busy} onClick={() => void load()}>
              {progress?.loaded ? "Reload lab data (no change if present)" : "Load lab data"}
            </button>
          ) : (
            <span className="text-sm text-slate-500">Viewers can read labs; an analyst or admin loads the data.</span>
          )}
          {progress?.documents.map(
            (d) =>
              d.document_id && (
                <Link key={d.key} className="text-sm underline" to={`/documents/${d.document_id}`}>
                  Open {d.title}
                </Link>
              ),
          )}
        </div>
        {notice && <p className="mt-2 text-sm text-slate-500">{notice}</p>}
      </section>
      <section>
        <h2 className="font-medium">Expected results and your progress</h2>
        <p className="text-xs text-slate-500">
          Each line is checked against the real application. “Automatic” lines depend on what the pipeline produced;
          “action” lines wait for something you do.
        </p>
        <ul className="mt-2 space-y-2">
          {(progress?.checks ?? lab.documents.map(() => null)).map((c, i) =>
            c ? (
              <li key={c.id} className="rounded-md border border-slate-200 p-2 text-sm dark:border-slate-800">
                <span className={`font-mono text-xs font-semibold ${tone[c.status]}`}>{mark[c.status]}</span>{" "}
                <span className="text-xs text-slate-500">({c.kind})</span>
                <p>{c.expect}</p>
                <p className="text-xs text-slate-500">Observed: {c.observed}</p>
              </li>
            ) : (
              <li key={i} className="text-sm text-slate-500">
                Loading…
              </li>
            ),
          )}
        </ul>
        <div className="mt-3 flex items-center gap-3">
          <button className={btn} onClick={() => void refresh()}>
            Check my progress
          </button>
          {progress && (
            <span role="status" className="text-sm">
              {progress.summary.pass} of {progress.summary.total} passed
              {progress.summary.complete ? " — lab complete" : ""}
            </span>
          )}
        </div>
      </section>
      <section>
        <h2 className="font-medium">Takeaway</h2>
        <p className="text-sm">{lab.takeaway}</p>
        <p className="mt-2 text-sm">
          <Link className="underline" to={`/learn/lessons/${lab.lesson}`}>
            Read the lesson
          </Link>
        </p>
      </section>
      <section>
        <h2 className="font-medium">Lab documents (what the extractor will read)</h2>
        {lab.documents.map((d) => (
          <details key={d.key} className="mt-1">
            <summary className="cursor-pointer text-sm">{d.title}</summary>
            <pre className="mt-1 whitespace-pre-wrap rounded bg-slate-100 p-2 text-xs dark:bg-slate-900">{d.text}</pre>
          </details>
        ))}
      </section>
    </div>
  );
}
