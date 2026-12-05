import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type GlossaryItem, type LabSummary, type LessonSummary } from "../api";

type Tab = "labs" | "lessons" | "glossary";

export default function LearnPage() {
  const [tab, setTab] = useState<Tab>("labs");
  const [labs, setLabs] = useState<LabSummary[] | null>(null);
  const [lessons, setLessons] = useState<LessonSummary[] | null>(null);
  const [glossary, setGlossary] = useState<GlossaryItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const fail = (e: Error) => setError(e.message);
    api.labs().then(setLabs).catch(fail);
    api.lessons().then(setLessons).catch(fail);
    api.glossary().then(setGlossary).catch(fail);
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">Learning Center</h1>
        <p className="text-sm text-slate-500">
          Short lessons and twelve hands-on labs. Lab data is SIMULATED: synthetic, fictional, and built only from
          reserved documentation ranges. Your progress is read from the real application, never stored separately.
        </p>
      </div>
      {error && (
        <p role="alert" className="rounded-md border border-red-300 p-2 text-sm text-red-700 dark:text-red-300">
          {error}
        </p>
      )}
      <div role="tablist" aria-label="Learning Center" className="flex gap-2 border-b border-slate-200 dark:border-slate-800">
        {(["labs", "lessons", "glossary"] as const).map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-3 py-1.5 text-sm capitalize ${
              tab === t ? "border-slate-900 font-semibold dark:border-slate-100" : "border-transparent text-slate-500"
            }`}
          >
            {t}
          </button>
        ))}
      </div>
      {tab === "labs" && (
        <ul className="grid gap-3 sm:grid-cols-2">
          {(labs ?? []).map((l) => (
            <li key={l.number} className="rounded-md border border-slate-200 p-3 dark:border-slate-800">
              <Link className="font-medium underline" to={`/learn/labs/${l.number}`}>
                Lab {String(l.number).padStart(2, "0")}: {l.title}
              </Link>
              <p className="text-xs text-slate-500">
                {l.level} · about {l.minutes} min{l.needs.includes("attack") ? " · needs an ATT&CK import" : ""}
                {l.loaded ? " · loaded" : ""}
              </p>
              <p className="mt-1 text-sm">{l.objective}</p>
            </li>
          ))}
        </ul>
      )}
      {tab === "lessons" && (
        <ul className="space-y-3">
          {(lessons ?? []).map((l) => (
            <li key={l.slug}>
              <Link className="font-medium underline" to={`/learn/lessons/${l.slug}`}>
                {l.title}
              </Link>
              <p className="text-sm text-slate-600 dark:text-slate-400">{l.summary}</p>
            </li>
          ))}
        </ul>
      )}
      {tab === "glossary" && (
        <dl className="space-y-2 text-sm">
          {(glossary ?? []).map((g) => (
            <div key={g.term}>
              <dt className="font-medium">{g.term}</dt>
              <dd className="text-slate-600 dark:text-slate-400">{g.definition}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}
