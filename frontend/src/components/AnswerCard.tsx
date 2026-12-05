import { Link } from "react-router-dom";
import type { AiAnswer, AiEvidence } from "../api";
import { SimulatedBadge, VerdictBadge } from "./badges";

const labelStyle: Record<AiAnswer["mode"], string> = {
  ai: "border-violet-500 bg-violet-50 text-violet-900 dark:bg-violet-950 dark:text-violet-200",
  extractive: "border-sky-500 bg-sky-50 text-sky-900 dark:bg-sky-950 dark:text-sky-200",
  refused: "border-slate-400 bg-slate-100 text-slate-800 dark:bg-slate-900 dark:text-slate-200",
};

const CITATION = /(\[(?:E\d+[\s,;]*)+\])/;

function jumpTo(id: number) {
  const el = document.getElementById(`ev-${id}`);
  el?.scrollIntoView?.({ block: "nearest" });
  el?.focus?.();
}

/** The answer text as plain text; each [E#] becomes a button that jumps to the quoted evidence. Nothing is HTML. */
function AnswerText({ text }: { text: string }) {
  return (
    <p className="whitespace-pre-wrap text-sm leading-relaxed">
      {text.split(CITATION).map((part, i) => {
        if (!CITATION.test(part)) return <span key={i}>{part}</span>;
        const ids = [...part.matchAll(/E(\d+)/g)].map((m) => Number(m[1]));
        return (
          <span key={i} className="whitespace-nowrap">
            {ids.map((id) => (
              <button
                key={id}
                type="button"
                onClick={() => jumpTo(id)}
                aria-label={`Show evidence E${id}`}
                className="mx-0.5 rounded border border-slate-400 px-1 font-mono text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                E{id}
              </button>
            ))}
          </span>
        );
      })}
    </p>
  );
}

function EvidenceItem({ e }: { e: AiEvidence }) {
  return (
    <li
      id={`ev-${e.evidence_id}`}
      tabIndex={-1}
      className={`rounded-md border p-2 text-sm ${
        e.cited ? "border-violet-400 dark:border-violet-700" : "border-slate-200 dark:border-slate-800"
      }`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-xs font-semibold">{e.ref}</span>
        <span className="text-xs text-slate-500">{e.kind}</span>
        <span className="break-all font-medium">{e.subject}</span>
        {e.cited && <span className="text-xs text-violet-700 dark:text-violet-300">cited</span>}
        {e.verdict && <VerdictBadge verdict={e.verdict} />}
        {e.simulated && <SimulatedBadge />}
        <span className="text-xs text-slate-500">confidence {e.confidence.toFixed(2)}</span>
      </div>
      <blockquote className="mt-1 border-l-2 border-slate-300 pl-2 text-xs text-slate-700 dark:border-slate-700 dark:text-slate-300">
        {e.text}
      </blockquote>
      {e.note && <p className="mt-1 text-xs text-slate-500">{e.note}</p>}
      <p className="mt-1 text-xs text-slate-500">
        {e.document_id !== null ? (
          <>
            From{" "}
            <Link className="underline" to={`/documents/${e.document_id}`}>
              {e.document_title ?? `document ${e.document_id}`}
            </Link>
          </>
        ) : (
          "Source document no longer available"
        )}
      </p>
    </li>
  );
}

/** One answer, always labelled for what it is: AI-generated, retrieved evidence with no AI, or no answer. */
export default function AnswerCard({ a }: { a: AiAnswer }) {
  return (
    <section aria-label="Answer" className="space-y-3 rounded-md border border-slate-200 p-3 dark:border-slate-800">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded border px-2 py-0.5 text-xs font-semibold ${labelStyle[a.mode]}`}>{a.label}</span>
        {a.model && <span className="text-xs text-slate-500">model: {a.model}</span>}
        <span className="text-xs text-slate-500">{new Date(a.created_at).toLocaleString()}</span>
      </div>

      {a.mode === "ai" && <AnswerText text={a.answer} />}
      {a.mode === "refused" && (
        <p role="status" className="text-sm">
          {a.refusal_reason ?? "No answer."}
        </p>
      )}
      {a.mode === "extractive" && (
        <p className="text-sm">Quoted evidence that matches the question (no AI wrote this):</p>
      )}

      <p className="text-xs text-slate-500">{a.disclaimer}</p>
      {a.notes.map((n) => (
        <p key={n} role="status" className="text-xs text-amber-800 dark:text-amber-300">
          {n}
        </p>
      ))}

      {a.removed_sentences.length > 0 && (
        <details className="text-xs">
          <summary className="cursor-pointer">
            {a.removed_sentences.length} sentence(s) discarded because the evidence did not support them
          </summary>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-slate-600 dark:text-slate-400">
            {a.removed_sentences.map((r, i) => (
              <li key={i}>
                <span className="italic">{r.reason}</span>: <span className="break-all">{r.sentence}</span>
              </li>
            ))}
          </ul>
        </details>
      )}

      {a.evidence.length > 0 && (
        <div>
          <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">
            Evidence retrieved ({a.evidence.length})
          </h3>
          <ul className="space-y-2">
            {a.evidence.map((e) => (
              <EvidenceItem key={e.evidence_id} e={e} />
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
