import { useCallback, useEffect, useState } from "react";
import { api, type AiAnswer, type AiHistoryItem, type AiStatus, type DocumentItem } from "../api";
import { useAuth } from "../auth";
import AnswerCard from "../components/AnswerCard";
import { btn, input } from "../components/badges";

const modeText = { ai: "AI-generated", extractive: "evidence only", refused: "no answer" } as const;

/** Questions answered only from the evidence stored in this application, never from the model's own knowledge. */
export default function AnalystPage() {
  const { user } = useAuth();
  const canAsk = user?.role === "admin" || user?.role === "analyst";
  const [status, setStatus] = useState<AiStatus | null>(null);
  const [docs, setDocs] = useState<DocumentItem[]>([]);
  const [history, setHistory] = useState<AiHistoryItem[]>([]);
  const [question, setQuestion] = useState("");
  const [docId, setDocId] = useState("");
  const [useAi, setUseAi] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [answer, setAnswer] = useState<AiAnswer | null>(null);

  const loadHistory = useCallback(() => {
    if (canAsk) api.aiHistory(false).then(setHistory).catch(() => undefined);
  }, [canAsk]);

  useEffect(() => {
    api.aiStatus().then((s) => {
      setStatus(s);
      if (!s.ai_available) setUseAi(false);
    }).catch((e: Error) => setError(e.message));
    api.documents(100, 0).then((p) => setDocs(p.items)).catch(() => undefined);
    loadHistory();
  }, [loadHistory]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setAnswer(await api.aiAsk(question.trim(), docId ? Number(docId) : null, useAi));
      loadHistory();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function open(id: number) {
    setError(null);
    try {
      setAnswer(await api.aiQuery(id));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (!canAsk) return <p className="text-slate-500">The analyst assistant is available to analysts and admins.</p>;

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">Analyst assistant</h1>
        <p className="text-sm text-slate-500">
          Answers come only from evidence stored in this application, and every claim must cite it. If the evidence
          does not cover the question you get no answer. The assistant never sets verdicts and never attributes
          activity to a named actor.
        </p>
      </div>

      {status && (
        <p role="note" className="rounded-md border border-slate-200 p-2 text-xs dark:border-slate-800">
          {status.ai_available ? (
            <>
              AI model configured: {status.model}. With &ldquo;Use the AI model&rdquo; on, the matching evidence
              text and your question are sent to that provider. Limit: {status.rate_limit_per_minute} questions per
              minute.
            </>
          ) : (
            <>No AI model is available ({status.unavailable_reason}). Questions return the matching stored evidence only.</>
          )}
        </p>
      )}

      <form onSubmit={(e) => void submit(e)} className="space-y-2">
        <label className="block text-sm font-medium" htmlFor="q">
          Question
        </label>
        <textarea
          id="q"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          maxLength={1000}
          rows={3}
          className={`${input} w-full`}
          placeholder="e.g. What does the stored evidence say about 203.0.113.45?"
        />
        <div className="flex flex-wrap items-center gap-3">
          <label className="text-sm" htmlFor="scope">
            Limit to document
          </label>
          <select id="scope" value={docId} onChange={(e) => setDocId(e.target.value)} className={input}>
            <option value="">All documents</option>
            {docs.map((d) => (
              <option key={d.id} value={d.id}>
                {d.title}
              </option>
            ))}
          </select>
          <label className="flex items-center gap-1 text-sm">
            <input
              type="checkbox"
              checked={useAi}
              disabled={!status?.ai_available}
              onChange={(e) => setUseAi(e.target.checked)}
            />
            Use the AI model
          </label>
          <button className={btn} disabled={busy || question.trim().length < 3}>
            {busy ? "Searching…" : "Ask"}
          </button>
        </div>
      </form>

      {error && (
        <p role="alert" className="text-sm text-red-600 dark:text-red-400">
          {error}
        </p>
      )}
      {answer && <AnswerCard a={answer} />}

      {history.length > 0 && (
        <div>
          <h2 className="mb-1 text-sm font-semibold">Your recent questions</h2>
          <ul className="space-y-1 text-sm">
            {history.slice(0, 20).map((h) => (
              <li key={h.id}>
                <button className="text-left underline" onClick={() => void open(h.id)}>
                  {h.question}
                </button>{" "}
                <span className="text-xs text-slate-500">
                  {modeText[h.mode]} · {new Date(h.created_at).toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
