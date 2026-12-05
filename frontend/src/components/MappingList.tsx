import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type MappingDecision, type MappingStatus, type TechniqueMapping } from "../api";
import { useAuth } from "../auth";
import { btn, input, SimulatedBadge } from "./badges";

const statusStyle: Record<MappingStatus, string> = {
  suggested: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300",
  accepted: "bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-300",
  rejected: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
};

export const METHOD_LABEL: Record<string, string> = {
  "attack_id+name": "ID and name cited",
  attack_id: "ID cited",
  name: "name only",
  name_ambiguous: "name shared by several techniques",
};

/** Mark the first mention in the quoted text. Plain React text nodes: nothing is parsed as HTML. */
function Quote({ m }: { m: TechniqueMapping }) {
  const needle = [m.attack_id, m.technique_name].find((n) => m.evidence_text.toLowerCase().includes(n.toLowerCase()));
  if (!needle) return <>{m.evidence_text}</>;
  const at = m.evidence_text.toLowerCase().indexOf(needle.toLowerCase());
  return (
    <>
      {m.evidence_text.slice(0, at)}
      <mark className="rounded bg-yellow-200 px-0.5 text-slate-900">{m.evidence_text.slice(at, at + needle.length)}</mark>
      {m.evidence_text.slice(at + needle.length)}
    </>
  );
}

function MappingRow({
  m,
  canDecide,
  onChange,
  showDocument,
}: {
  m: TechniqueMapping;
  canDecide: boolean;
  onChange: (updated: TechniqueMapping) => void;
  showDocument: boolean;
}) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function decide(decision: MappingDecision) {
    setBusy(true);
    setError(null);
    try {
      onChange(await api.decideMapping(m.id, decision, note));
      setNote("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="rounded-md border border-slate-200 p-3 text-sm dark:border-slate-800">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono font-semibold">{m.attack_id}</span>
        <span>{m.technique_name}</span>
        <span className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${statusStyle[m.status]}`}>{m.status}</span>
        <span className="text-xs text-slate-500">
          confidence {m.confidence.toFixed(2)} · {METHOD_LABEL[m.method] ?? m.method}
          {m.attack_version ? ` · ATT&CK ${m.attack_version}` : ""}
        </span>
        {m.document_simulated && <SimulatedBadge />}
      </div>
      {showDocument && (
        <p className="mt-1 text-xs">
          In <Link className="underline" to={`/documents/${m.document_id}`}>{m.document_title}</Link>
        </p>
      )}
      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">{m.explanation}</p>
      <p className="mt-1 whitespace-pre-wrap break-words rounded bg-slate-50 p-2 font-mono text-xs dark:bg-slate-900">
        <Quote m={m} />
      </p>
      {m.location && (
        <p className="mt-1 text-xs text-slate-500">
          first mention at characters {m.location.start}–{m.location.end} · {m.location.mentions} mention(s)
        </p>
      )}
      {m.decided_at && (
        <p className="mt-1 text-xs text-slate-500">
          {m.status} by {m.decided_by_email} on {new Date(m.decided_at).toLocaleString()}
          {m.note ? ` — “${m.note}”` : ""}
        </p>
      )}
      {canDecide && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          {m.status === "suggested" && (
            <input
              aria-label={`Note for ${m.attack_id}`}
              className={`${input} min-w-48 flex-1`}
              maxLength={1000}
              placeholder="Optional note"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          )}
          {m.status !== "accepted" && (
            <button className={btn} disabled={busy} onClick={() => void decide("accept")}>
              Accept {m.attack_id}
            </button>
          )}
          {m.status !== "rejected" && (
            <button className={btn} disabled={busy} onClick={() => void decide("reject")}>
              Reject {m.attack_id}
            </button>
          )}
          {m.status !== "suggested" && (
            <button className={btn} disabled={busy} onClick={() => void decide("reopen")}>
              Reopen {m.attack_id}
            </button>
          )}
        </div>
      )}
      {error && (
        <p role="alert" className="mt-1 text-xs text-red-600 dark:text-red-400">
          {error}
        </p>
      )}
    </li>
  );
}

export default function MappingList({
  items,
  onChange,
  showDocument = true,
}: {
  items: TechniqueMapping[];
  onChange: (updated: TechniqueMapping) => void;
  showDocument?: boolean;
}) {
  const { user } = useAuth();
  const canDecide = user?.role === "admin" || user?.role === "analyst";
  return (
    <ul className="space-y-3">
      {items.map((m) => (
        <MappingRow key={m.id} m={m} canDecide={canDecide} onChange={onChange} showDocument={showDocument} />
      ))}
    </ul>
  );
}
