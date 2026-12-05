import { useCallback, useEffect, useState, type ChangeEvent } from "react";
import {
  api,
  type AttackStatus,
  type AttackTactic,
  type AttackTechnique,
  type AttackTechniqueDetail,
  type AttackVersion,
  type MappingStatus,
  type TechniqueMapping,
} from "../api";
import { useAuth } from "../auth";
import { btn, input } from "../components/badges";
import MappingList from "../components/MappingList";

const PAGE = 25;
type Tab = "review" | "techniques" | "versions";

function ImportPanel({ onDone }: { onDone: () => void }) {
  const [file, setFile] = useState<File | null>(null);
  const [older, setOlder] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    if (!file) return;
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const r = await api.importAttack(file, older);
      const s = r.version.stats as Record<string, number> | null;
      setMessage(
        r.created
          ? `Imported ATT&CK ${r.version.version}: ${s?.added ?? 0} added, ${s?.changed ?? 0} changed, ${s?.unchanged ?? 0} unchanged.`
          : `ATT&CK ${r.version.version} from this exact file was already loaded; nothing changed.`,
      );
      onDone();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2 rounded-md border border-slate-200 p-4 dark:border-slate-800">
      <h2 className="text-sm font-semibold">Import an ATT&CK release (admin)</h2>
      <p className="text-xs text-slate-500">
        Choose a STIX bundle such as <code>enterprise-attack.json</code> from the official attack-stix-data
        repository. Nothing is downloaded automatically. Each import is kept in the version history.
      </p>
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="file"
          accept=".json,application/json"
          aria-label="ATT&CK STIX bundle"
          onChange={(e: ChangeEvent<HTMLInputElement>) => setFile(e.target.files?.[0] ?? null)}
        />
        <label className="flex items-center gap-1 text-xs">
          <input type="checkbox" checked={older} onChange={(e) => setOlder(e.target.checked)} />
          allow an older release than the one loaded
        </label>
        <button className={btn} disabled={!file || busy} onClick={() => void run()}>
          {busy ? "Importing…" : "Import"}
        </button>
      </div>
      {message && <p role="status" className="text-sm text-green-700 dark:text-green-400">{message}</p>}
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
    </div>
  );
}

function ReviewTab() {
  const [status, setStatus] = useState<MappingStatus | "">("suggested");
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<TechniqueMapping[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    api
      .mappings({ status, limit: PAGE, offset })
      .then((p) => {
        setItems(p.items);
        setTotal(p.total);
        setError(null);
      })
      .catch((e: Error) => setError(e.message));
  }, [status, offset]);
  useEffect(load, [load]);

  return (
    <div className="space-y-3">
      <p className="text-xs text-slate-500">
        Suggestions come from technique IDs and names written in a report. A mention is not proof the behavior
        occurred (a report may say it did not). Only accepted mappings reach the graph.
      </p>
      <div className="flex items-center gap-2">
        <label htmlFor="mstatus" className="text-sm">Status</label>
        <select
          id="mstatus"
          className={input}
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as MappingStatus | "");
            setOffset(0);
          }}
        >
          <option value="suggested">suggested</option>
          <option value="accepted">accepted</option>
          <option value="rejected">rejected</option>
          <option value="">all</option>
        </select>
        <span className="text-sm text-slate-500">{total} mapping(s)</span>
      </div>
      {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
      {items.length === 0 && !error ? (
        <p className="text-sm text-slate-500">
          Nothing here. Suggestions appear when a document is processed (or when you press “Suggest techniques” on a document) after an ATT&CK release is loaded.
        </p>
      ) : (
        <MappingList
          items={items}
          onChange={(u) => {
            // a decision can move the row out of the current filter: reload rather than patch
            void u;
            load();
          }}
        />
      )}
      <div className="flex gap-2">
        <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
        <button className={btn} disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</button>
      </div>
    </div>
  );
}

function TechniquesTab({ tactics }: { tactics: AttackTactic[] }) {
  const [q, setQ] = useState("");
  const [tactic, setTactic] = useState("");
  const [subs, setSubs] = useState(true);
  const [inactive, setInactive] = useState(false);
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<AttackTechnique[]>([]);
  const [total, setTotal] = useState(0);
  const [detail, setDetail] = useState<AttackTechniqueDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .attackTechniques({ q, tactic, subtechniques: subs, include_inactive: inactive, limit: PAGE, offset })
      .then((p) => {
        setItems(p.items);
        setTotal(p.total);
        setError(null);
      })
      .catch((e: Error) => setError(e.message));
  }, [q, tactic, subs, inactive, offset]);

  const reset = () => setOffset(0);
  const tacticName = (short: string) => tactics.find((t) => t.shortname === short)?.name ?? short;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <input
          aria-label="Search techniques"
          className={input}
          placeholder="Search name or ID"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            reset();
          }}
        />
        <select
          aria-label="Tactic"
          className={input}
          value={tactic}
          onChange={(e) => {
            setTactic(e.target.value);
            reset();
          }}
        >
          <option value="">all tactics</option>
          {tactics.map((t) => (
            <option key={`${t.domain}-${t.shortname}`} value={t.shortname}>{t.name}</option>
          ))}
        </select>
        <label className="flex items-center gap-1 text-sm">
          <input type="checkbox" checked={subs} onChange={(e) => { setSubs(e.target.checked); reset(); }} />
          sub-techniques
        </label>
        <label className="flex items-center gap-1 text-sm">
          <input type="checkbox" checked={inactive} onChange={(e) => { setInactive(e.target.checked); reset(); }} />
          deprecated or revoked
        </label>
        <span className="text-sm text-slate-500">{total} technique(s)</span>
      </div>
      {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
      <table className="w-full text-left text-sm">
        <caption className="sr-only">ATT&CK techniques</caption>
        <thead className="text-xs text-slate-500">
          <tr><th className="py-1 pr-3">ID</th><th className="pr-3">Name</th><th className="pr-3">Tactics</th><th>Status</th></tr>
        </thead>
        <tbody>
          {items.map((t) => (
            <tr key={t.attack_id} className="border-t border-slate-200 dark:border-slate-800">
              <td className="py-1 pr-3 font-mono">{t.attack_id}</td>
              <td className="pr-3">
                <button className="underline" onClick={() => void api.attackTechnique(t.attack_id).then(setDetail)}>
                  {t.name}
                </button>
              </td>
              <td className="pr-3 text-xs">{t.tactics.map(tacticName).join(", ")}</td>
              <td className="text-xs">{t.revoked ? "revoked" : t.deprecated ? "deprecated" : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex gap-2">
        <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
        <button className={btn} disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>Next</button>
      </div>
      {detail && (
        <div className="rounded-md border border-slate-200 p-4 text-sm dark:border-slate-800">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold"><span className="font-mono">{detail.attack_id}</span> {detail.name}</h3>
            <button className={btn} onClick={() => setDetail(null)}>Close</button>
          </div>
          <p className="mt-2 whitespace-pre-wrap">{detail.description}</p>
          <p className="mt-2 text-xs text-slate-500">
            Platforms: {detail.platforms.join(", ") || "—"} · accepted in {detail.accepted_documents} document(s), suggested in {detail.suggested_documents}
          </p>
          {detail.url && (
            <p className="mt-1 text-xs">
              <a className="underline" href={detail.url} target="_blank" rel="noreferrer noopener">Official ATT&CK page</a>
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function VersionsTab({ versions }: { versions: AttackVersion[] }) {
  if (versions.length === 0) return <p className="text-sm text-slate-500">No release has been imported yet.</p>;
  return (
    <table className="w-full text-left text-sm">
      <caption className="sr-only">Imported ATT&CK releases</caption>
      <thead className="text-xs text-slate-500">
        <tr><th className="py-1 pr-3">Release</th><th className="pr-3">Domain</th><th className="pr-3">Imported</th><th className="pr-3">Changes</th><th>File SHA-256</th></tr>
      </thead>
      <tbody>
        {versions.map((v) => {
          const s = (v.stats ?? {}) as Record<string, number>;
          return (
            <tr key={v.id} className="border-t border-slate-200 align-top dark:border-slate-800">
              <td className="py-1 pr-3">{v.version}{v.is_current ? " (current)" : ""}</td>
              <td className="pr-3">{v.domain}</td>
              <td className="pr-3 text-xs">{new Date(v.imported_at).toLocaleString()}<br />{v.imported_by_email ?? ""}</td>
              <td className="pr-3 text-xs">{s.added ?? 0} added · {s.changed ?? 0} changed · {s.unchanged ?? 0} unchanged · {s.newly_deprecated_or_revoked ?? 0} newly deprecated/revoked · {s.no_longer_in_bundle ?? 0} no longer in bundle</td>
              <td className="break-all font-mono text-xs">{v.sha256.slice(0, 16)}…</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export default function AttackPage() {
  const { user } = useAuth();
  const [status, setStatus] = useState<AttackStatus | null>(null);
  const [tactics, setTactics] = useState<AttackTactic[]>([]);
  const [versions, setVersions] = useState<AttackVersion[]>([]);
  const [tab, setTab] = useState<Tab>("review");
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(() => {
    Promise.all([api.attackStatus(), api.attackTactics(), api.attackVersions()])
      .then(([s, t, v]) => {
        setStatus(s);
        setTactics(t);
        setVersions(v);
      })
      .catch((e: Error) => setError(e.message));
  }, []);
  useEffect(refresh, [refresh]);

  if (error) return <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>;
  if (!status) return <p className="text-slate-500">Loading…</p>;

  return (
    <section className="space-y-5">
      <h1 className="text-xl font-semibold tracking-tight">MITRE ATT&CK</h1>
      {status.loaded ? (
        <p className="text-sm">
          Loaded: {status.current.map((v) => `${v.domain} ${v.version}`).join(", ")} · {status.techniques} techniques,{" "}
          {status.subtechniques} sub-techniques, {status.tactics} tactics ({status.inactive} deprecated or revoked).
        </p>
      ) : (
        <p role="status" className="text-sm text-amber-700 dark:text-amber-300">
          No ATT&CK release is loaded, so no technique suggestions can be made.
          {user?.role !== "admin" && " Ask an admin to import one."}
        </p>
      )}
      <p className="text-xs text-slate-500">{status.attribution}</p>
      {user?.role === "admin" && <ImportPanel onDone={refresh} />}
      <div role="tablist" aria-label="ATT&CK views" className="flex gap-1 border-b border-slate-200 dark:border-slate-800">
        {(["review", "techniques", "versions"] as Tab[]).map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            onClick={() => setTab(t)}
            className={`px-3 py-1.5 text-sm ${tab === t ? "border-b-2 border-slate-900 font-semibold dark:border-white" : "text-slate-500"}`}
          >
            {t === "review" ? "Review suggestions" : t === "techniques" ? "Techniques" : "Versions"}
          </button>
        ))}
      </div>
      {tab === "review" && <ReviewTab />}
      {tab === "techniques" && <TechniquesTab tactics={tactics} />}
      {tab === "versions" && <VersionsTab versions={versions} />}
    </section>
  );
}
