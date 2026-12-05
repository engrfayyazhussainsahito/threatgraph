import { useEffect, useState } from "react";
import { api, type DashboardStats } from "../api";

const VERDICT_ORDER = ["malicious", "suspicious", "benign", "example", "unknown"];

function Card({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-slate-200 p-4 dark:border-slate-800">
      <div className="text-sm text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
    </div>
  );
}

export default function Dashboard() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.stats().then(setStats).catch((e: Error) => setError(e.message));
  }, []);

  if (error) return <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>;
  if (!stats) return <p className="text-slate-500">Loading…</p>;

  const { counts } = stats;
  const empty = Object.values(counts).every((n) => n === 0);

  return (
    <section className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Dashboard</h1>
        <p className="text-sm text-slate-500">
          Live counts from the database as of {new Date(stats.generated_at).toLocaleString()}.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <Card label="Documents" value={counts.documents} />
        <Card label="Indicators (IOCs)" value={counts.iocs} />
        <Card label="Graph nodes" value={counts.nodes} />
        <Card label="Graph edges" value={counts.edges} />
        <Card label="Evidence records" value={counts.evidence} />
      </div>

      {empty && <p className="text-sm text-slate-500">No data has been stored yet.</p>}

      <div>
        <h2 className="mb-2 text-sm font-medium">Indicator verdicts</h2>
        <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
          {VERDICT_ORDER.map((v) => (
            <li key={v} className="flex justify-between px-4 py-2 text-sm">
              <span className="capitalize">{v}</span>
              <span className="tabular-nums">{stats.ioc_verdicts[v] ?? 0}</span>
            </li>
          ))}
        </ul>
      </div>

      {(stats.simulated_nodes > 0 || stats.simulated_documents > 0) && (
        <p className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-700 dark:text-amber-300">
          SIMULATED data is included in these counts: {stats.simulated_documents} documents and{" "}
          {stats.simulated_nodes} nodes are synthetic.
        </p>
      )}
    </section>
  );
}
