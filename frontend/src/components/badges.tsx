import type { DocStatus, Verdict } from "../api";

const verdictStyle: Record<Verdict, string> = {
  malicious: "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300",
  suspicious: "bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300",
  benign: "bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-300",
  example: "bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300",
  unknown: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
};

const pill = "inline-block rounded px-1.5 py-0.5 text-xs font-medium";

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return <span className={`${pill} ${verdictStyle[verdict]}`}>{verdict}</span>;
}

export function SimulatedBadge() {
  return (
    <span className={`${pill} border border-violet-400 text-violet-700 dark:text-violet-300`}>SIMULATED</span>
  );
}

const statusStyle: Record<DocStatus, string> = {
  pending: "bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300",
  processing: "bg-sky-100 text-sky-800 dark:bg-sky-950 dark:text-sky-300",
  processed: "bg-green-100 text-green-800 dark:bg-green-950 dark:text-green-300",
  failed: "bg-red-100 text-red-800 dark:bg-red-950 dark:text-red-300",
};

export function StatusBadge({ status }: { status: DocStatus }) {
  return <span className={`${pill} ${statusStyle[status]}`}>{status}</span>;
}

export const btn =
  "rounded-md border border-slate-300 px-2.5 py-1 text-sm disabled:opacity-40 dark:border-slate-700";
export const input =
  "rounded-md border border-slate-300 bg-transparent px-2 py-1 text-sm dark:border-slate-700";
