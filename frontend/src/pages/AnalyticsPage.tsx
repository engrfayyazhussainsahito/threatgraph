import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type AnalyticsRule,
  type CorrelationsOut,
  type Finding,
  type Sighting,
  type TimelineAxisId,
  type TimelineOut,
} from "../api";
import { SimulatedBadge, VerdictBadge, btn, input } from "../components/badges";

const PAGE = 25;
type Tab = "correlations" | "timeline";

export default function AnalyticsPage() {
  const [tab, setTab] = useState<Tab>("correlations");
  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">Analytics</h1>
        <p className="text-sm text-slate-500">
          Everything here is worked out on request from the stored evidence. Nothing on this page changes a verdict
          or any other data.
        </p>
      </div>
      <div role="tablist" aria-label="Analytics views" className="flex gap-2 border-b border-slate-200 dark:border-slate-800">
        {(["correlations", "timeline"] as const).map((t) => (
          <button
            key={t}
            role="tab"
            aria-selected={tab === t}
            onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-3 py-1.5 text-sm ${
              tab === t ? "border-slate-900 font-semibold dark:border-slate-100" : "border-transparent text-slate-500"
            }`}
          >
            {t === "correlations" ? "Correlations" : "Timeline"}
          </button>
        ))}
      </div>
      {tab === "correlations" ? <Correlations /> : <Timeline />}
    </div>
  );
}

// ------------------------------------------------------------------ correlations
function ScoreBar({ score, cap }: { score: number; cap: number }) {
  return (
    <div className="flex items-center gap-2" role="img" aria-label={`Score ${score.toFixed(2)} out of a maximum of ${cap.toFixed(2)} for this rule`}>
      <div className="h-2 w-28 rounded bg-slate-200 dark:bg-slate-800">
        <div className="h-2 rounded bg-slate-700 dark:bg-slate-300" style={{ width: `${Math.min(100, (score / cap) * 100)}%` }} />
      </div>
      <span className="font-mono text-sm font-semibold">{score.toFixed(2)}</span>
      <span className="text-xs text-slate-500">of max {cap.toFixed(2)}</span>
    </div>
  );
}

function FindingCard({ f }: { f: Finding }) {
  return (
    <li className="space-y-2 rounded-md border border-slate-200 p-3 dark:border-slate-800">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{f.rule_name}</span>
        <span className="text-xs text-slate-500">rule {f.rule_id} v{f.rule_version}</span>
        {f.simulated && <SimulatedBadge />}
        <span className="ml-auto">
          <ScoreBar score={f.score} cap={f.cap} />
        </span>
      </div>
      <p className="text-sm">{f.explanation}</p>
      <p className="text-xs text-amber-800 dark:text-amber-300">
        <strong>Does not show:</strong> {f.does_not_show}
      </p>

      <table className="w-full text-xs">
        <caption className="sr-only">How the score was made up</caption>
        <thead>
          <tr className="text-left text-slate-500">
            <th className="pr-2 font-medium">Factor</th>
            <th className="pr-2 font-medium">Points</th>
            <th className="font-medium">Why</th>
          </tr>
        </thead>
        <tbody>
          {f.factors.map((x) => (
            <tr key={x.name}>
              <td className="pr-2">{x.name}</td>
              <td className="pr-2 font-mono">+{x.points.toFixed(2)}</td>
              <td>{x.detail}</td>
            </tr>
          ))}
          <tr className="border-t border-slate-200 font-medium dark:border-slate-800">
            <td className="pr-2">Total</td>
            <td className="pr-2 font-mono">{f.raw_score.toFixed(2)}</td>
            <td>{f.capped ? `limited to ${f.cap.toFixed(2)}, the most this rule can give` : "within the limit for this rule"}</td>
          </tr>
        </tbody>
      </table>

      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-xs text-slate-500">Indicators:</span>
        {f.subjects.map((s) => (
          <span key={s.id} className="inline-flex items-center gap-1 rounded border border-slate-200 px-1.5 py-0.5 dark:border-slate-800">
            <span className="break-all font-mono text-xs">{s.value}</span>
            <VerdictBadge verdict={s.verdict} />
          </span>
        ))}
      </div>
      <div className="text-xs text-slate-500">
        Documents:{" "}
        {f.documents.map((d, i) => (
          <span key={d.id}>
            {i > 0 && ", "}
            <Link className="underline" to={`/documents/${d.id}`}>
              {d.title}
            </Link>
          </span>
        ))}
      </div>
      <details className="text-xs">
        <summary className="cursor-pointer">Evidence ({f.evidence_ids.length} rows, {f.evidence.length} quoted)</summary>
        <ul className="mt-1 space-y-1">
          {f.evidence.map((e) => (
            <li key={e.evidence_id}>
              <span className="font-mono">E{e.evidence_id}</span>{" "}
              <blockquote className="inline border-l-2 border-slate-300 pl-2 dark:border-slate-700">{e.text}</blockquote>
            </li>
          ))}
        </ul>
      </details>
    </li>
  );
}

function Correlations() {
  const [rules, setRules] = useState<AnalyticsRule[]>([]);
  const [rule, setRule] = useState("");
  const [minScore, setMinScore] = useState(0);
  const [includeSimulated, setIncludeSimulated] = useState(true);
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<CorrelationsOut | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.analyticsRules().then(setRules).catch((e: Error) => setError(e.message));
  }, []);

  const load = useCallback(() => {
    setError(null);
    api
      .analyticsCorrelations({ rule, minScore, includeSimulated, limit: PAGE, offset })
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, [rule, minScore, includeSimulated, offset]);
  useEffect(load, [load]);

  const excluded = Object.entries(data?.excluded ?? {});
  return (
    <div className="space-y-3">
      <p role="note" className="rounded-md border border-slate-200 p-2 text-sm dark:border-slate-800">
        {data?.note ?? "Correlations are signals for an analyst to look at, not proof of a common operator."}
      </p>

      <details className="text-sm">
        <summary className="cursor-pointer font-medium">How the rules work ({rules.length})</summary>
        <ul className="mt-2 space-y-2">
          {rules.map((r) => (
            <li key={r.id} className="rounded border border-slate-200 p-2 dark:border-slate-800">
              <p className="font-medium">
                {r.name} <span className="text-xs font-normal text-slate-500">({r.id} v{r.version}, applies to {r.applies_to})</span>
              </p>
              <p>{r.summary}</p>
              <p className="text-xs text-slate-600 dark:text-slate-400">How: {r.method}</p>
              <p className="text-xs text-slate-600 dark:text-slate-400">Score: {r.scoring}</p>
              <p className="text-xs text-amber-800 dark:text-amber-300">Does not show: {r.does_not_show}</p>
            </li>
          ))}
        </ul>
        <p className="mt-1 text-xs text-slate-500">
          The weights are fixed heuristics used to rank findings. They are not probabilities estimated from data.
        </p>
      </details>

      <div className="flex flex-wrap items-center gap-3 text-sm">
        <label htmlFor="rule">Rule</label>
        <select id="rule" className={input} value={rule} onChange={(e) => { setRule(e.target.value); setOffset(0); }}>
          <option value="">All rules</option>
          {rules.map((r) => (
            <option key={r.id} value={r.id}>{r.name}</option>
          ))}
        </select>
        <label htmlFor="min">Minimum score</label>
        <select id="min" className={input} value={minScore} onChange={(e) => { setMinScore(Number(e.target.value)); setOffset(0); }}>
          {[0, 0.2, 0.3, 0.4, 0.5].map((v) => (
            <option key={v} value={v}>{v.toFixed(2)}</option>
          ))}
        </select>
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={includeSimulated} onChange={(e) => { setIncludeSimulated(e.target.checked); setOffset(0); }} />
          Include SIMULATED data
        </label>
      </div>

      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
      {data && (
        <>
          <p className="text-xs text-slate-500">
            {data.total === 0
              ? "No findings. Findings need the same indicator in two or more different documents."
              : `Showing ${data.offset + 1}–${data.offset + data.items.length} of ${data.total}, highest score first.`}
            {excluded.length > 0 &&
              ` Left out as meaningless to compare: ${excluded.map(([k, n]) => `${n} ${k}${n === 1 ? "" : "s"}`).join(", ")}.`}
          </p>
          <ul className="space-y-3">
            {data.items.map((f) => (
              <FindingCard key={f.id} f={f} />
            ))}
          </ul>
          <Pager total={data.total} offset={offset} setOffset={setOffset} />
        </>
      )}
    </div>
  );
}

function Pager({ total, offset, setOffset }: { total: number; offset: number; setOffset: (n: number) => void }) {
  if (total <= PAGE) return null;
  return (
    <div className="flex gap-2">
      <button className={btn} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
        Previous
      </button>
      <button className={btn} disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
        Next
      </button>
    </div>
  );
}

// ------------------------------------------------------------------ timeline
const FLAG_TEXT: Record<string, string> = {
  event_after_collection: "An event date is later than the collection date",
  event_after_publication: "An event date is later than the publication date",
  published_after_collection: "The publication date is later than the collection date",
};

const day = (iso: string | null) => (iso ? iso.slice(0, 10) : null);

function Timeline() {
  const [axis, setAxis] = useState<TimelineAxisId>("event");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [order, setOrder] = useState<"asc" | "desc">("asc");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<TimelineOut | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    api
      .analyticsTimeline({ axis, from, to, order, limit: PAGE, offset })
      .then(setData)
      .catch((e: Error) => setError(e.message));
  }, [axis, from, to, order, offset]);

  const current = data?.axes.find((a) => a.id === axis);
  const s = data?.summary;
  return (
    <div className="space-y-3">
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium">Place sightings by</legend>
        <div className="flex flex-wrap gap-4 text-sm">
          {(data?.axes ?? [
            { id: "event", label: "Event date" },
            { id: "published", label: "Publication date" },
            { id: "collected", label: "Collection date" },
          ]).map((a) => (
            <label key={a.id} className="flex items-center gap-1">
              <input
                type="radio"
                name="axis"
                checked={axis === a.id}
                onChange={() => { setAxis(a.id as TimelineAxisId); setOffset(0); }}
              />
              {a.label}
            </label>
          ))}
        </div>
        {current && (
          <div className="text-xs text-slate-600 dark:text-slate-400">
            <p>{current.meaning}</p>
            <p>{current.source}</p>
            <p>{current.caveat}</p>
          </div>
        )}
      </fieldset>

      <div className="flex flex-wrap items-center gap-3 text-sm">
        <label htmlFor="from">From</label>
        <input id="from" type="date" className={input} value={from} onChange={(e) => { setFrom(e.target.value); setOffset(0); }} />
        <label htmlFor="to">To</label>
        <input id="to" type="date" className={input} value={to} onChange={(e) => { setTo(e.target.value); setOffset(0); }} />
        <label htmlFor="order">Order</label>
        <select id="order" className={input} value={order} onChange={(e) => { setOrder(e.target.value as "asc" | "desc"); setOffset(0); }}>
          <option value="asc">Oldest first</option>
          <option value="desc">Newest first</option>
        </select>
      </div>

      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}

      {data && s && (
        <>
          <p role="status" className="text-sm">
            {s.sightings} sightings in total: {s.with_event_date} have an event date, {s.with_published_date} a
            publication date, {s.with_collected_date} a collection date.{" "}
            {s.left_out_no_date > 0 && (
              <strong>
                {s.left_out_no_date} left out of this view because they have no {current?.label.toLowerCase()}.
              </strong>
            )}
          </p>
          {s.sightings_with_unread_numeric_dates > 0 && (
            <p className="text-xs text-slate-500">
              {s.sightings_with_unread_numeric_dates} sightings have a numeric date such as 03/04/2026 nearby. Those are
              not read, because day-first and month-first cannot be told apart.
            </p>
          )}
          {s.truncated && (
            <p role="alert" className="text-xs text-amber-800 dark:text-amber-300">
              Only the first part of the evidence was read, so this view is incomplete. Narrow it by document or indicator.
            </p>
          )}

          <table className="text-xs">
            <caption className="sr-only">Range of each kind of date</caption>
            <thead>
              <tr className="text-left text-slate-500">
                <th className="pr-4 font-medium">Kind of date</th>
                <th className="pr-4 font-medium">Earliest</th>
                <th className="font-medium">Latest</th>
              </tr>
            </thead>
            <tbody>
              {data.axes.map((a) => (
                <tr key={a.id}>
                  <td className="pr-4">{a.label}</td>
                  <td className="pr-4 font-mono">{data.spans[a.id].first ?? "none"}</td>
                  <td className="font-mono">{data.spans[a.id].last ?? "none"}</td>
                </tr>
              ))}
            </tbody>
          </table>

          {data.items.length === 0 ? (
            <p className="text-sm text-slate-500">Nothing to show for this view.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-slate-500">
                    <th className="pr-3 font-medium">{current?.label}</th>
                    <th className="pr-3 font-medium">Indicator</th>
                    <th className="pr-3 font-medium">Document</th>
                    <th className="pr-3 font-medium">Dates in the text</th>
                    <th className="pr-3 font-medium">Published (UTC)</th>
                    <th className="pr-3 font-medium">Collected (UTC)</th>
                    <th className="font-medium">Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((i) => (
                    <SightingRow key={i.evidence_id} i={i} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <Pager total={data.total} offset={offset} setOffset={setOffset} />
        </>
      )}
    </div>
  );
}

function SightingRow({ i }: { i: Sighting }) {
  return (
    <tr className="border-t border-slate-200 align-top dark:border-slate-800">
      <td className="whitespace-nowrap py-1 pr-3 font-mono font-semibold">
        {i.axis_precision === "month" ? (
          <>
            {i.axis_date.slice(0, 7)} <span className="font-sans text-xs font-normal text-slate-500">(month only)</span>
          </>
        ) : (
          i.axis_date
        )}
      </td>
      <td className="py-1 pr-3">
        <span className="break-all font-mono text-xs">{i.node.value}</span> <VerdictBadge verdict={i.node.verdict} />
        {i.node.simulated && <> <SimulatedBadge /></>}
        <details className="text-xs">
          <summary className="cursor-pointer text-slate-500">Quote</summary>
          <blockquote className="border-l-2 border-slate-300 pl-2 dark:border-slate-700">{i.quote}</blockquote>
        </details>
      </td>
      <td className="py-1 pr-3">
        <Link className="underline" to={`/documents/${i.document.id}`}>
          {i.document.title}
        </Link>
      </td>
      <td className="py-1 pr-3 text-xs">
        {i.event_dates.length === 0
          ? <span className="text-slate-500">none</span>
          : i.event_dates.map((d) => (
              <div key={`${d.text}-${d.date}`}>
                {d.text}
                {d.precision === "month" && <span className="text-slate-500"> (month only)</span>}
              </div>
            ))}
      </td>
      <td className="py-1 pr-3 font-mono text-xs" title={i.published_at ?? "not provided"}>
        {day(i.published_at) ?? <span className="font-sans text-slate-500">not provided</span>}
      </td>
      <td className="py-1 pr-3 font-mono text-xs" title={i.collected_at}>
        {day(i.collected_at)}
      </td>
      <td className="py-1 text-xs text-amber-800 dark:text-amber-300">
        {i.flags.map((f) => (
          <div key={f}>{FLAG_TEXT[f] ?? f}</div>
        ))}
      </td>
    </tr>
  );
}
