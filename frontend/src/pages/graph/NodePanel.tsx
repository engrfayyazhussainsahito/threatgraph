import { useState } from "react";
import { Link } from "react-router-dom";
import type { GraphNode } from "../../api";
import { btn, input, SimulatedBadge, VerdictBadge } from "../../components/badges";

export default function NodePanel(props: {
  node: GraphNode;
  busy: boolean;
  onExpand(depth: number): void;
  onRemove(): void;
}) {
  const { node } = props;
  const [depth, setDepth] = useState(1);
  const observable = node.type === "ioc" || node.type === "vulnerability";
  return (
    <div className="space-y-2 text-sm" aria-label="Selected node">
      <div className="flex flex-wrap items-center gap-2">
        <span className="break-all font-mono text-xs font-semibold">{node.value}</span>
        <VerdictBadge verdict={node.verdict} />
        {node.simulated && <SimulatedBadge />}
      </div>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-0.5 text-xs">
        <dt className="text-slate-500">Type</dt>
        <dd>{node.subtype ?? node.type}</dd>
        <dt className="text-slate-500">Relationships</dt>
        <dd>{node.degree}</dd>
        <dt className="text-slate-500">Occurrences</dt>
        <dd>{node.evidence_count}</dd>
        <dt className="text-slate-500">Tags</dt>
        <dd>{node.tags.length ? node.tags.join(", ") : "none"}</dd>
        <dt className="text-slate-500">First / last seen</dt>
        <dd>
          {node.first_seen ? new Date(node.first_seen).toLocaleDateString() : "—"} /{" "}
          {node.last_seen ? new Date(node.last_seen).toLocaleDateString() : "—"}
        </dd>
      </dl>
      <div className="flex flex-wrap items-center gap-2">
        <label className="text-xs" htmlFor="expand-depth">
          Hops
        </label>
        <select id="expand-depth" className={input} value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
          <option value={1}>1</option>
          <option value={2}>2</option>
        </select>
        <button className={btn} disabled={props.busy} onClick={() => props.onExpand(depth)}>
          Expand neighbors
        </button>
        <button className={btn} onClick={props.onRemove}>
          Remove from view
        </button>
      </div>
      {observable && (
        <p className="text-xs">
          <Link className="underline" to={`/indicators/${node.id}`}>
            Open indicator page (evidence, verdict)
          </Link>
        </p>
      )}
    </div>
  );
}
