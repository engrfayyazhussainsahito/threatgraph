import { useCallback, useEffect, useState } from "react";
import { ApiError, api, type SavedView } from "../../api";
import { btn, input } from "../../components/badges";

export default function ViewsPanel(props: {
  canSave: boolean;
  onSave(name: string, overwrite: boolean): Promise<void>;
  onLoad(id: number): Promise<void>;
}) {
  const [views, setViews] = useState<SavedView[] | null>(null);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);

  const load = useCallback(() => api.views().then(setViews).catch((e: Error) => setError(e.message)), []);
  useEffect(() => {
    void load();
  }, [load]);

  async function save(overwrite: boolean) {
    setError(null);
    try {
      await props.onSave(name.trim(), overwrite);
      setConflict(false);
      setName("");
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && !overwrite) setConflict(true);
      else setError((e as Error).message);
    }
  }

  async function remove(v: SavedView) {
    setError(null);
    try {
      await api.deleteView(v.id);
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="space-y-3 text-sm">
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void save(false);
        }}
      >
        <input aria-label="View name" placeholder="Name this view" maxLength={100} className={input} value={name}
          onChange={(e) => { setName(e.target.value); setConflict(false); }} />
        <button className={btn} type="submit" disabled={!props.canSave || !name.trim()}>
          Save current view
        </button>
        {conflict && (
          <span className="flex items-center gap-2 text-xs">
            A view with that name exists.
            <button type="button" className={btn} onClick={() => void save(true)}>Replace it</button>
          </span>
        )}
      </form>
      {!props.canSave && <p className="text-xs text-slate-500">Add nodes to the graph before saving a view.</p>}
      {error && <p role="alert" className="text-red-600 dark:text-red-400">{error}</p>}
      {views && views.length === 0 && <p className="text-slate-500">No saved views yet. Views are private to you.</p>}
      <ul className="space-y-1">
        {views?.map((v) => (
          <li key={v.id} className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{v.name}</span>
            <span className="text-xs text-slate-500">
              {v.layout.node_ids.length} nodes · saved {new Date(v.updated_at).toLocaleString()}
            </span>
            <button className={btn} onClick={() => void props.onLoad(v.id)} aria-label={`Load view ${v.name}`}>Load</button>
            <button className={btn} onClick={() => void remove(v)} aria-label={`Delete view ${v.name}`}>Delete</button>
          </li>
        ))}
      </ul>
    </div>
  );
}
