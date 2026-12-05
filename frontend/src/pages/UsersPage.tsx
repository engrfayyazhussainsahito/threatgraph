import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, type Role, type User } from "../api";
import { useAuth } from "../auth";

const ROLES: Role[] = ["viewer", "analyst", "admin"];
const field =
  "rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm dark:border-slate-700 dark:bg-slate-900";

export default function UsersPage() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState<User[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("viewer");

  const load = useCallback(() => {
    api.users().then(setUsers).catch((e: Error) => setError(e.message));
  }, []);
  useEffect(load, [load]);

  const run = async (action: () => Promise<unknown>) => {
    setError(null);
    try {
      await action();
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Request failed");
    }
  };

  const create = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await api.createUser(email, password, role);
      setEmail("");
      setPassword("");
    });
  };

  return (
    <section className="space-y-6">
      <h1 className="text-xl font-semibold tracking-tight">Users</h1>
      {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}

      <form onSubmit={create} className="flex flex-wrap items-end gap-3">
        <label className="text-sm">
          Email
          <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} className={`${field} mt-1 block`} />
        </label>
        <label className="text-sm">
          Password (12+ characters)
          <input type="password" required minLength={12} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} className={`${field} mt-1 block`} />
        </label>
        <label className="text-sm">
          Role
          <select value={role} onChange={(e) => setRole(e.target.value as Role)} className={`${field} mt-1 block`}>
            {ROLES.map((r) => <option key={r}>{r}</option>)}
          </select>
        </label>
        <button className="rounded-md bg-teal-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-teal-500">
          Create user
        </button>
      </form>

      <table className="w-full text-left text-sm">
        <thead className="text-slate-500">
          <tr>
            <th className="py-2">Email</th>
            <th>Role</th>
            <th>Status</th>
            <th>Created</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
          {users.map((u) => {
            const self = u.id === me?.id;
            return (
              <tr key={u.id}>
                <td className="py-2">{u.email}</td>
                <td>
                  <select
                    aria-label={`Role for ${u.email}`}
                    value={u.role}
                    disabled={self}
                    onChange={(e) => void run(() => api.updateUser(u.id, { role: e.target.value as Role }))}
                    className={field}
                  >
                    {ROLES.map((r) => <option key={r}>{r}</option>)}
                  </select>
                </td>
                <td>
                  <button
                    disabled={self}
                    onClick={() => void run(() => api.updateUser(u.id, { is_active: !u.is_active }))}
                    className="rounded-md border border-slate-300 px-2 py-1 text-xs disabled:opacity-50 dark:border-slate-700"
                  >
                    {u.is_active ? "Active — deactivate" : "Inactive — activate"}
                  </button>
                </td>
                <td className="text-slate-500">{new Date(u.created_at).toLocaleDateString()}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
