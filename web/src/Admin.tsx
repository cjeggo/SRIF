import { useEffect, useState } from "react";
import { api, AuditRow, SettingRow, UserRow } from "./api";

const ROLES = ["admin", "security", "cto_ciso", "product_owner", "eng_manager"];

export default function Admin({ meName }: { meName: string }) {
  return (
    <>
      <Users meName={meName} />
      <Settings />
      <Audit />
    </>
  );
}

function Users({ meName }: { meName: string }) {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [err, setErr] = useState("");
  const [add, setAdd] = useState<{ username: string; role: string; password: string } | null>(null);
  const [reset, setReset] = useState<{ id: number; password: string } | null>(null);
  const load = () => api<UserRow[]>("/admin/users").then(setUsers);
  useEffect(() => { load(); }, []);

  const patch = async (id: number, body: object) => {
    setErr("");
    try { await api(`/admin/users/${id}`, "PUT", body); setReset(null); load(); } catch (x) { setErr((x as Error).message); }
  };
  const create = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    try { await api("/admin/users", "POST", add); setAdd(null); load(); } catch (x) { setErr((x as Error).message); }
  };

  return (
    <>
      <div className="row"><h2>Users</h2>{!add && <button className="primary" onClick={() => setAdd({ username: "", role: "security", password: "" })}>Add user</button>}</div>
      {err && <p className="error">{err}</p>}
      {add && (
        <form className="card grid" onSubmit={create}>
          <label>Username<input value={add.username} onChange={(e) => setAdd({ ...add, username: e.target.value })} required /></label>
          <label>Role<select value={add.role} onChange={(e) => setAdd({ ...add, role: e.target.value })}>{ROLES.map((r) => <option key={r}>{r}</option>)}</select></label>
          <label>Initial password (10+ characters)<input type="password" value={add.password} onChange={(e) => setAdd({ ...add, password: e.target.value })} required /></label>
          <div className="wide row"><button className="primary">Create</button><button type="button" onClick={() => setAdd(null)}>Cancel</button></div>
        </form>
      )}
      <table>
        <thead><tr><th>User</th><th>Role</th><th>Status</th><th /></tr></thead>
        <tbody>
          {users.map((u) => (
            <tr key={u.id} className={u.active ? "" : "dim"}>
              <td><b>{u.username}</b>{u.username === meName && <span className="muted small"> (you)</span>}</td>
              <td><select value={u.role} onChange={(e) => patch(u.id, { role: e.target.value })}>{ROLES.map((r) => <option key={r}>{r}</option>)}</select></td>
              <td>{u.active ? "active" : "deactivated"}</td>
              <td>
                {reset?.id === u.id ? (
                  <span className="row">
                    <input type="password" placeholder="new password" value={reset.password} onChange={(e) => setReset({ id: u.id, password: e.target.value })} />
                    <button className="primary" onClick={() => patch(u.id, { password: reset.password })}>Set</button>
                    <button onClick={() => setReset(null)}>Cancel</button>
                  </span>
                ) : (
                  <>
                    <button onClick={() => setReset({ id: u.id, password: "" })}>Reset password</button>{" "}
                    <button onClick={() => patch(u.id, { active: !u.active })}>{u.active ? "Deactivate" : "Reactivate"}</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Settings() {
  const [rows, setRows] = useState<SettingRow[]>([]);
  const [jiraMode, setJiraMode] = useState("stub");
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<Record<string, string>>({});
  const load = () => api<{ settings: SettingRow[]; jira_mode: string }>("/admin/settings").then((d) => { setRows(d.settings); setJiraMode(d.jira_mode); });
  useEffect(() => { load(); }, []);

  const say = (k: string, v: string) => setMsg((m) => ({ ...m, [k]: v }));
  const save = async (key: string) => {
    try {
      await api(`/admin/settings/${key}`, "PUT", { value: draft[key] });
      setDraft((d) => { const n = { ...d }; delete n[key]; return n; });
      say(key, "Saved"); load();
    } catch (x) { say(key, (x as Error).message); }
  };
  const clear = async (key: string) => { await api(`/admin/settings/${key}`, "DELETE"); say(key, "Cleared"); load(); };
  const test = async (group: string) => {
    say(group, "Testing…");
    const r = await api<{ ok: boolean; detail: string }>(`/admin/settings/test/${group.toLowerCase()}`, "POST");
    say(group, (r.ok ? "OK: " : "Failed: ") + r.detail);
  };

  const groups = [...new Set(rows.map((r) => r.group))];
  return (
    <>
      <h2>Settings</h2>
      <p className="muted small">Secrets are encrypted in the database and never shown again after saving. A value set here overrides the server environment.</p>
      <div className="tiles">
        {groups.filter((g) => rows.some((r) => r.group === g && r.required)).map((g) => {
          const missing = rows.filter((r) => r.group === g && r.required && r.source === "unset").length;
          return <div key={g} className={`tile ${missing ? "potentially_affected" : "confirmed_not_affected"}`}><b className="t">{missing ? "Not configured" : "Configured"}</b>{g}</div>;
        })}
      </div>
      {groups.map((g) => (
        <div className="card" key={g}>
          <div className="row">
            <h3>{g}</h3>
            {(g === "GitLab" || g === "Jira" || g === "Dynamic assessment") && <button onClick={() => test(g)}>Test connection</button>}
            {g === "Jira" && <span className={`pill ${jiraMode === "jira" ? "lvl-Low" : "stale"}`}>{jiraMode === "jira" ? "live Jira" : "stub mode: no Jira configured"}</span>}
            <span className="small muted">{msg[g]}</span>
          </div>
          {rows.filter((r) => r.group === g).map((r) => (
            <div className="setting" key={r.key}>
              <label>
                {r.label} <span className={`pill src-${r.source}`}>{r.source === "ui" ? "set here" : r.source}</span>
                <input
                  type={r.secret ? "password" : r.number ? "number" : "text"} min={r.number ? 0 : undefined} step={r.number ? "any" : undefined} autoComplete="off"
                  placeholder={r.secret ? (r.source === "unset" ? "not set" : "set. Type to replace") : r.default || r.hint}
                  value={draft[r.key] ?? (r.secret ? "" : r.value)}
                  onChange={(e) => setDraft({ ...draft, [r.key]: e.target.value })}
                />
                {r.hint && <span className="small muted">{r.hint}</span>}
              </label>
              <div className="row">
                <button className="primary" disabled={!draft[r.key]} onClick={() => save(r.key)}>Save</button>
                {r.source === "ui" && <button onClick={() => clear(r.key)}>Clear</button>}
                <span className="small muted">{msg[r.key]}{r.updated_by && !msg[r.key] ? `updated by ${r.updated_by}` : ""}</span>
              </div>
            </div>
          ))}
        </div>
      ))}
    </>
  );
}

function Audit() {
  const [rows, setRows] = useState<AuditRow[]>([]);
  useEffect(() => { api<AuditRow[]>("/audit").then(setRows); }, []);
  return (
    <>
      <h2>Audit log</h2>
      <table>
        <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Entity</th></tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}><td>{new Date(r.at).toLocaleString()}</td><td>{r.actor}</td><td>{r.action}</td><td>{r.entity}</td></tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
