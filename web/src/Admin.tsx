import { useEffect, useState } from "react";
import Models from "./Models";
import { api, AuditRow, RegistryConnection, SettingRow, Substitution, UserRow } from "./api";

const ROLES = ["admin", "security", "cto_ciso", "product_owner", "eng_manager"];

const ALLOW_LISTS = "Registry allow-lists";
const MODELS = "Models";
type Tab = "users" | "registries" | "models" | "decommissioned" | "audit";

const STRIX = ["Strix tests (Intelligent SAST, Targeted)", "External DAST (Strix)", "External DAST budgets (Strix)"];  // every Strix limit is shown together, on the Models tab

export default function Admin({ meName }: { meName: string }) {
  const [tab, setTab] = useState<Tab>("users");
  return (
    <>
      <nav className="sub">
        {([["users", "Users and settings"], ["registries", "Registries"], ["models", "Models"], ["decommissioned", "Decommissioned"], ["audit", "Audit"]] as [Tab, string][]).map(([t, l]) =>
          <button key={t} className={tab === t ? "active" : ""} onClick={() => setTab(t)}>{l}</button>)}
      </nav>
      {tab === "users" && <><Users meName={meName} /><Settings hide={[ALLOW_LISTS, MODELS, ...STRIX]} /></>}
      {tab === "registries" && <Registries />}
      {tab === "models" && <><Models /><h2>Test limits</h2><Settings only={STRIX} /><EvidenceBackfill /></>}
      {tab === "decommissioned" && <Decommissioned />}
      {tab === "audit" && <Audit />}
    </>
  );
}

const STATUS_PILL: Record<string, string> = { connected: "lvl-Low", auth_failed: "lvl-High", credentials_required: "lvl-Medium", blocked: "lvl-High",
  not_reachable: "lvl-High", private_address: "lvl-Medium", error: "lvl-High", unchecked: "stale" };
const BLANK = { name: "", kind: "gitlab", url: "", product: "", purpose: "packages", username: "", token: "" };

/** Admin > Registries: where builds may fetch from, with what credentials, and image substitutions (Decisions 24, 30, 31). */
function Registries() {
  const [conns, setConns] = useState<RegistryConnection[]>([]);
  const [subs, setSubs] = useState<Substitution[]>([]);
  const [products, setProducts] = useState<string[]>([]);
  const [kinds, setKinds] = useState<string[]>([]);
  const [form, setForm] = useState<typeof BLANK & { id?: number } | null>(null);
  const [sub, setSub] = useState({ source: "", target: "", note: "" });
  const [busy, setBusy] = useState<number | "form" | null>(null);
  const [err, setErr] = useState("");
  const load = () => api<{ connections: RegistryConnection[]; substitutions: Substitution[]; products: string[]; kinds: string[] }>("/admin/registries")
    .then((d) => { setConns(d.connections); setSubs(d.substitutions); setProducts(d.products); setKinds(d.kinds); });
  useEffect(() => { load(); }, []);
  const run = async (key: number | "form", f: () => Promise<unknown>) => {
    setErr(""); setBusy(key);
    try { await f(); await load(); return true; } catch (x) { setErr((x as Error).message); return false; } finally { setBusy(null); }
  };
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form) return;
    const { id, ...body } = form;
    if (await run("form", () => api(id ? `/admin/registries/${id}` : "/admin/registries", id ? "PUT" : "POST", body))) setForm(null);
  };
  const set = (k: keyof typeof BLANK) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => form && setForm({ ...form, [k]: e.target.value });

  return (
    <>
      <h2>Registries</h2>
      <p className="muted small">Where dynamic-assessment builds may fetch packages and base images from. Builds reach registries only through the execution VM's proxy (packages)
        or the executor's own pulls (images), and only those allowed here. A connection scoped to a product applies only to that product's assessments.
        Status is checked from the execution VM, the network path builds actually use. Tokens are encrypted and never shown again; use read-only tokens.
        Credentials are stored and checked here but not yet passed into builds (Decision 31).</p>
      {err && <p className="error">{err}</p>}

      <div className="card">
        <div className="row"><h3>Connections</h3>{!form && <button className="primary" onClick={() => setForm({ ...BLANK })}>Add registry</button>}</div>
        <table>
          <thead><tr><th>Name</th><th>Product</th><th>Kind</th><th>URL</th><th>Used for</th><th>Credentials</th><th>Status</th><th /></tr></thead>
          <tbody>
            {conns.map((c) => (
              <tr key={c.id}>
                <td><b>{c.name}</b></td><td>{c.product || <span className="muted">shared</span>}</td><td>{c.kind}</td>
                <td className="small"><code>{c.url}</code></td><td>{c.purpose}</td>
                <td className="small">{c.has_token ? `${c.username || "token"} / ••••` : <span className="muted">none</span>}</td>
                <td><span className={`pill ${STATUS_PILL[c.status] || "stale"}`}>{c.status.replace("_", " ")}</span>
                  <br /><span className="small muted">{c.status_detail}{c.checked_at ? ` (${new Date(c.checked_at).toLocaleString()})` : ""}</span></td>
                <td className="nw"><div className="row" style={{ margin: 0 }}>
                  <button disabled={busy === c.id} onClick={() => run(c.id, () => api(`/admin/registries/${c.id}/check`, "POST"))}>{busy === c.id ? "Checking…" : "Check"}</button>
                  <button onClick={() => setForm({ id: c.id, name: c.name, kind: c.kind, url: c.url, product: c.product, purpose: c.purpose, username: c.username, token: "" })}>Edit</button>
                  <button onClick={() => confirm(`Delete ${c.name}?`) && run(c.id, () => api(`/admin/registries/${c.id}`, "DELETE"))}>Delete</button>
                </div></td>
              </tr>
            ))}
          </tbody>
        </table>
        {conns.length === 0 && <p className="muted">No registries yet. Public registries need no connection: put their host on the allow-list below.</p>}
        {form && (
          <form className="card" onSubmit={save}>
            <h3>{form.id ? "Edit registry" : "Add registry"}</h3>
            <div className="row">
              <input placeholder="Name, e.g. GitLab product packages" value={form.name} onChange={set("name")} required />
              <select value={form.kind} onChange={set("kind")}>{kinds.map((k) => <option key={k}>{k}</option>)}</select>
              <select value={form.product} onChange={set("product")}><option value="">Shared (all products)</option>{products.map((p) => <option key={p}>{p}</option>)}</select>
              <select value={form.purpose} onChange={set("purpose")}><option value="packages">packages</option><option value="images">images</option><option value="both">both</option></select>
            </div>
            <div className="row">
              <input className="grow" placeholder="https:// URL, e.g. https://gitlab.com/api/v4/groups/my-org%2Fproduct-a/-/packages/maven" value={form.url} onChange={set("url")} required />
            </div>
            <div className="row">
              <input placeholder="User name (if the registry needs one)" value={form.username} onChange={set("username")} autoComplete="off" />
              <input type="password" placeholder={form.id ? "Token: leave empty to keep" : "Token (read-only)"} value={form.token} onChange={set("token")} autoComplete="new-password" />
              <button className="primary" disabled={busy === "form"}>{busy === "form" ? "Saving and checking…" : "Save and check"}</button>
              <button type="button" onClick={() => setForm(null)}>Cancel</button>
            </div>
          </form>
        )}
      </div>

      <AllowLists />

      <div className="card">
        <h3>Base image substitutions</h3>
        <p className="muted small">When a repository's Dockerfile starts from an image builds cannot use (a private registry), use this public equivalent instead.
          Fine for testing the application's own code and libraries; findings about the image itself (OS packages, the JRE build) are not assessed, and each run says so.
          A failed run suggests a substitution in its log. If a plain swap is not enough (the Dockerfile relies on tools in the private image), SRIF generates a standard Dockerfile for Maven projects instead.</p>
        <table>
          <thead><tr><th>Instead of</th><th>Use</th><th>Note</th><th>Added by</th><th /></tr></thead>
          <tbody>
            {subs.map((s) => (
              <tr key={s.id}><td><code>{s.source}</code> <span className="small muted">(any tag)</span></td><td><code>{s.target}</code></td><td className="small">{s.note}</td>
                <td className="small">{s.created_by}</td>
                <td><button onClick={() => confirm(`Delete substitution for ${s.source}?`) && run(s.id, () => api(`/admin/substitutions/${s.id}`, "DELETE"))}>Delete</button></td></tr>
            ))}
          </tbody>
        </table>
        <form className="row" onSubmit={async (e) => { e.preventDefault(); if (await run("form", () => api("/admin/substitutions", "POST", sub))) setSub({ source: "", target: "", note: "" }); }}>
          <input className="grow" placeholder="Instead of, e.g. registry.example.com/my-org/java21jre" value={sub.source} onChange={(e) => setSub({ ...sub, source: e.target.value })} required />
          <input placeholder="Use, e.g. eclipse-temurin:21-jre" value={sub.target} onChange={(e) => setSub({ ...sub, target: e.target.value })} required />
          <input placeholder="Note (why it is equivalent)" value={sub.note} onChange={(e) => setSub({ ...sub, note: e.target.value })} />
          <button className="primary">Add</button>
        </form>
      </div>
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

function Settings({ hide = [], only }: { hide?: string[]; only?: string[] }) {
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

  const groups = [...new Set(rows.map((r) => r.group))].filter((g) => !hide.includes(g) && (!only || only.includes(g)));
  return (
    <>
      {!only && <h2>Settings</h2>}
      {!only && <p className="muted small">Secrets are encrypted in the database and never shown again after saving. A value set here overrides the server environment. Registry allow-lists are under Registries.</p>}
      {!only && <div className="tiles">
        {groups.filter((g) => rows.some((r) => r.group === g && r.required)).map((g) => {
          const missing = rows.filter((r) => r.group === g && r.required && r.source === "unset").length;
          return <div key={g} className={`tile ${missing ? "potentially_affected" : "confirmed_not_affected"}`}><b className="t">{missing ? "Not configured" : "Configured"}</b>{g}</div>;
        })}
      </div>}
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

type Decom = { id: number; name: string; product: string; decommissioned_at: string; decommissioned_by: string; reason: string; findings: number; open_findings: number };

function EvidenceBackfill() {
  const [msg, setMsg] = useState("");
  const go = async () => {
    try { const r = await api<{ queued: number; waiting: number }>("/admin/evidence-backfill", "POST"); setMsg(`Queued ${r.queued} finding(s); ${r.waiting} now waiting. Nothing starts until Automatic evidence is on.`); }
    catch (x) { setMsg((x as Error).message); }
  };
  return (
    <>
      <h2>Automatic evidence: findings already onboarded</h2>
      <p className="muted small">Automatic evidence only picks up findings that appear after it is switched on. This queues the ones already here that have a known exploit (the KEV list), once; pressing it again adds nothing new. It only queues: runs start when Automatic evidence is on, one at a time, after the settle time.</p>
      <button onClick={go}>Queue existing known-exploited findings</button>{msg && <p className="small">{msg}</p>}
    </>
  );
}

function Decommissioned() {
  const [rows, setRows] = useState<Decom[] | null>(null);
  const [err, setErr] = useState("");
  const load = () => api<Decom[]>("/admin/decommissioned-applications").then(setRows);
  useEffect(() => { load(); }, []);
  const reinstate = async (r: Decom) => {
    try { await api(`/applications/${r.id}/reinstate`, "POST"); setErr(""); load(); } catch (x) { setErr((x as Error).message); }
  };
  return (
    <>
      <h2>Decommissioned applications</h2>
      <p className="muted small">Hidden from every list and view; nothing is deleted. Reinstate brings one back exactly as it was. Deleting for good will be here too, once evidence retention is decided.</p>
      {err && <p className="error">{err}</p>}
      {rows && rows.length === 0 && <p className="muted">No application has been decommissioned.</p>}
      {rows && rows.length > 0 && (
        <table>
          <thead><tr><th>Product</th><th>Application</th><th>Decommissioned</th><th>By</th><th>Why</th><th>Findings kept</th><th></th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td>{r.product}</td><td>{r.name}</td><td>{new Date(r.decommissioned_at).toLocaleString()}</td><td>{r.decommissioned_by}</td><td>{r.reason}</td>
                <td>{r.findings} ({r.open_findings} were open)</td>
                <td><button onClick={() => reinstate(r)}>Reinstate</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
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

// What the common entries are, so a list of host names reads as a list of things.
const KNOWN: Record<string, string> = {
  "repo.maven.apache.org": "Maven Central (Java libraries)", "repo1.maven.org": "Maven Central (Java libraries)", "plugins.gradle.org": "Gradle plugin portal",
  "registry.npmjs.org": "npm (JavaScript packages)", "pypi.org": "PyPI (Python packages, index)", "files.pythonhosted.org": "PyPI (Python packages, files)",
  "dl-cdn.alpinelinux.org": "Alpine Linux packages", "docker.io/library/*": "Docker official images",
};

/** The two allow-lists, one entry per row like Connections. Stored as one setting each (space separated); the server validates every entry. */
function AllowLists() {
  const [rows, setRows] = useState<SettingRow[]>([]);
  const load = () => api<{ settings: SettingRow[] }>("/admin/settings").then((d) => setRows(d.settings));
  useEffect(() => { load(); }, []);
  const get = (k: string) => rows.find((r) => r.key === k);
  const notes: Record<string, string> = (() => { try { return JSON.parse(get("dsari.allow_notes")?.value || "{}"); } catch { return {}; } })();
  const saveNotes = async (n: Record<string, string>) => {
    if (Object.keys(n).length) await api("/admin/settings/dsari.allow_notes", "PUT", { value: JSON.stringify(n) });
    else await api("/admin/settings/dsari.allow_notes", "DELETE");
  };
  const lists: { key: string; title: string; intro: string; example: string; fixed?: [string, string][] }[] = [
    { key: "dsari.registries", title: "Internet package registries builds may reach",
      intro: "Where a sandbox's build may download packages from, through the execution VM's proxy. HTTPS only. Everything not listed is refused, and each run keeps a record of what it asked for and what was refused. Enter one host name per row; *.example.com allows subdomains.",
      example: "e.g. pypi.org", fixed: [["The GitLab host (from the GitLab settings)", "Always allowed: the GitLab package registry is where builds look first."]] },
    { key: "dsari.base_images", title: "Base images builds may start from",
      intro: "Images a Dockerfile may start from (FROM, COPY --from) or run as a prebuilt app. The executor pulls only these, then builds without pulling. Enter one full registry path per row: docker.io/library/* means all Docker official images, registry.example.com/group/* a whole group, docker.io/bitnami/kafka a single image. Private registries need credentials, which builds do not get yet.",
      example: "e.g. registry.example.com/group/*" },
  ];
  return (
    <div className="card">
      <h3>Allow-lists</h3>
      {lists.map((l) => get(l.key) && <AllowList key={l.key} title={l.title} intro={l.intro} example={l.example} fixed={l.fixed} row={get(l.key)!} notes={notes} saveNotes={saveNotes} reload={load} />)}
    </div>
  );
}

function AllowList({ row, title, intro, example, fixed = [], notes, saveNotes, reload }: { row: SettingRow; title: string; intro: string; example: string; fixed?: [string, string][]; notes: Record<string, string>; saveNotes: (n: Record<string, string>) => Promise<void>; reload: () => void }) {
  const [entry, setEntry] = useState("");
  const [what, setWhat] = useState("");
  const [err, setErr] = useState("");
  const items = (row.source === "default" ? row.default : row.value).split(/[\s,]+/).filter(Boolean);
  const save = async (next: string[], note?: Record<string, string>) => {
    setErr("");
    try {
      if (next.length) await api(`/admin/settings/${row.key}`, "PUT", { value: next.join(" ") });
      else await api(`/admin/settings/${row.key}`, "DELETE");  // an empty list goes back to the default
      const kept = Object.fromEntries(Object.entries(notes).filter(([h]) => next.includes(h) || !items.includes(h)));  // a removed entry's description goes with it
      const merged = { ...kept, ...note };
      if (JSON.stringify(merged) !== JSON.stringify(notes)) await saveNotes(merged);
      setEntry(""); setWhat(""); reload();
    } catch (x) { setErr((x as Error).message); }
  };
  return (
    <div style={{ marginTop: 14 }}>
      <h4 style={{ margin: "0 0 4px" }}>{title}</h4>
      <p className="muted small">{intro}</p>
      <table>
        <thead><tr><th>Entry</th><th>What it is</th><th /></tr></thead>
        <tbody>
          {fixed.map(([a, b]) => <tr key={a} className="dim"><td>{a}</td><td className="small">{b}</td><td className="small muted">built in</td></tr>)}
          {items.map((h) => (
            <tr key={h}><td><code>{h}</code></td><td className="small">{notes[h] ?? KNOWN[h] ?? ""}{row.source === "default" ? <span className="muted"> (default)</span> : null}</td>
              <td><button onClick={() => save(items.filter((x) => x !== h))}>Remove</button></td></tr>
          ))}
          {items.length === 0 && fixed.length === 0 && <tr><td colSpan={3} className="muted small">Nothing allowed.</td></tr>}
        </tbody>
      </table>
      <form className="row" onSubmit={(e) => { e.preventDefault(); const e1 = entry.trim().split(/[\s,]+/).filter(Boolean); if (e1.length) save([...new Set([...items, ...e1])], what.trim() && e1.length === 1 ? { [e1[0].toLowerCase()]: what.trim() } : undefined); }}>
        <input placeholder={example} value={entry} onChange={(e) => setEntry(e.target.value)} />
        <input className="grow" placeholder="What it is (optional), e.g. Gradle plugin files" maxLength={200} value={what} onChange={(e) => setWhat(e.target.value)} />
        <button className="primary">Add</button>
      </form>
      {err && <p className="error">{err}</p>}
    </div>
  );
}
