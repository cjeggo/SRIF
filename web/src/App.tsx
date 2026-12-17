import { useEffect, useState } from "react";
import { api, Application, Impact, Me, Observation, Outcome, SyncSummary } from "./api";
import Admin from "./Admin";
import Testing from "./Testing";
import Findings from "./Findings";
import Graph from "./Graph";
import { AppDashboard, Portfolio } from "./Dashboard";
import ProductApp, { productsOf, sameProduct } from "./ProductApp";
import Risks from "./Risks";

type Page = "dashboard" | "applications" | "inventory" | "cve" | "findings" | "risks" | "graph" | "testing" | "admin" | "profile";

const OUTCOME_LABEL: Record<Outcome, string> = {
  confirmed_affected: "Confirmed affected",
  potentially_affected: "Potentially affected",
  unknown: "Unknown / insufficient evidence",
  confirmed_not_affected: "Confirmed not affected",
};

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [page, setPage] = useState<Page>("dashboard");
  const [riskId, setRiskId] = useState<number | null>(null);
  const [dashApp, setDashApp] = useState<number | null>(null);

  useEffect(() => {
    api<Me>("/me").then(setMe).catch(() => setMe(null));
  }, []);

  if (me === undefined) return null;
  if (me === null) return <Login onLogin={setMe} />;

  const tabs: [Page, string][] = [
    ["dashboard", "Dashboard"], ["applications", "Applications"], ["graph", "Relationships"], ["inventory", "Inventory"], ["cve", "CVE impact"],
    ["findings", "Findings"], ["risks", "Risk register"], ["testing", "Testing"],
  ];
  const go = (p: Page) => { setRiskId(null); setDashApp(null); setPage(p); };
  const openRisk = (id: number) => { setRiskId(id); setPage("risks"); };
  const openApp = (id: number) => { setDashApp(id); setPage("dashboard"); };
  return (
    <>
      <header>
        <strong>SRIF</strong>
        <nav>
          {tabs.map(([p, label], i) => (
            <button key={p} className={`${page === p ? "active" : ""} ${i === 1 || i === 5 || i === 7 ? "grp" : ""}`} onClick={() => go(p)}>{label}</button>
          ))}
        </nav>
        <span className="who">
          <button className={page === "profile" ? "active" : ""} title="Your profile and password" onClick={() => go("profile")}>{me.username} ({me.role})</button>
          {me.is_admin && <button className={`cog ${page === "admin" ? "active" : ""}`} title="Admin: users, settings, registries and audit" aria-label="Admin settings" onClick={() => go("admin")}>⚙</button>}
          <button onClick={() => api("/logout", "POST").then(() => setMe(null))}>Sign out</button>
        </span>
      </header>
      <main className={page === "graph" || page === "findings" ? "wide" : undefined}>
        {page === "dashboard" && (dashApp === null
          ? <Portfolio onOpenRisk={openRisk} onOpenApp={openApp} />
          : <AppDashboard id={dashApp} onBack={() => setDashApp(null)} onOpenRisk={openRisk} onOpenApp={openApp} />)}
        {page === "risks" && <Risks me={me} openId={riskId} />}
        {page === "findings" && <Findings me={me} onOpenRisk={(id) => { setRiskId(id); setPage("risks"); }} />}
        {page === "graph" && <Graph />}
        {page === "cve" && <CveImpact me={me} />}
        {page === "applications" && <Applications me={me} onOpenApp={openApp} />}
        {page === "inventory" && <Inventory />}
        {page === "testing" && <Testing me={me} />}
        {page === "admin" && me.is_admin && <Admin meName={me.username} />}
        {page === "profile" && <Profile me={me} />}
      </main>
    </>
  );
}

const BUILD: Record<string, string> = { "": "not tried", building: "trying now", buildable: "works", close: "close: built and started but its checks did not pass", failed: "could not be built", given_up: "given up" };

function Profile({ me }: { me: Me }) {
  const can = [me.can_write && "edit applications, controls and risks", me.can_cve && "run CVE impact analysis, scans and assessments", me.can_decide && "accept risks", me.is_admin && "manage users and settings"].filter(Boolean);
  return (
    <>
      <h2>Your profile</h2>
      <div className="card">
        <p><b>{me.username}</b> <span className="muted">· role {me.role}</span></p>
        <p className="small">{can.length ? `This role can ${can.join(", ")}.` : "This role is read-only."}</p>
      </div>
      <h3>Change password</h3>
      <ChangePassword />
    </>
  );
}

function ChangePassword() {
  const [f, setF] = useState({ current: "", new: "" });
  const [msg, setMsg] = useState("");
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try { await api("/me/password", "POST", f); setF({ current: "", new: "" }); setMsg("Password changed."); } catch (x) { setMsg((x as Error).message); }
  };
  return (
    <form className="card row wrap" onSubmit={submit}>
      <label>Current password<input type="password" autoComplete="current-password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} required /></label>
      <label>New password (10+ characters)<input type="password" autoComplete="new-password" value={f.new} onChange={(e) => setF({ ...f, new: e.target.value })} required /></label>
      <button className="primary">Change password</button>
      <span className="small">{msg}</span>
    </form>
  );
}

function Login({ onLogin }: { onLogin: (m: Me) => void }) {
  const [username, setUsername] = useState("security");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api("/login", "POST", { username, password });
      onLogin(await api<Me>("/me"));
    } catch (x) {
      setErr((x as Error).message);
    }
  };
  return (
    <form className="login card" onSubmit={submit}>
      <h1>SRIF</h1>
      <p className="muted">Security Risk &amp; Investment Framework (prototype)</p>
      <label>Username<input value={username} onChange={(e) => setUsername(e.target.value)} /></label>
      <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus /></label>
      {err && <p className="error">{err}</p>}
      <button className="primary">Sign in</button>
      <p className="muted small">Demo users: admin, security, cto_ciso, product_owner, eng_manager</p>
    </form>
  );
}

function CveImpact({ me }: { me: Me }) {
  const [cve, setCve] = useState("CVE-2021-44228");
  const [data, setData] = useState<Impact | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  if (!me.can_cve) return <p className="card">Your role cannot run CVE impact analysis.</p>;

  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try { setData(await api<Impact>(`/cve/${encodeURIComponent(cve)}/impact`, "POST")); }
    catch (x) { setErr((x as Error).message); setData(null); }
    setBusy(false);
  };

  return (
    <>
      <form className="row" onSubmit={run}>
        <input value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-YYYY-NNNN" />
        <button className="primary" disabled={busy}>{busy ? "Looking up…" : "Assess impact"}</button>
      </form>
      {err && <p className="error">{err}</p>}
      {data && (
        <>
          <div className="card">
            <h2>{data.advisory.id} <span className="muted small">via {data.advisory.source}</span></h2>
            <p>{data.advisory.summary}</p>
            <p className="muted small">
              Affects: {[...new Set(data.advisory.affected.map((a) => `${a.name} (${a.ecosystem})`))].join(", ") || "no package-level data"}
            </p>
          </div>
          <div className="tiles">
            {(Object.keys(OUTCOME_LABEL) as Outcome[]).map((k) => (
              <div key={k} className={`tile ${k}`}><b>{data.counts[k]}</b>{OUTCOME_LABEL[k]}</div>
            ))}
          </div>
          <table>
            <thead><tr><th>Application</th><th>Outcome</th><th>Owners</th><th>Env</th><th>Evidence</th></tr></thead>
            <tbody>
              {data.results.map((r) => (
                <tr key={r.application_id}>
                  <td><b>{r.application}</b><br /><span className="muted small">{r.criticality}</span></td>
                  <td><span className={`pill ${r.outcome}`}>{OUTCOME_LABEL[r.outcome]}</span><br /><span className="muted small">{r.reason}</span></td>
                  <td>{r.business_owner}<br /><span className="muted small">{r.engineering_owner}</span></td>
                  <td>{r.environments.join(", ")}</td>
                  <td className="small">
                    {r.evidence.length === 0 && <span className="muted">none</span>}
                    {r.evidence.map((e, i) => (
                      <div key={i}>
                        {e.name} <b>{e.version}</b> in {e.repository}/{e.manifest_path}
                        <span className="muted"> · {e.source}{e.commit_sha ? ` @${e.commit_sha.slice(0, 8)}` : ""} · {new Date(e.collected_at).toLocaleDateString()}{e.stale ? " · STALE" : ""}</span>
                      </div>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted small">Evaluated {new Date(data.evaluated_at).toLocaleString()} · rule {data.results[0]?.rule_version}. Missing or stale evidence is reported as unknown, never as unaffected.</p>
        </>
      )}
    </>
  );
}

const blank = { name: "", description: "", business_owner: "", engineering_owner: "", cost_centre: "", criticality: "medium", testing_policy: "", jira_project: "", product: "", exposure: "unknown", data_sensitivity: "unknown", pci_scope: false, environments: [], repositories: [], supporting_repos: [] } as Omit<Application, "id">;

function Applications({ me, onOpenApp }: { me: Me; onOpenApp: (id: number) => void }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [editing, setEditing] = useState<(Omit<Application, "id"> & { id?: number }) | null>(null);
  const [err, setErr] = useState("");
  const [newProduct, setNewProduct] = useState(false);  // the Product field is typing a name that is not in the list yet
  useEffect(() => setNewProduct(false), [editing === null, editing?.id]);
  const [sup, setSup] = useState("");  // supporting repositories as typed: one per line, "group/repo | what is in it"
  useEffect(() => setSup((editing?.supporting_repos ?? []).map((s) => (s.note ? `${s.path} | ${s.note}` : s.path)).join("\n")), [editing === null, editing?.id]);
  const [syncMsg, setSyncMsg] = useState<Record<number, string>>({});
  const [decom, setDecom] = useState<{ a: Application; reason: string } | null>(null);  // decommissioning: asks why first
  const load = () => api<Application[]>("/applications").then(setApps);
  const build = async (a: Application, action: string) => {
    try { await api(`/applications/${a.id}/build-cycle`, "POST", { action }); setErr(""); load(); }
    catch (x) { setErr((x as Error).message); }
  };
  const decommission = async () => {
    try { await api(`/applications/${decom!.a.id}/decommission`, "POST", { reason: decom!.reason }); setDecom(null); setErr(""); load(); }
    catch (x) { setErr((x as Error).message); }
  };
  useEffect(() => { load(); }, []);

  const sync = async (a: Application) => {
    setSyncMsg((m) => ({ ...m, [a.id]: "Syncing…" }));
    try {
      const s = await api<SyncSummary>(`/applications/${a.id}/sync/gitlab`, "POST");
      const st = s.steps, i = st.inventory, g = st.gitlab_findings, r = st.refresh;
      const part = (label: string, x: Record<string, any>, ok: string) => x.ok ? `${label}: ${ok}` : `${label} FAILED (${x.error})`;
      setSyncMsg((m) => ({ ...m, [a.id]: [
        part("Inventory", i, `${i.projects} repos, ${i.observations} components${i.unresolved_versions ? `, ${i.unresolved_versions} unresolved versions` : ""}${i.errors?.length ? `, ${i.errors.length} errors` : ""}`),
        part("GitLab findings", g, `${g.fetched} fetched, ${g.created} new, ${g.updated} updated`),
        part("OSV refresh", r, `${r.components_checked} components checked`),
      ].join(" · ") }));
    } catch (x) { setSyncMsg((m) => ({ ...m, [a.id]: (x as Error).message })); }
  };

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    const body = { ...editing, supporting_repos: sup.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const [p, ...n] = l.split("|"); return { path: p.trim(), note: n.join("|").trim() }; }) };
    try {
      if (editing!.id) await api(`/applications/${editing!.id}`, "PUT", body);
      else await api("/applications", "POST", body);
      setEditing(null); setErr(""); load();
    } catch (x) { setErr((x as Error).message); }
  };
  const set = (k: string, v: string) => setEditing({ ...editing!, [k]: v });

  return (
    <>
      <div className="row">
        <h2>Applications</h2>
        {me.can_write && <button className="primary" onClick={() => setEditing({ ...blank })}>New application</button>}
      </div>
      {decom && (
        <div className="card">
          <h3>Decommission {decom.a.name}?</h3>
          <p className="small">It drops out of every list and view, and syncs, scans and automatic evidence stop. Nothing is deleted: its findings, risks, decisions and evidence are kept for audit, and an admin can reinstate it (Admin &gt; Decommissioned).</p>
          <label>Why (or the ticket reference)<input autoFocus value={decom.reason} onChange={(e) => setDecom({ ...decom, reason: e.target.value })} /></label>
          {err && <p className="error">{err}</p>}
          <div className="row"><button className="primary" disabled={decom.reason.trim().length < 5} onClick={decommission}>Decommission</button><button onClick={() => { setDecom(null); setErr(""); }}>Cancel</button></div>
        </div>
      )}
      {editing && (
        <form className="card grid" onSubmit={save}>
          <div className="wide two">
            <label>Product
              {(() => {
                const known = productsOf(apps), isNew = newProduct || (!!editing.product && !known.some((p) => sameProduct(p, editing.product)));
                return <>
                  <select value={isNew ? "__new" : editing.product} onChange={(e) => { const v = e.target.value; setNewProduct(v === "__new"); set("product", v === "__new" ? "" : v); }}>
                    <option value="">No product</option>
                    {known.map((p) => <option key={p} value={p}>{p}</option>)}
                    <option value="__new">New product…</option>
                  </select>
                  {isNew && <input autoFocus placeholder="Name of the new product (e.g. product-a)" value={editing.product} onChange={(e) => set("product", e.target.value)} />}
                </>;
              })()}
            </label>
            <label>Application<input value={editing.name} onChange={(e) => set("name", e.target.value)} required /></label>
          </div>
          <div className="wide owners">
            {([["business_owner", "Business owner"], ["engineering_owner", "Engineering owner"], ["cost_centre", "Cost centre"], ["jira_project", "Jira project key"]] as const).map(([k, l]) => (
              <label key={k}>{l}<input value={editing[k]} onChange={(e) => set(k, e.target.value)} /></label>
            ))}
          </div>
          <div className="wide grid4">
            <label>Criticality
              <select value={editing.criticality} onChange={(e) => set("criticality", e.target.value)}>
                {["low", "medium", "high", "critical"].map((c) => <option key={c}>{c}</option>)}
              </select>
            </label>
            <label>Exposure
              <select value={editing.exposure} onChange={(e) => set("exposure", e.target.value)}>
                {["unknown", "internet", "internal"].map((c) => <option key={c}>{c}</option>)}
              </select>
            </label>
            <label>Data sensitivity
              <select value={editing.data_sensitivity} onChange={(e) => set("data_sensitivity", e.target.value)}>
                {["unknown", "high", "medium", "low"].map((c) => <option key={c}>{c}</option>)}
              </select>
            </label>
            <label title="In PCI scope: the PCI remediation timeframes apply to this application's findings">In PCI scope
              <select value={editing.pci_scope ? "yes" : "no"} onChange={(e) => setEditing({ ...editing, pci_scope: e.target.value === "yes" })}><option value="no">No</option><option value="yes">Yes</option></select>
            </label>
          </div>
          <label className="wide">Description<input value={editing.description} onChange={(e) => set("description", e.target.value)} /></label>
          <label className="wide">Testing policy<input value={editing.testing_policy} onChange={(e) => set("testing_policy", e.target.value)} /></label>
          <label className="wide">GitLab repositories (comma separated)
            <input value={editing.repositories.join(", ")} onChange={(e) => setEditing({ ...editing, repositories: e.target.value.split(",").map((s) => s.trim()) })} />
          </label>
          <label className="wide">Supporting repositories (database scripts and the like), one per line: group/repo | what is in it
            <textarea rows={3} value={sup} onChange={(e) => setSup(e.target.value)} placeholder="my-org/product-b/migration-tools | sql/product-b/prd = schema, sql/product-b/dev = test data" />
            <span className="muted small">Given to the Sandbox DAST build as context. They are never scanned and never produce findings.</span>
          </label>
          <label className="wide">Environments (type=url, comma separated; type is dev/test/prod)
            <input value={editing.environments.map((x) => `${x.type}=${x.target}`).join(", ")}
              onChange={(e) => setEditing({ ...editing, environments: e.target.value.split(",").map((s) => s.trim()).filter(Boolean).map((s) => { const [type, ...t] = s.split("="); return { type: type.trim(), target: t.join("=").trim() }; }) })} />
          </label>
          {err && <p className="error wide">{err}</p>}
          <div className="wide row"><button className="primary">Save</button><button type="button" onClick={() => setEditing(null)}>Cancel</button></div>
        </form>
      )}
      <table>
        <thead><tr><th>Product</th><th>Application</th><th>Criticality</th><th>Business owner</th><th>Engineering owner</th><th>Cost centre</th><th>Environments</th><th>Repos</th><th /></tr></thead>
        <tbody>
          {apps.map((a) => (
            <tr key={a.id}>
              <td>{a.product}</td><td><button className="link" title="Open this application's dashboard" onClick={() => onOpenApp(a.id)}>{a.name}</button></td><td><span className={`pill crit-${a.criticality}`}>{a.criticality}</span></td>
              <td>{a.business_owner}</td><td>{a.engineering_owner}</td><td>{a.cost_centre}</td>
              <td>{a.environments.map((e) => e.type).join(", ")}</td>
              <td className="small">{a.repositories.join(", ")}</td>
              <td>
                {me.can_write && <button onClick={() => setEditing(a)}>Edit</button>}{" "}
                {me.can_write && a.repositories.length > 0 && <button title="Reads the repositories, imports GitLab's own vulnerabilities, then matches components against OSV and KEV" onClick={() => sync(a)}>Sync from GitLab</button>}
                {me.can_decide && <>{" "}<button title="Soft delete: hidden everywhere, everything kept for audit" onClick={() => { setErr(""); setDecom({ a, reason: "" }); }}>Decommission</button></>}
                {syncMsg[a.id] && <div className="muted small">{syncMsg[a.id]}</div>}
                {a.repositories.length > 0 && <div className="small muted">Sandbox build: {BUILD[a.build?.state ?? ""]}{a.build?.note ? ` (${a.build.note})` : ""}{" "}
                  {me.can_cve && ["", "failed", "given_up"].includes(a.build?.state ?? "") && <button onClick={() => build(a, "start")}>{a.build?.state ? "Try again" : "Try to build"}</button>}
                  {me.can_cve && a.build?.state === "close" && <><button title="Another cycle of up to 10 attempts" onClick={() => build(a, "continue")}>Continue</button>{" "}<button title="Stop trying; automatic evidence will not use the sandbox for this application" onClick={() => build(a, "give_up")}>Give up</button></>}
                </div>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Inventory() {
  const [q, setQ] = useState("");
  const [product, setProduct] = useState("");
  const [appId, setAppId] = useState("");
  const [apps, setApps] = useState<Application[]>([]);
  const [kind, setKind] = useState("");
  const [rows, setRows] = useState<Observation[]>([]);
  useEffect(() => { api<Application[]>("/applications").then(setApps); }, []);
  useEffect(() => { api<Observation[]>(`/inventory?${new URLSearchParams({ q, ...(kind && { ecosystem: kind }), ...(product && { product }), ...(appId && { application_id: appId }) })}`).then(setRows); }, [q, kind, product, appId]);
  return (
    <>
      <div className="row"><h2>Technology inventory</h2><ProductApp apps={apps} product={product} appId={appId} onChange={(p, a) => { setProduct(p); setAppId(a); }} /><select value={kind} onChange={(e) => setKind(e.target.value)}>
        <option value="">Type: all</option><option value="packages">Libraries and packages</option><option value="runtimes">Runtimes and base images</option>
      </select><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search component, e.g. log4j or java" /></div>
      <p className="muted small">Runtimes (Java, Node.js…) and base images are what the repository declares in its build files and Dockerfiles. That is evidence of what the code targets, not proof of what is running in production.</p>
      <table>
        <thead><tr><th>Component</th><th>Version</th><th>Ecosystem</th><th>Application</th><th>Source</th><th>Collected</th></tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td>{r.name}</td><td><b>{r.version}</b> {r.lifecycle === "end_of_life" && <span className="pill lvl-Critical" title="No free security updates any more">end of life</span>}</td><td>{r.ecosystem}</td>
              <td>{r.application}<br /><span className="muted small">{r.repository}/{r.manifest_path}</span></td>
              <td>{({ gitlab: "GitLab manifests", "gitlab-deps": "GitLab dependency list" } as Record<string, string>)[r.source] ?? r.source}</td>
              <td>{new Date(r.collected_at).toLocaleDateString()} {r.stale && <span className="pill stale">stale</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
