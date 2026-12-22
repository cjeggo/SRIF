import { ProductFindings } from "./FindingViews";
import { useEffect, useState } from "react";
import Pager, { PAGE_SIZE } from "./Pager";
import ProductApp from "./ProductApp";
import { api, Application, Assessment, AssessmentKind, Me } from "./api";

const money = (n?: number) => (n === undefined ? "" : n === 0 ? "—" : n < 0.01 ? "<$0.01" : `$${n.toFixed(2)}`);
type Profile = { budget_usd: number; max_minutes: number; description: string };


/** One kind of code scan per tab (Testing). A Targeted Intelligent SAST run has no launch form here: it is started from a finding. */
export default function Assessments({ me, fixedKind }: { me: Me; fixedKind: string }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [profiles, setProfiles] = useState<Record<string, Profile>>({});
  const [rows, setRows] = useState<Assessment[]>([]);
  const [open, setOpen] = useState<Assessment | null>(null);
  const [f, setF] = useState({ kind: fixedKind, app: "", target: "", profile: "standard", justification: "" });
  const [kinds, setKinds] = useState<Record<string, AssessmentKind>>({});
  const [repos, setRepos] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const [prod, setProd] = useState("");
  const [pg, setPg] = useState(0);

  const load = () => api<Assessment[]>("/assessments").then((r) => setRows(r.filter((a) => a.kind === fixedKind)));
  useEffect(() => { api<Application[]>("/applications").then(setApps); api<Record<string, Profile>>("/assessment-profiles").then(setProfiles); api<Record<string, AssessmentKind>>("/assessment-kinds").then((k) => { setKinds(k); }); load(); }, []);
  useEffect(() => { if (f.app) api<string[]>(`/applications/${f.app}/scan-repositories`).then(setRepos); else setRepos([]); }, [f.app]);

  const active = rows.some((r) => r.status === "queued" || r.status === "running");
  useEffect(() => {
    if (!active && !open) return;
    const t = setInterval(() => { load(); if (open) api<Assessment>(`/assessments/${open.id}`).then(setOpen); }, 3000);
    return () => clearInterval(t);
  }, [active, open?.id]);

  const app = apps.find((a) => String(a.id) === f.app);
  const kind = kinds[f.kind];
  const isRepo = kind?.target === "repository";
  const env = isRepo ? undefined : app?.environments.find((e) => e.target === f.target);

  const launch = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    if (!f.app) { setErr("Select an application first."); return; }
    try {
      const a = await api<Assessment>(`/applications/${f.app}/assessments`, "POST", { kind: f.kind, target: f.target, profile: f.profile, justification: f.justification });
      setF({ ...f, justification: "" }); await load(); setOpen(await api<Assessment>(`/assessments/${a.id}`));
    } catch (x) { setErr((x as Error).message); }
  };
  const cancel = async (id: number) => { try { await api(`/assessments/${id}/cancel`, "POST"); load(); } catch (x) { setErr((x as Error).message); } };

  return (
    <>
      <p className="muted small">{fixedKind === "code-review" ? "Targeted Intelligent SAST is Intelligent SAST aimed at ONE finding already on the list: it reads the code around it and says whether the weakness looks reachable. It never searches for new problems (that is Intelligent SAST) and it is started from the finding, not from here; the runs, logs and evidence are listed here. Source only: an opinion, not a test of a running system."
        : `${kind?.description ?? ""} Jobs are queued by the API and run by a separate worker; scans are read-only.`}</p>
      {me.can_cve && fixedKind !== "code-review" && (
        <form className="card grid" onSubmit={launch}>
          <label>Product, then application
            <span className="row"><ProductApp apps={apps} product={prod} appId={f.app} onChange={(p, a) => { setProd(p); setF({ ...f, app: a, target: "" }); }} /></span>
          </label>
          <label>{isRepo ? "Repository" : "Approved target"}
            <select value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} required>
              <option value="">Select…</option>
              {isRepo
                ? repos.map((r) => <option key={r} value={r}>{r}</option>)
                : app?.environments.filter((e) => e.target).map((e) => <option key={e.target} value={e.target}>{e.type}: {e.target}</option>)}
            </select>
          </label>
          {!isRepo && (
            <label>Scan mode
              <select value={f.profile} onChange={(e) => setF({ ...f, profile: e.target.value })}>
                {Object.entries(profiles).map(([k, p]) => <option key={k} value={k}>{k} (budget ${p.budget_usd}, {p.max_minutes} min)</option>)}
              </select>
            </label>
          )}
          {env?.type === "prod" && (
            <label className="wide">Justification for production testing (CISO/CTO authorisation required)
              <input value={f.justification} onChange={(e) => setF({ ...f, justification: e.target.value })} required />
            </label>
          )}
          {!isRepo && app && app.environments.every((e) => !e.target) && <p className="muted small wide">This application has no environment targets. Add a URL to an environment on the Applications page; only listed targets can be tested.</p>}
          <div className="wide"><button className="primary">Launch scan</button></div>
        </form>
      )}
      {err && <p className="error">{err}</p>}
      <table>
        <thead><tr><th>#</th><th>Application / target</th><th>Status</th><th>Cost</th><th>Started by</th><th>When</th><th /></tr></thead>
        <tbody>
          {rows.slice(pg * PAGE_SIZE, (pg + 1) * PAGE_SIZE).map((a) => (
            <tr key={a.id} className="click" onClick={() => api<Assessment>(`/assessments/${a.id}`).then(setOpen)}>
              <td title={`run id ${a.id}`}>{a.n ?? a.id}</td>
              <td><b>{a.application}</b><br /><span className="muted small">{a.environment}: {a.target}</span></td>
              
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}{a.cancel_requested && a.status === "running" ? " (cancelling)" : ""}</span>{a.status === "running" && a.stage && <><br /><span className="muted small">{a.stage.replace("_", " ")}</span></>}{a.runner === "stub" && <span className="pill stale"> stub</span>}</td>
              <td className="small">{money(a.cost?.total)}</td>
              <td>{a.initiator}</td><td className="small">{new Date(a.created_at).toLocaleString()}</td>
              <td>{me.can_cve && (a.status === "queued" || a.status === "running") && <button onClick={(e) => { e.stopPropagation(); cancel(a.id); }}>Cancel</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Pager total={rows.length} page={pg} onPage={setPg} />
      {rows.length === 0 && <p className="muted">None yet.</p>}
      {open && (
        <div className="card">
          <div className="row"><h3>Scan #{open.n ?? open.id} <span className="muted small">run id {open.id}</span></h3><button onClick={() => setOpen(null)}>Close</button></div>
          {open.cost && <p className="small">Cost <b>{money(open.cost.total)}</b> <span className="muted">(scan {money(open.cost.scan)}, SRIF's own model calls {money(open.cost.srif)})</span></p>}
          {open.justification && <p className="small">Justification: {open.justification}</p>}
          {open.kind === "code-review" && <p className="small muted">{open.finding ?? ""} Source only: the application was never built or run. The finding card shows the conclusion; the brief, log and evidence stay here.</p>}
          {open.kind === "sandbox-dast" && <p className="small muted">The application was built and run in a disposable sandbox with the supporting repositories set on it, and attacked black box. What the test proved is listed below as issues. Where the attacked service belongs to one application they are also findings of that application (source Application test, the sandbox rung); the rest wait for a person to link them. The log and evidence stay here.</p>}
          {open.kind === "ai-sast" && <p className="small muted">Source only: the application was never built or run. What it reported is in Findings (source Intelligent SAST); the log and the test tool's own reports stay here.</p>}
          {(open.kind === "code-review" || open.kind === "ai-sast" || open.kind === "sandbox-dast") && typeof open.config?.scope === "string" && (
            <div className="small"><b>Scope of this result</b><pre style={{ whiteSpace: "pre-wrap", margin: "4px 0 10px" }}>{open.config.scope}</pre></div>
          )}
          <pre className="log">{open.log || "No output yet."}</pre>
          {open.kind === "sandbox-dast" && open.status === "completed" && <ProductFindings apps={apps} me={me} assessmentId={open.id} />}
          {(open.kind === "code-review" || open.kind === "ai-sast" || open.kind === "sandbox-dast") && <Evidence id={open.id} status={open.status} />}
          <details><summary className="small muted">Authorised configuration (immutable snapshot)</summary><pre className="log">{JSON.stringify(open.config, null, 2)}</pre></details>
        </div>
      )}
    </>
  );
}


type Ev = { id: number; name: string; size: number; sha256: string };

/** Evidence SRIF kept for a run. Click a file to read it. */
export function Evidence({ id, status }: { id: number; status: string }) {
  const [list, setList] = useState<Ev[]>([]);
  const [shown, setShown] = useState<{ name: string; content: string } | null>(null);
  useEffect(() => { api<Ev[]>(`/assessments/${id}/evidence`).then(setList); setShown(null); }, [id, status]);
  if (!list.length) return null;
  return (
    <div>
      <h4>Evidence</h4>
      <table className="kv"><tbody>
        {list.map((e) => (
          <tr key={e.id} className="click" onClick={() => api<{ name: string; content: string }>(`/assessments/${id}/evidence/${e.id}`).then(setShown)}>
            <td>{e.name}</td><td className="small muted">{(e.size / 1024).toFixed(1)} KB, sha256 {e.sha256.slice(0, 12)}</td>
          </tr>
        ))}
      </tbody></table>
      {shown && <><p className="small"><b>{shown.name}</b></p><pre className="log">{shown.content}</pre></>}
    </div>
  );
}
