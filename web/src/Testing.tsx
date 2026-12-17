import { useEffect, useState } from "react";
import Assessments, { Evidence } from "./Assessments";
import Pager, { PAGE_SIZE } from "./Pager";
import { StandIns } from "./RunBlock";
import { api, Application, Assessment, Me } from "./api";
import { productsOf, sameProduct } from "./ProductApp";

const ACTIVE = ["queued", "running"];

type Section = "ai-sast" | "sast" | "repo-scan" | "code-review" | "pentest" | "sandbox-dast";
const SECTIONS: [Section, string][] = [["sast", "Static analysis (Semgrep)"], ["repo-scan", "Secrets and config (Trivy)"], ["ai-sast", "Intelligent SAST"], ["code-review", "Targeted Intelligent SAST"], ["pentest", "External DAST"], ["sandbox-dast", "Sandbox DAST"]];

/** Testing: everything you RUN. What the results say is read under Findings. Building and attacking a whole application (Build check, Full application test) is parked
 *  (decision 2026-12-14; the backend and the dsari.build_tests switch remain), so it has no tab. */
export default function Testing({ me }: { me: Me }) {
  const [section, setSection] = useState<Section>("sast");
  return (
    <>
      <h2>Testing</h2>
      <p className="muted small">What you run. <b>Intelligent SAST</b> reads a whole repository and adds the new weaknesses it finds as findings. <b>Targeted Intelligent SAST</b> is the same reading aimed at one finding already on the list: it finds nothing new, and it is started from that finding. <b>External DAST</b> is a pentest of a deployed system. What the results say is under Findings: Exploitability and Pentest issues. Building and attacking a whole application in a sandbox is parked until applications carry a plan (docs/srif-plan-guide.md).</p>
      <nav className="sub">
        {SECTIONS.map(([s, label]) => <button key={s} className={section === s ? "active" : ""} onClick={() => setSection(s)}>{label}</button>)}
      </nav>
      {section !== "pentest" && <Assessments key={section} me={me} fixedKind={section} />}
      {section === "pentest" && <Pentest me={me} />}
    </>
  );
}

/** Penetration test of a product's running system (Decision 36). It belongs to a product, not an application: a live URL is part of a wider product.
 *  External DAST: Strix attacks the deployed system black box; results are reconciled with findings and unmatched issues become product findings. */
function Pentest({ me }: { me: Me }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [profiles, setProfiles] = useState<Record<string, { budget_usd: number; max_minutes: number }>>({});
  const [rows, setRows] = useState<Assessment[]>([]);
  const [open, setOpen] = useState<Assessment | null>(null);
  const [f, setF] = useState({ product: "", target: "", profile: "standard", justification: "", authorised: false });
  const [err, setErr] = useState("");
  const [pg, setPg] = useState(0);
  const load = () => api<Assessment[]>("/assessments?kind=strix").then(setRows);
  useEffect(() => { api<Application[]>("/applications").then(setApps); api<typeof profiles>("/assessment-profiles").then(setProfiles); load(); }, []);
  const busy = rows.some((r) => ACTIVE.includes(r.status));
  useEffect(() => {
    if (!busy && !open) return;
    const t = setInterval(() => { load(); if (open) api<Assessment>(`/assessments/${open.id}`).then(setOpen); }, 3000);
    return () => clearInterval(t);
  }, [busy, open?.id]);
  const urls = [...new Set(apps.filter((a) => f.product && sameProduct(a.product, f.product)).flatMap((a) => a.environments.filter((e) => e.target).map((e) => e.target)))];
  const launch = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    try { const a = await api<Assessment>("/pentests", "POST", f); setF({ ...f, justification: "", authorised: false }); await load(); setOpen(await api<Assessment>(`/assessments/${a.id}`)); }
    catch (x) { setErr((x as Error).message); }
  };
  const cancel = async (id: number) => { try { await api(`/assessments/${id}/cancel`, "POST"); load(); } catch (x) { setErr((x as Error).message); } };
  return (
    <>
      <p className="small">A penetration test of a product's running system. Results belong to the <b>product</b> first: what the test says about an existing finding goes on that finding (Tested column), and anything new is listed below and linked to the application it belongs to. The target must be reachable from the internet over HTTPS: a system behind the VPN or on an internal address is refused before anything runs.
        A target that is not a non-production environment listed on one of the product's applications is treated as production: it needs CISO/CTO authorisation and a justification.</p>
      {me.can_cve && (
        <form className="card grid" onSubmit={launch}>
          <label>Product
            <select value={f.product} onChange={(e) => setF({ ...f, product: e.target.value })} required>
              <option value="">Select…</option>{productsOf(apps).map((p) => <option key={p}>{p}</option>)}
            </select>
          </label>
          <label>Target URL
            <input list="pentest-urls" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} placeholder="https://…" required />
            <datalist id="pentest-urls">{urls.map((u) => <option key={u} value={u} />)}</datalist>
          </label>
          <label>Scan mode
            <select value={f.profile} onChange={(e) => setF({ ...f, profile: e.target.value })}>
              {Object.entries(profiles).map(([k, p]) => <option key={k} value={k}>{k} (budget ${p.budget_usd}, {p.max_minutes} min)</option>)}
            </select>
          </label>
          <label>Justification (required unless the target is a listed non-production environment)
            <input value={f.justification} onChange={(e) => setF({ ...f, justification: e.target.value })} />
          </label>
          <label className="wide inline"><input type="checkbox" checked={f.authorised} onChange={(e) => setF({ ...f, authorised: e.target.checked })} required /> I am authorised to test this host</label>
          <div className="wide"><button className="primary">Launch pentest</button></div>
        </form>
      )}
      {err && <p className="error">{err}</p>}
      <table>
        <thead><tr><th>#</th><th>Product / target</th><th>Scan mode</th><th>Status</th><th>Started by</th><th>When</th><th /></tr></thead>
        <tbody>
          {rows.slice(pg * PAGE_SIZE, (pg + 1) * PAGE_SIZE).map((a) => (
            <tr key={a.id} className="click" onClick={() => api<Assessment>(`/assessments/${a.id}`).then(setOpen)}>
              <td title={`run id ${a.id}`}>{a.n ?? a.id}</td><td><b>{a.product}</b><br /><span className="muted small">{a.environment}: {a.target}</span></td><td>{a.profile}</td>
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}</span></td>
              <td>{a.initiator}</td><td className="small">{new Date(a.created_at).toLocaleString()}</td>
              <td>{me.can_cve && ACTIVE.includes(a.status) && <button onClick={(e) => { e.stopPropagation(); cancel(a.id); }}>Cancel</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Pager total={rows.length} page={pg} onPage={setPg} />
      {rows.length === 0 && <p className="muted">No pentests yet.</p>}
      {open && (
        <div className="card">
          <div className="row"><h3>Pentest #{open.n ?? open.id} <span className="muted small">run id {open.id}</span></h3><button onClick={() => setOpen(null)}>Close</button></div>
          {open.justification && <p className="small">Justification: {open.justification}</p>}
          <pre className="log">{open.log || "No output yet."}</pre>
          {open.summary && <p className="small"><b>Result:</b> {open.summary}</p>}
          <RunFindings id={open.id} />
          <details><summary className="small muted">Authorised configuration (immutable snapshot)</summary><pre className="log">{JSON.stringify(open.config, null, 2)}</pre></details>
        </div>
      )}
    </>
  );
}

type RunFinding = { finding_id: number; title: string; component: string; verdict: string; confidence: string; quote: string; reasoning: string; model: string };
const VERDICT: Record<string, string> = { found: "Exploited", possible: "Possibly exploitable", not_found: "Tried, not exploited", not_tested: "Not tested" };

/** What this run said about each existing finding it was asked to try (the claims). */
function RunFindings({ id }: { id: number }) {
  const [rows, setRows] = useState<RunFinding[]>([]);
  useEffect(() => { api<RunFinding[]>(`/assessments/${id}/findings`).then(setRows).catch(() => setRows([])); }, [id]);
  if (rows.length === 0) return null;
  return (
    <>
      <h4>Existing findings this test tried</h4>
      <table><thead><tr><th>Finding</th><th>Result</th><th>Evidence</th></tr></thead><tbody>
        {rows.map((r) => (
          <tr key={r.finding_id}><td>{r.title}<br /><span className="muted small">{r.component}</span></td>
            <td><span className={`pill ${r.verdict === "found" ? "st-failed" : r.verdict === "not_found" ? "st-completed" : "stale"}`}>{VERDICT[r.verdict] ?? r.verdict}</span><br /><span className="muted small">{r.confidence}</span></td>
            <td className="small brk">{r.quote || <span className="muted">{r.reasoning}</span>}</td></tr>
        ))}
      </tbody></table>
    </>
  );
}

