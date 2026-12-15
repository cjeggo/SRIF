import { useEffect, useState } from "react";
import { Evidence } from "./Assessments";
import Pager, { PAGE_SIZE } from "./Pager";
import { StandIns } from "./RunBlock";
import { api, Application, Assessment, Finding, Me } from "./api";
import { measureWords, verdictPill, verdictWords } from "./Ladder";
import { productsOf, sameProduct } from "./ProductApp";

type Section = "build" | "apptest" | "exploitability" | "pentest" | "remediation";
const SECTIONS: [Section, string][] = [["build", "Build check"], ["apptest", "Full application test"], ["exploitability", "Exploitability Intelligence"], ["pentest", "External DAST"], ["remediation", "Remediation Intelligence"]];
const ACTIVE = ["queued", "running"];

const VISION: Record<string, { title: string; vision: string; now: string }> = {
  build: { title: "Build check", vision: "Prove that an application can be built and started from its repository, in a disposable sandbox with no way out, before anything else is tested against it.",
    now: "Parked. SRIF can build simple applications, but a real application needs the exact configuration, services and seed data its team knows, and a model could not reliably work that out (more than a dozen runs against one application)." },
  apptest: { title: "Full application test", vision: "Build the whole application (frontend, backend, identity provider, database, messaging) in the sandbox and attack it from the outside, with no live system touched.",
    now: "Parked. It returns when repositories carry a .srif/plan.json written by someone who knows the application. The developer guide (docs/srif-plan-guide.md) shows how." },
};

/** Dynamic Security Assessment & Remediation Intelligence. The build-and-attack tabs are parked (decision 2026-12-14): they say what they are for and what is live today. */
export default function Dsari({ me }: { me: Me }) {
  const [section, setSection] = useState<Section>("build");
  const v = VISION[section];  // only the parked tabs have a vision panel
  return (
    <>
      <h2>Dynamic Security Assessment &amp; Remediation Intelligence</h2>
      <p className="muted small">Evidence over assertion. What works today: <b>Code scan</b> and <b>code review of one finding</b> (SAST page), and the <b>External DAST</b> tab, plus <b>Remediation Intelligence</b> (when each fix could first be installed). Building and attacking a whole application in a sandbox is the next step and is parked until applications carry a plan.</p>
      <nav className="sub">
        {SECTIONS.map(([s, label]) => <button key={s} className={section === s ? "active" : ""} onClick={() => setSection(s)}>{label}</button>)}
      </nav>
      {v && <div className="card"><h3>{v.title}</h3><p><b>Vision.</b> {v.vision}</p><p className="muted"><b>Where it is.</b> {v.now}</p></div>}
      {section === "exploitability" && <Exploitability />}
      {section === "pentest" && <Pentest me={me} />}
      {section === "remediation" && <Remediation />}
    </>
  );
}

/** Exploitability Intelligence: what the evidence says, across findings. One row per open finding that has been tested, showing the result with the most evidence
 *  (the evidence ladder: code review, an earlier sandbox run, External DAST). The same measure as the Findings Tested column. */
function Exploitability() {
  const [rows, setRows] = useState<Finding[] | null>(null);
  const [unlinked, setUnlinked] = useState(0);
  useEffect(() => {
    api<Finding[]>("/findings?tested=any&state=open").then(setRows).catch(() => setRows([]));
    api<{ unlinked_pentest_findings?: { count: number } }>("/dashboard").then((d) => setUnlinked(d.unlinked_pentest_findings?.count ?? 0)).catch(() => undefined);
  }, []);
  const best = (rows ?? []).filter((f) => f.tested?.best);
  const count = (v: string) => best.filter((f) => f.tested!.best!.verdict === v).length;
  return (
    <div className="card"><h3>Exploitability Intelligence</h3>
      <p className="small">For each tested finding, the result that carries the most evidence, and how much. A result of "no attack path found" says what was tried; it is never "safe". Test a finding from its card (code review) or through External DAST (a pentest of the deployed system, which tries the product's open findings and reports what it did).</p>
      {rows === null ? <p className="muted small">Loading…</p> : (
        <>
          <p className="small"><b>{best.length}</b> tested findings: <b>{count("confirmed")}</b> exploit path found, <b>{count("possible")}</b> possible attack path, <b>{count("not_confirmed")}</b> no attack path found, <b>{rows.length - best.length}</b> could not conclude.
            {unlinked > 0 && <> <b>{unlinked}</b> pentest finding{unlinked === 1 ? "" : "s"} not yet linked to an application (see External DAST).</>}</p>
          {best.length === 0 ? <p className="muted small">Nothing has been tested yet.</p> : (
            <table><thead><tr><th>Finding</th><th>Application</th><th>Strongest evidence</th><th>Measure</th></tr></thead><tbody>
              {best.sort((a, b) => b.tested!.best!.rung - a.tested!.best!.rung).slice(0, 200).map((f) => {
                const b = f.tested!.best!;
                return <tr key={f.id}><td>{f.title || f.source_id}<br /><span className="muted small">{f.component}</span></td><td>{f.application}</td>
                  <td><span className={`pill ${verdictPill(b)}`}>{b.name}: {verdictWords(b)}</span></td><td className="small">{measureWords(b)}</td></tr>;
              })}
            </tbody></table>
          )}
        </>
      )}
    </div>
  );
}

type RemSummary = { rows: { channel: string; state: string; dated: boolean; n: number }[]; changes: { at: string; finding_id: number; component: string; state: string; by: string; note: string }[] };
const REM_STATE: Record<string, string> = { fix_available: "Fix available", pending_vendor: "Pending vendor", no_fix: "No fix known", "": "Not investigated yet" };

/** Remediation Intelligence, live part (Phase 4): the state of every open dependency and container finding. The baseline-versus-candidate validation (Phase 5) is parked with the application tests. */
function Remediation() {
  const [d, setD] = useState<RemSummary | null>(null);
  useEffect(() => { api<RemSummary>("/remediation/summary").then(setD); }, []);
  const chans = [...new Set(d?.rows.map((r) => r.channel || "unknown"))].sort();
  const n = (c: string, st: string, dated?: boolean) => d?.rows.filter((r) => (r.channel || "unknown") === c && r.state === st && (dated === undefined || r.dated === dated)).reduce((a, r) => a + r.n, 0) ?? 0;
  return (
    <div className="card"><h3>Remediation Intelligence</h3>
      <p>For every open dependency and container finding, SRIF establishes whether the fix has reached the place we install from (the library registry, or the Linux distribution of the image). The clock starts then and not earlier: a fix the maintainer has made that the distribution has not shipped is <b>Pending vendor</b>. Rules look up the registries and distribution trackers, a model reads advisories for what the rules cannot date (every answer is checked in code against the page it quotes), a weekly re-check watches for changes, and anyone can state the fact on the finding with evidence.</p>
      {d && (
        <table><thead><tr><th>Installed from</th><th>Fix available, dated</th><th>Fix available, date unknown</th><th>Pending vendor</th><th>No fix known</th></tr></thead>
          <tbody>{chans.map((c) => <tr key={c}><td>{c}</td><td>{n(c, "fix_available", true)}</td><td>{n(c, "fix_available", false)}</td><td>{n(c, "pending_vendor")}</td><td>{n(c, "no_fix")}</td></tr>)}</tbody></table>
      )}
      <h4>Changed by a person in the last 14 days</h4>
      {d && d.changes.length === 0 ? <p className="muted small">None.</p> : <ul className="small">{d?.changes.map((c, i) => <li key={i}>{new Date(c.at).toLocaleDateString()} · {c.component} · {REM_STATE[c.state] ?? c.state} by {c.by}: {c.note}</li>)}</ul>}
      <p className="muted small">Not built: vendor-product comparison (waits for vendor-shipped applications such as ArgoCD) and validating a fix against the vulnerable baseline (Phase 5, parked with the application tests).</p>
    </div>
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
          <label>Profile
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
        <thead><tr><th>#</th><th>Product / target</th><th>Profile</th><th>Status</th><th>Started by</th><th>When</th><th /></tr></thead>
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
      <ProductFindings apps={apps} me={me} refresh={rows.length} />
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

type ProductFinding = { id: number; product: string; title: string; endpoint: string; severity: string; state: string; application_id: number | null; application: string; linked_by: string; link_reason: string; assessment_id: number | null; first_seen: string };

/** What a test proved that matched no existing finding. SRIF links it to the application it belongs to when the evidence says so; anyone can move or remove the link. */
function ProductFindings({ apps, me, refresh }: { apps: Application[]; me: Me; refresh: number }) {
  const [rows, setRows] = useState<ProductFinding[]>([]);
  const [err, setErr] = useState("");
  const load = () => api<ProductFinding[]>("/product-findings").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, [refresh]);
  const act = async (url: string, body?: object) => { setErr(""); try { await api(url, "POST", body); load(); } catch (x) { setErr((x as Error).message); } };
  const unlinked = rows.filter((r) => !r.application_id && r.state === "open").length;
  if (rows.length === 0) return null;
  return (
    <div className="card">
      <h3>New issues found by External DAST <span className="muted small">{unlinked} not linked to an application</span></h3>
      {err && <p className="error">{err}</p>}
      <table><thead><tr><th>Issue</th><th>Severity</th><th>Application</th><th>First seen</th></tr></thead><tbody>
        {rows.map((r) => (
          <tr key={r.id}><td>{r.title}<br /><span className="muted small brk">{r.product}: {r.endpoint}</span></td><td>{r.severity || "-"}</td>
            <td>{me.can_cve ? (
              <>
                <select value={r.application_id ?? ""} onChange={(e) => e.target.value ? act(`/product-findings/${r.id}/link`, { application_id: Number(e.target.value) }) : act(`/product-findings/${r.id}/unlink`)}>
                  <option value="">Not linked</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
                {r.application_id && <><br /><span className="muted small" title={r.link_reason}>{r.linked_by === "srif" ? "linked by SRIF" : `linked by ${r.linked_by}`}</span></>}
              </>) : (r.application || "Not linked")}</td>
            <td className="small">{new Date(r.first_seen).toLocaleDateString()}</td></tr>
        ))}
      </tbody></table>
    </div>
  );
}
