import { useEffect, useState } from "react";
import { api, Application } from "./api";
import RiskStatus from "./RiskStatus";
import { STAGES } from "./Clock";
import { productsOf, sameProduct } from "./ProductApp";

type Summary = {
  as_of: string;
  risks: { by_residual: Record<string, number>; total: number };
  needs_decision: { id: number; title: string; application: string; residual: string; confidence: string; age_days: number }[];
  needs_decision_total: number;
  treating: { id: number; title: string; application: string; residual: string; option: string; owner: string; since_days: number; work: { jira_key: string; status: string }[] }[];
  acceptances: { id: number; title: string; application: string; owner: string; expires_on: string; days_left: number }[];
  unknowns: { id: number; name: string; issues: string[] }[];
  clock: { pci: Record<string, number>; other: Record<string, number> };
  false_positives: { total: number; by_source: { source: string; false_positive: number; raised: number; rate: number }[] };
  not_in_risk: { total: number; by_severity: Record<string, number>; kev: number };
  unlinked_pentest_findings?: { count: number; oldest: string | null };
  known_exploited: { cve: string; findings: number; components: string[]; apps: string[] }[];
  end_of_life: { name: string; version: string; declarations: number; repositories: number; apps: string[] }[];
  remediation: { by_status: Record<string, number>; oldest_awaiting_days: number | null; verified_passed_30d: number; verified_failed_30d: number; jira_stub: boolean };
  coverage: { applications: number; with_repositories: number; with_inventory: number; scanned: number; with_gitlab_findings: number };
  findings: { open: number; by_severity: Record<string, number>; by_source: Record<string, number> };
};
type Portfolio = Summary & { applications: { id: number; name: string; product: string; criticality: string; residual: string; open_risks: number; issues: string[] }[] };
type AppView = Summary & {
  application: { id: number; name: string; product: string; business_owner: string; engineering_owner: string; cost_centre: string; criticality: string; exposure: string; data_sensitivity: string; environments: string[]; repositories: number };
  residual: string; confidence: string;
  risk_list: { id: number; title: string; residual: string; status: string; confidence: string; findings: number; remediation: { jira_key: string; status: string }[] }[];
  runtimes: { name: string; version: string; lifecycle: string }[];
  assessments: { id: number; kind: string; target: string; status: string; runner: string; finished_at: string }[];
};

const cap = (s: string) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "—");
const Lvl = ({ v }: { v: string }) => <span className={`pill lvl-${cap(v)}`}>{cap(v)}</span>;
const STATUS: Record<string, string> = { open: "Awaiting decision", treating: "Being treated", accepted: "Accepted" };
const KIND: Record<string, string> = { strix: "External DAST", sast: "Static analysis (Semgrep)", "repo-scan": "Secrets and config (Trivy)", "ai-sast": "Intelligent SAST", "code-review": "Targeted Intelligent SAST" };
const day = (d: string) => new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
const SOURCE: Record<string, string> = { gitlab: "GitLab", "srif-osv": "SRIF (OSV + KEV)", semgrep: "Semgrep", trivy: "Trivy", "strix-dast": "External DAST", "strix-sast": "Intelligent SAST", "strix-app": "Sandbox DAST" };

// The panels shared by the portfolio and the single-application view. They read the same summary, so the two can never disagree.
function Panels({ s, onOpenRisk, onOpenApp, scoped }: { s: Summary; onOpenRisk: (id: number) => void; onOpenApp: (id: number) => void; scoped: boolean }) {
  const r = s.remediation;
  const sum = (o: Record<string, number>, ks: string[]) => ks.reduce((n, k) => n + (o[k] ?? 0), 0);
  const warn = sum(s.clock.pci, ["overdue", "due_7", "due_14"]);
  return (
    <>
      <section className={`card ${s.clock.pci.overdue ? "alert" : ""}`}>
        <h3>Compliance clock <span className="muted small">(Critical and High fixes, counted from the vendor's release date)</span></h3>
        <p className="small">These findings can put PCI compliance at risk, so they are shown at every stage, not only once they are overdue.
          {warn > 0 && <b> {warn} PCI finding{warn === 1 ? " is" : "s are"} overdue or due within 14 days.</b>}</p>
        <table><thead><tr><th>Stage</th><th>PCI scope</th><th>Not PCI</th></tr></thead><tbody>
          {STAGES.map(([k, label]) => <tr key={k}><td>{label}</td><td><b>{s.clock.pci[k] ?? 0}</b></td><td>{s.clock.other[k] ?? 0}</td></tr>)}
        </tbody></table>
        <p className="muted small">Each issue counted once. Overdue means the fix has been available longer than policy allows. Days are set in Admin, and PCI scope is set per application.</p>
      </section>

      <div className="dash">
        <section className="card">
          <h3>Needs a decision <span className="muted small">({s.needs_decision_total})</span></h3>
          {s.needs_decision.length === 0 ? <p className="muted small">Every open risk has a treatment decision.</p> : (
            <table><thead><tr><th>Risk</th>{!scoped && <th>Application</th>}<th>Residual</th><th>Waiting</th></tr></thead><tbody>
              {s.needs_decision.map((x) => (
                <tr key={x.id}><td><button className="link" onClick={() => onOpenRisk(x.id)}>{x.title}</button></td>{!scoped && <td>{x.application}</td>}<td><Lvl v={x.residual} /></td><td className="nw small">{x.age_days} d</td></tr>
              ))}
            </tbody></table>
          )}
        </section>

        <section className="card">
          <h3>Being treated <span className="muted small">({s.treating.length})</span></h3>
          {s.treating.length === 0 ? <p className="muted small">No risk is currently being remediated or mitigated.</p> : (
            <table><thead><tr><th>Risk</th>{!scoped && <th>Application</th>}<th>Residual</th><th>Decision</th><th>Work</th></tr></thead><tbody>
              {s.treating.map((x) => (
                <tr key={x.id}><td><button className="link" onClick={() => onOpenRisk(x.id)}>{x.title}</button><br /><span className="muted small">{x.owner && `owner ${x.owner} · `}{x.since_days} d</span></td>
                  {!scoped && <td>{x.application}</td>}<td><Lvl v={x.residual} /></td><td className="small">{cap(x.option)}</td>
                  <td className="small">{x.work.length === 0 ? <span className="muted">no work raised yet</span> : x.work.map((m) => <div key={m.jira_key}>{m.jira_key} · {m.status.replace(/_/g, " ")}</div>)}</td></tr>
              ))}
            </tbody></table>
          )}
        </section>

        <section className="card">
          <h3>Accepted risks expiring</h3>
          {s.acceptances.length === 0 ? <p className="muted small">No accepted risk expires in the next 90 days.</p> : (
            <table><thead><tr><th>Risk</th><th>Owner</th><th>Expires</th></tr></thead><tbody>
              {s.acceptances.map((x) => (
                <tr key={x.id}><td><button className="link" onClick={() => onOpenRisk(x.id)}>{x.title}</button></td><td>{x.owner}</td>
                  <td className="nw small">{day(x.expires_on)} {x.days_left < 0 ? <span className="pill lvl-Critical">expired</span> : <span className="muted">({x.days_left} d)</span>}</td></tr>
              ))}
            </tbody></table>
          )}
        </section>

        <section className="card">
          <h3>What we don't know</h3>
          {s.unknowns.length === 0 ? <p className="muted small">Exposure, data sensitivity and inventory are set and current for every application.</p> : (
            <ul className="small">
              {s.unknowns.map((u) => <li key={u.id}><button className="link" onClick={() => onOpenApp(u.id)}>{u.name}</button>: {u.issues.join(", ")}</li>)}
            </ul>
          )}
          <p className="muted small">Unknown is never treated as safe. Each gap also lowers confidence in the ratings.</p>
        </section>

        <section className="card">
          <h3>Remediation</h3>
          <div className="tiles three">
            <div className="tile"><b>{r.by_status.in_progress + r.by_status.open}</b>In progress</div>
            <div className="tile"><b>{r.by_status.awaiting_verification}</b>Awaiting verification</div>
            <div className="tile confirmed_not_affected"><b>{r.verified_passed_30d}</b>Verified, last 30 days</div>
          </div>
          <p className="muted small">
            {r.oldest_awaiting_days !== null && `Oldest awaiting verification: ${r.oldest_awaiting_days} days. `}
            {r.verified_failed_30d > 0 && `${r.verified_failed_30d} failed verification in the last 30 days. `}
            Due dates are not tracked yet, so nothing is reported as overdue.
            {r.jira_stub && " Jira is in stub mode: these are local records, not real Jira issues."}
          </p>
        </section>

        <section className="card">
          <h3>False positives <span className="muted small">({s.false_positives.total})</span></h3>
          {s.false_positives.total === 0 ? <p className="muted small">No finding has been marked a false positive yet.</p> : (
            <table><thead><tr><th>Source</th><th>False</th><th>Raised</th><th>Rate</th></tr></thead><tbody>
              {s.false_positives.by_source.map((r) => <tr key={r.source}><td>{SOURCE[r.source] ?? r.source}</td><td>{r.false_positive}</td><td>{r.raised}</td><td>{(r.rate * 100).toFixed(1)}%</td></tr>)}
            </tbody></table>
          )}
          <p className="muted small">Findings a person judged wrong, against everything that source raised. They stay in the list, struck through and unrated.</p>
        </section>

        <section className="card">
          <h3>Findings not in a risk <span className="muted small">({s.not_in_risk.total})</span></h3>
          {s.not_in_risk.total === 0 ? <p className="muted small">Every open finding is in a risk.</p> : (
            <table><thead><tr><th>Severity</th><th>Findings</th></tr></thead><tbody>
              {(["critical", "high", "medium", "low", "unrated"] as const).map((k) => <tr key={k}><td>{k.charAt(0).toUpperCase() + k.slice(1)}</td><td>{s.not_in_risk.by_severity[k] ?? 0}</td></tr>)}
              <tr><td>Exploited in the wild</td><td>{s.not_in_risk.kev}</td></tr>
            </tbody></table>
          )}
          <p className="muted small">Open findings no one has put into a risk yet, each issue counted once. See Findings with "Not yet in a risk".</p>
        </section>

        {(s.unlinked_pentest_findings?.count ?? 0) > 0 && (
          <section className="card">
            <h3>Pentest findings not linked to an application</h3>
            <p><b>{s.unlinked_pentest_findings!.count}</b> <span className="muted small">oldest {s.unlinked_pentest_findings!.oldest ? new Date(s.unlinked_pentest_findings!.oldest).toLocaleDateString() : ""}. They count in no risk until linked: Findings, Pentest issues.</span></p>
          </section>
        )}

        <section className="card">
          <h3>Exploited in the wild <span className="muted small">(CISA KEV, open)</span></h3>
          {s.known_exploited.length === 0 ? <p className="muted small">No open finding is on the CISA known-exploited list.</p> : (
            <table><thead><tr><th>CVE</th><th>Components</th><th>Findings</th></tr></thead><tbody>
              {s.known_exploited.slice(0, 6).map((k) => <tr key={k.cve}><td className="nw">{k.cve}</td><td className="brk small">{k.components.join(", ")}{!scoped && <><br /><span className="muted">{k.apps.join(", ")}</span></>}</td><td>{k.findings}</td></tr>)}
            </tbody></table>
          )}
          {s.known_exploited.length > 6 && <p className="muted small">and {s.known_exploited.length - 6} more. See Findings with "Exploited in the wild only".</p>}
        </section>

        <section className="card">
          <h3>End-of-life runtimes</h3>
          {s.end_of_life.length === 0 ? <p className="muted small">No runtime declared by a repository is end of life.</p> : (
            <table><thead><tr><th>Runtime</th><th>Declared</th><th>Repositories</th></tr></thead><tbody>
              {s.end_of_life.map((e) => <tr key={e.name + e.version}><td><b>{e.name} {e.version}</b> <span className="pill lvl-Critical">end of life</span></td><td>{e.declarations}×</td><td>{e.repositories}</td></tr>)}
            </tbody></table>
          )}
          <p className="muted small">What repositories declare they build for, not proof of what is deployed.</p>
        </section>
      </div>
      <p className="muted small">
        Secondary: {s.findings.open} open findings. By severity {["critical", "high", "medium", "low", "unrated"].map((k) => `${s.findings.by_severity[k] ?? 0} ${k}`).join(", ")}.
        By source {Object.entries(s.findings.by_source).map(([k, v]) => `${SOURCE[k] ?? k} ${v}`).join(", ")}. Risks, not finding counts, are what SRIF manages.
      </p>
    </>
  );
}

const Residual = ({ by }: { by: Record<string, number> }) => (
  <div className="tiles">
    {(["critical", "high", "medium", "low"] as const).map((k) => (
      <div key={k} className={`tile lvl-${cap(k)}`}><b>{by[k] ?? 0}</b>{cap(k)} residual risk{(by[k] ?? 0) === 1 ? "" : "s"}</div>
    ))}
  </div>
);

export function Portfolio({ onOpenRisk, onOpenApp }: { onOpenRisk: (id: number) => void; onOpenApp: (id: number) => void }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [product, setProduct] = useState("");
  const [d, setD] = useState<Portfolio | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { api<Application[]>("/applications").then(setApps); }, []);
  useEffect(() => { setD(null); api<Portfolio>(`/dashboard?${new URLSearchParams(product ? { product } : {})}`).then(setD).catch((x) => setErr((x as Error).message)); }, [product]);
  if (err) return <p className="error">{err}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const c = d.coverage;
  return (
    <>
      <div className="row wrap">
        <h2>Dashboard</h2>
        <select value={product} onChange={(e) => setProduct(e.target.value)}>
          <option value="">All products</option>{productsOf(apps).map((p) => <option key={p}>{p}</option>)}
        </select>
        <span className="muted small">as of {new Date(d.as_of).toLocaleString()}</span>
      </div>
      <Residual by={d.risks.by_residual} />
      <Panels s={d} onOpenRisk={onOpenRisk} onOpenApp={onOpenApp} scoped={false} />
      <div className="dash">
        <section className="card">
          <h3>Coverage</h3>
          <table className="kv"><tbody>
            <tr><td>Applications onboarded</td><td><b>{c.applications}</b></td></tr>
            <tr><td>With GitLab repositories</td><td>{c.with_repositories} of {c.applications}</td></tr>
            <tr><td>With an inventory</td><td>{c.with_inventory} of {c.applications}</td></tr>
            <tr><td>Scanned (code, secrets or pentest)</td><td>{c.scanned} of {c.applications}</td></tr>
            <tr><td>With GitLab vulnerability findings</td><td>{c.with_gitlab_findings} of {c.applications}</td></tr>
          </tbody></table>
        </section>
        <section className="card">
          <h3>Applications</h3>
          <table><thead><tr><th>Application</th><th>Criticality</th><th>Residual</th><th>Open risks</th></tr></thead><tbody>
            {d.applications.filter((a) => !product || sameProduct(a.product, product)).map((a) => (
              <tr key={a.id}><td><button className="link" onClick={() => onOpenApp(a.id)}>{a.name}</button><br /><span className="muted small">{a.product}</span></td><td>{cap(a.criticality)}</td><td>{a.residual ? <Lvl v={a.residual} /> : <span className="muted small">no risk yet</span>}</td><td>{a.open_risks}</td></tr>
            ))}
          </tbody></table>
        </section>
      </div>
    </>
  );
}

export function AppDashboard({ id, onBack, onOpenRisk, onOpenApp }: { id: number; onBack: () => void; onOpenRisk: (id: number) => void; onOpenApp: (id: number) => void }) {
  const [d, setD] = useState<AppView | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { setD(null); api<AppView>(`/dashboard/applications/${id}`).then(setD).catch((x) => setErr((x as Error).message)); }, [id]);
  if (err) return <p className="error">{err}</p>;
  if (!d) return <p className="muted">Loading…</p>;
  const a = d.application;
  return (
    <>
      <button onClick={onBack}>← Dashboard</button>
      <div className="card">
        <h2>{a.name}</h2>
        <p className="muted small">
          {a.product && <>Product {a.product} · </>}Business owner {a.business_owner || "not set"} · Engineering owner {a.engineering_owner || "not set"}
          {a.cost_centre && <> · Cost centre {a.cost_centre}</>} · Environments {a.environments.join(", ") || "none"} · {a.repositories} GitLab path{a.repositories === 1 ? "" : "s"}
        </p>
        <div className="tiles">
          <div className="tile"><b>{d.residual ? <Lvl v={d.residual} /> : "—"}</b>Residual risk (worst)</div>
          <div className="tile"><b>{d.confidence || "—"}</b>Assessment confidence (lowest)</div>
          <div className="tile"><b>{cap(a.criticality)}</b>Business criticality</div>
          <div className="tile"><b className="t">{cap(a.exposure)} · {cap(a.data_sensitivity)} data</b>Exposure · data sensitivity</div>
        </div>
      </div>

      <section className="card">
        <h3>Business risks</h3>
        {d.risk_list.length === 0 ? <p className="muted small">No risk has been created for this application. Create one from a finding.</p> : (
          <table><thead><tr><th>Residual</th><th>Risk</th><th>Status</th><th>Remediation</th></tr></thead><tbody>
            {d.risk_list.map((r) => (
              <tr key={r.id}><td><Lvl v={r.residual} /></td>
                <td><button className="link" onClick={() => onOpenRisk(r.id)}>{r.title}</button><br /><span className="muted small">{r.findings} linked finding{r.findings === 1 ? "" : "s"} · confidence {r.confidence}</span></td>
                <td><RiskStatus status={r.status} label={STATUS[r.status]} /></td>
                <td className="small">{r.remediation.length === 0 ? <span className="muted">none yet</span> : r.remediation.map((m) => <div key={m.jira_key}>{m.jira_key} · {m.status.replace(/_/g, " ")}</div>)}</td></tr>
            ))}
          </tbody></table>
        )}
      </section>

      <Panels s={d} onOpenRisk={onOpenRisk} onOpenApp={onOpenApp} scoped />

      <div className="dash">
        <section className="card">
          <h3>Runtimes declared</h3>
          {d.runtimes.length === 0 ? <p className="muted small">No runtime found in the repositories.</p> : (
            <p>{d.runtimes.map((r) => <span key={r.name + r.version} style={{ marginRight: 12 }}>{r.name} {r.version} {r.lifecycle === "end_of_life" && <span className="pill lvl-Critical">end of life</span>}</span>)}</p>
          )}
        </section>
        <section className="card">
          <h3>Recent assessments</h3>
          {d.assessments.length === 0 ? <p className="muted small">None yet.</p> : (
            <table><thead><tr><th>Type</th><th>Target</th><th>Status</th><th>When</th></tr></thead><tbody>
              {d.assessments.map((x) => (
                <tr key={x.id}><td className="nw">{KIND[x.kind] ?? x.kind}</td><td className="brk small">{x.target.split("/").slice(-1)[0]}</td>
                  <td><span className={`pill st-${x.status}`}>{x.status}</span></td><td className="nw small">{day(x.finished_at)}</td></tr>
              ))}
            </tbody></table>
          )}
        </section>
      </div>
    </>
  );
}
