import { useEffect, useState } from "react";
import { api, Application, Finding, Me } from "./api";
import { measureWords, verdictPill, verdictWords } from "./Ladder";

/** Exploitability Intelligence: what the evidence says, across findings. One row per open finding that has been tested, showing the result with the most evidence
 *  (the evidence ladder: targeted SAST, an earlier sandbox run, External DAST). The same measure as the Findings Tested column. */
export function Exploitability() {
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
      <p className="small">For each tested finding, the result that carries the most evidence, and how much. A result of "no attack path found" says what was tried; it is never "safe". Test a finding from its card (Targeted Intelligent SAST) or through External DAST (a pentest of the deployed system, which tries the product's open findings and reports what it did).</p>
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
export function Remediation() {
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

type ProductFinding = { id: number; product: string; title: string; endpoint: string; severity: string; state: string; application_id: number | null; application: string; linked_by: string; link_reason: string; assessment_id: number | null; origin: string; detail?: { service?: string }; first_seen: string };

/** What a test proved that matched no existing finding. SRIF links it to the application it belongs to when the evidence says so; anyone can move or remove the link. */
export function ProductFindings({ apps, me, assessmentId }: { apps: Application[]; me: Me; assessmentId?: number }) {
  const [rows, setRows] = useState<ProductFinding[]>([]);
  const [err, setErr] = useState("");
  const load = () => api<ProductFinding[]>(assessmentId ? `/product-findings?assessment_id=${assessmentId}` : "/product-findings").then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, [assessmentId]);
  const act = async (url: string, body?: object) => { setErr(""); try { await api(url, "POST", body); load(); } catch (x) { setErr((x as Error).message); } };
  const unlinked = rows.filter((r) => !r.application_id && r.state === "open").length;
  return (
    <div className="card">
      <h3>{assessmentId ? "Issues Strix found in this sandbox run" : "Pentest issues: found by External DAST and Sandbox DAST"} <span className="muted small">{unlinked} not linked to an application</span></h3>
      {err && <p className="error">{err}</p>}
      <table><thead><tr><th>Issue</th><th>Severity</th><th>Found by</th><th>Application</th><th>First seen</th></tr></thead><tbody>
        {rows.map((r) => (
          <tr key={r.id}><td>{r.title}<br /><span className="muted small brk">{r.product}: {r.endpoint}</span></td><td>{r.severity || "-"}</td>
            <td className="small">{r.origin === "sandbox-dast" ? <>Sandbox DAST<br /><span className="muted">proven in a sandbox{r.detail?.service ? `, service ${r.detail.service}` : ""}</span></> : <>External DAST<br /><span className="muted">proven on the real system</span></>}</td>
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
