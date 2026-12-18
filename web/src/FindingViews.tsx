import { useEffect, useState } from "react";
import { api, StrixBits, Application, Finding, Me } from "./api";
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

type ProductFinding = { id: number; product: string; title: string; endpoint: string; severity: string; state: string; false_positive?: { by: string; at: string; reason: string } | null; application_id: number | null; application: string; linked_by: string; link_reason: string; assessment_id: number | null; origin: string; cvss: number | null; finding_id: number | null; first_seen: string; detail?: StrixBits & { description?: string; fix?: string; cwe?: string[]; confidence?: string; suggest_fp?: string } };

const SEVPILL: Record<string, string> = { critical: "lvl-Critical", high: "lvl-High", medium: "lvl-Medium", low: "lvl-Low" };
const SevPill = ({ s, cvss }: { s?: string; cvss?: number | null }) => s ? <span className={`pill ${SEVPILL[s.toLowerCase()] ?? "lvl-Informational"}`} title={cvss ? `CVSS ${cvss}` : "Severity reported by Strix"}>{s.charAt(0).toUpperCase() + s.slice(1).toLowerCase()}</span> : <>-</>;

const ORDER: [string, string][] = [["Evidence", "Evidence: what came back"], ["proof_of_concept", "Proof of concept: how to repeat it"], ["impact", "Impact"], ["counterevidence", "What did not work, and the limits of the proof"],
  ["Confidence Rationale", "Why Strix is this confident"], ["What Would Change This Severity", "What would change the severity"], ["Technical Analysis", "Technical analysis"], ["Assumptions", "Assumptions"], ["fix", "How to fix"], ["Fix Verification", "How to check the fix"]];

/** Everything Strix wrote about one issue it proved, in the order a reader needs it. Used on the issue lists and on the finding card (which already shows the description). */
export function StrixDetail({ d, cvss, severity, skipDescription }: { d: NonNullable<ProductFinding["detail"]>; cvss?: number | null; severity?: string; skipDescription?: boolean }) {
  const text = (k: string) => (d as Record<string, unknown>)[k] as string || d.sections?.[k] || "";
  const facts: [string, string][] = ([["Attacked", d.target ?? ""], ["Request", [d.method, d.endpoint].filter(Boolean).join(" ")], ["Weakness", (d.cwe ?? []).join(", ")],
    ["Strix confidence", d.confidence ?? ""], ["Effort to fix", d.fix_effort ?? ""], ["Sandbox service", d.service ? `${d.service}${d.repository ? ` (${d.repository})` : ""}` : ""], ["Found", d.found_at ?? ""],
    ["Run", d.run_id ? `#${d.run_n ?? d.run_id}: Testing > ${d.found_by?.startsWith("Sandbox") || d.found_by?.startsWith("Strix (Full") ? "Sandbox DAST" : "External DAST"}` : ""]] as [string, string][]).filter(([, v]) => v);
  return (
    <>
      <table className="kv"><tbody>{severity && <tr><td>Severity</td><td><SevPill s={severity} cvss={cvss} />{cvss ? <span className="muted small"> CVSS {cvss}</span> : null}</td></tr>}{facts.map(([k, v]) => <tr key={k}><td>{k}</td><td className="brk">{v}</td></tr>)}</tbody></table>
      {!skipDescription && d.description && <><h4>What it is</h4><p className="pre">{d.description}</p></>}
      {ORDER.map(([k, label], n) => text(k) && <details key={k} open={n < 2}><summary><b>{label}</b></summary><pre className="log" style={{ whiteSpace: "pre-wrap" }}>{text(k)}</pre></details>)}
      {d.found_by && <p className="small muted">{d.found_by}</p>}
    </>
  );
}

/** What a test proved that matched no existing finding, one tab per kind of test. SRIF links an issue to the application it belongs to when the evidence says so; anyone can move or remove the link. */
export function ProductFindings({ apps, me, assessmentId, origin }: { apps: Application[]; me: Me; assessmentId?: number; origin?: "external-dast" | "sandbox-dast" }) {
  const [rows, setRows] = useState<ProductFinding[]>([]);
  const [err, setErr] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const q = new URLSearchParams({ ...(assessmentId ? { assessment_id: String(assessmentId) } : {}), ...(origin ? { origin } : {}) });
  const load = () => api<ProductFinding[]>(`/product-findings?${q}`).then(setRows).catch(() => setRows([]));
  useEffect(() => { load(); }, [assessmentId, origin]);
  const act = async (url: string, body?: object) => { setErr(""); try { await api(url, "POST", body); load(); } catch (x) { setErr((x as Error).message); } };
  const unlinked = rows.filter((r) => !r.application_id && r.state === "open").length;
  const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  const sorted = [...rows].sort((a, b) => Number(a.state === "false_positive") - Number(b.state === "false_positive") || (RANK[a.severity.toLowerCase()] ?? 4) - (RANK[b.severity.toLowerCase()] ?? 4) || (b.cvss ?? 0) - (a.cvss ?? 0) || b.id - a.id);  // worst first, then the higher score, then newest
  const sandbox = origin === "sandbox-dast" || !!assessmentId;
  return (
    <div className="card">
      <h3>{assessmentId ? "Issues Strix found in this sandbox run" : sandbox ? "Sandbox DAST issues: proven in a disposable sandbox" : "External DAST issues: proven on the deployed system"} <span className="muted small">{unlinked} not linked to an application</span></h3>
      {sandbox && <p className="small muted">Strix attacked a copy of the application built in a sandbox, black box. An issue is real code behaviour, but check what differs from the real deployment (stand-ins, dev configuration). Click an issue for everything Strix wrote.</p>}
      {err && <p className="error">{err}</p>}
      <table><thead><tr><th>Issue</th><th>Severity</th><th>Application</th><th>First seen</th></tr></thead><tbody>
        {sorted.flatMap((r) => [
          <tr key={r.id} className={`click ${r.state === "false_positive" ? "dim fp" : ""}`} onClick={() => setOpen(open === r.id ? null : r.id)}><td>{r.title}{r.state === "false_positive" && <> <span className="pill lvl-Critical fpmark">false positive</span></>}{r.state === "open" && r.detail?.suggest_fp && <> <span className="pill stale" title={r.detail.suggest_fp}>suggested false positive</span></>}{r.detail?.standin && <> <span className="pill stale" title={`The attacked service (${r.detail.service}) is a supporting service started from the team's local setup, not the application's own code. It may not match the real system: check before treating it as a defect of an application.`}>stand-in service</span></>}<br /><span className="muted small brk">{r.product}: {r.detail?.target ?? ""} {r.endpoint}</span></td><td className="nw">{r.state === "false_positive" && <span className="pill lvl-Critical fpmark" title={r.false_positive ? `Marked by ${r.false_positive.by} on ${new Date(r.false_positive.at).toLocaleString()}: ${r.false_positive.reason}` : ""}>false positive</span>}<SevPill s={r.severity} cvss={r.cvss} /></td>
            <td onClick={(e) => e.stopPropagation()}>{me.can_cve ? (
              <>
                <select value={r.application_id ?? ""} onChange={(e) => e.target.value ? act(`/product-findings/${r.id}/link`, { application_id: Number(e.target.value) }) : act(`/product-findings/${r.id}/unlink`)}>
                  <option value="">Not linked</option>{apps.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                </select>
                {r.application_id && <><br /><span className="muted small" title={r.link_reason}>{r.linked_by === "srif" ? "linked by SRIF" : `linked by ${r.linked_by}`}</span></>}
              </>) : (r.application || "Not linked")}</td>
            <td className="small">{new Date(r.first_seen).toLocaleDateString()}</td></tr>,
          open === r.id && <tr key={`${r.id}d`}><td colSpan={4}><StrixDetail d={r.detail ?? {}} cvss={r.cvss} severity={r.severity} />
            {r.state === "false_positive" && r.false_positive && <p className="small">False positive: marked by {r.false_positive.by} on {new Date(r.false_positive.at).toLocaleString()}. "{r.false_positive.reason}"</p>}
            {me.can_cve && (r.state === "false_positive"
              ? <button onClick={() => { setErr(""); api(`/product-findings/${r.id}/false-positive`, "DELETE").then(load).catch((x) => setErr((x as Error).message)); }}>Not a false positive</button>
              : <button onClick={() => { const reason = window.prompt("Why is this a false positive? (kept with your name and the time)", r.detail?.suggest_fp ?? ""); if (reason?.trim()) act(`/product-findings/${r.id}/false-positive`, { reason }); }}>Mark false positive</button>)}
            {r.finding_id && <p className="small muted">This is also a finding of {r.application}; open it from the Findings list (filter Evidence: Sandbox DAST).</p>}</td></tr>,
        ])}
      </tbody></table>
      {rows.length === 0 && <p className="muted small">Nothing yet.</p>}
    </div>
  );
}
