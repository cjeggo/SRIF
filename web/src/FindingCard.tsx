import { useEffect, useState } from "react";
import RiskStatus from "./RiskStatus";
import { ClockPill, clockWhy } from "./Clock";
import { api, FindingDetail, RiskRow } from "./api";

const TONE = ["muted", "amber", "red"];
const lvl = (s: number | null, label: string) =>
  s !== null ? (s >= 9 ? "lvl-Critical" : s >= 7 ? "lvl-High" : s >= 4 ? "lvl-Medium" : "lvl-Low")
    : ({ CRITICAL: "lvl-Critical", HIGH: "lvl-High", MEDIUM: "lvl-Medium", MODERATE: "lvl-Medium", LOW: "lvl-Low" } as Record<string, string>)[label.toUpperCase()] ?? "lvl-Informational";
const day = (d?: string | null) => (d ? new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "n/a");

export default function FindingCard({ id, onClose, onOpenRisk, typeLabel, sourceLabel, canWrite, onChanged }: {
  onChanged?: () => void; canWrite: boolean; id: number; onClose: () => void; onOpenRisk: (id: number) => void; typeLabel: string; sourceLabel: string;
}) {
  const [f, setF] = useState<FindingDetail | null>(null);
  const [err, setErr] = useState("");
  const [risk, setRisk] = useState<{ title: string; scenario: string } | null>(null);
  const [existing, setExisting] = useState<{ options: RiskRow[]; pick: string } | null>(null);
  const [testErr, setTestErr] = useState("");
  const reload = () => api<FindingDetail>(`/findings/${id}`).then(setF);
  const testExploitability = async () => {
    setTestErr("");
    try { await api(`/findings/${id}/test-exploitability`, "POST"); await reload(); }
    catch (x) { setTestErr((x as Error).message); }
  };
  useEffect(() => {
    if (!f?.exploit_test || !["queued", "running"].includes(f.exploit_test.status)) return;
    const t = setInterval(reload, 4000);
    return () => clearInterval(t);
  }, [f?.exploit_test?.status, id]);
  const startExisting = async (f: FindingDetail) => {
    const mine = new Set(f.risks.map((r) => r.id));
    const rows = await api<RiskRow[]>(`/risks?application_id=${f.application_id}`);
    setExisting({ options: rows.filter((r) => !mine.has(r.id) && r.status !== "closed"), pick: "" });
  };
  const addExisting = async () => {
    try { await api(`/risks/${existing!.pick}/findings`, "POST", { finding_ids: [id] }); setExisting(null); setErr(""); await reload(); onChanged?.(); }
    catch (x) { setErr((x as Error).message); }
  };
  const startRisk = (f: FindingDetail) => {
    const what = f.kind === "dependency" || f.kind === "container" ? `${f.cve_id ?? f.source_id} in ${f.component} ${f.version}` : f.source_id.split(".").slice(-1)[0];
    setRisk({
      title: `${f.kind === "dependency" || f.kind === "container" ? "Exploitation of" : "Exposure from"} ${what} in ${f.application}`,
      scenario: `${f.title.slice(0, 200)} (${what}) in ${f.application} could be exploited, leading to service compromise or exposure of data handled by the application.`,
    });
  };
  const createRisk = async (e: React.FormEvent, f: FindingDetail) => {
    e.preventDefault();
    try { onOpenRisk((await api<{ id: number }>("/risks", "POST", { application_id: f.application_id, ...risk, finding_ids: [f.id] })).id); }
    catch (x) { setErr((x as Error).message); }
  };
  useEffect(() => { setF(null); setErr(""); api<FindingDetail>(`/findings/${id}`).then(setF).catch((x) => setErr((x as Error).message)); }, [id]);
  useEffect(() => { const k = (e: KeyboardEvent) => e.key === "Escape" && onClose(); window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k); }, []);

  const text = f && (f.advisory.details || f.advisory.summary || f.detail.description || f.title);
  const refs = f ? [...new Set([...(f.detail.references ?? []), ...(f.advisory.references ?? [])])] : [];
  const cwe = f ? [...new Set([...(f.detail.cwe ?? []), ...(f.advisory.cwe ?? [])])] : [];
  return (
    <>
      <div className="backdrop" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label="Finding details">
        <div className="row"><h3 style={{ flex: 1, margin: 0 }}>{f ? f.source_id.split(".").slice(-1)[0] : "Finding"}</h3>{canWrite && f && !risk && !existing && <><button className="primary" onClick={() => startRisk(f)}>Create risk</button><button onClick={() => startExisting(f)}>Add to existing risk</button></>}<button onClick={onClose}>Close</button></div>
        {f && risk && (
          <form className="card grid" onSubmit={(e) => createRisk(e, f)}>
            <label className="wide">Risk title<input value={risk.title} onChange={(e) => setRisk({ ...risk, title: e.target.value })} required /></label>
            <label className="wide">Business scenario (the credible consequence, not the weakness)
              <textarea rows={3} value={risk.scenario} onChange={(e) => setRisk({ ...risk, scenario: e.target.value })} />
            </label>
            <div className="wide row"><button className="primary">Create and rate risk</button><button type="button" onClick={() => setRisk(null)}>Cancel</button></div>
          </form>
        )}
        {f && existing && (
          <div className="card">
            {existing.options.length === 0
              ? <p className="muted small">There is no other open risk on {f.application} to add this to. Create a new risk instead.</p>
              : <label>Add this finding to a risk on {f.application}<select value={existing.pick} onChange={(e) => setExisting({ ...existing, pick: e.target.value })}>
                  <option value="">Choose a risk…</option>
                  {existing.options.map((r) => <option key={r.id} value={r.id}>{r.title} ({r.residual}, {r.status})</option>)}
                </select></label>}
            <p className="muted small">The risk is re-rated straight away using its worst open finding.</p>
            <div className="row"><button className="primary" disabled={!existing.pick} onClick={addExisting}>Add to risk</button><button onClick={() => setExisting(null)}>Cancel</button></div>
          </div>
        )}
        {err && <p className="error">{err}</p>}
        {!f && !err && <p className="muted">Loading…</p>}
        {f && (
          <>
            <p className="small muted" style={{ marginTop: 0 }}>{f.title}</p>
            <div className="tiles four">
              <div className="tile"><b><span className={`pill ${lvl(f.cvss_score, f.severity_label)}`}>{f.cvss_score !== null ? f.cvss_score.toFixed(1) : f.severity_label || "n/a"}</span></b>{f.cvss_score !== null ? "CVSS v3" : "Scanner severity"}</div>
              <div className="tile"><b className="t">{typeLabel}</b>Type</div>
              <div className="tile"><b className="t">{sourceLabel}</b>Source</div>
              <div className={`tile ${f.kev ? "confirmed_affected" : ""}`}><b className="t">{f.kev ? "Yes" : "No"}</b>Exploited in the wild</div>
            </div>
            {f.kev && (
              <p className="small"><b>On the CISA KEV list.</b> Added {day(f.kev_detail.added)}, fix due {day(f.kev_detail.due)}
                {f.kev_detail.ransomware === "Known" ? ", used in ransomware campaigns" : ""}. {f.kev_detail.action}</p>
            )}

            {!!f.also_found_by?.length && <p className="small"><b>Also reported by {f.also_found_by.join(", ")}.</b> Same CVE and repository, or the same file and line, so these are possibly the same issue seen by more than one source.</p>}

            <h4>If left unaddressed</h4>
            <p style={{ marginTop: 0 }}>{f.consequence.text}</p>
            <p className="small muted">{f.consequence.grounded ? `Worked out from: ${f.consequence.basis.join(" · ")}.` : "Not worked out: SRIF has too little data to state a consequence."}</p>

            <h4>What it is</h4>
            <p className="pre">{text}</p>
            {f.detail.message && f.detail.message !== text && <p className="small">{f.detail.message}</p>}
            {(cwe.length > 0 || f.detail.owasp?.length) && <p className="small muted">{[...cwe, ...(f.detail.owasp ?? [])].join(" · ")}</p>}
            {(f.detail.impact || f.detail.likelihood || f.detail.confidence) && (
              <p className="small muted">{[f.detail.impact && `Impact ${f.detail.impact}`, f.detail.likelihood && `Likelihood ${f.detail.likelihood}`, f.detail.confidence && `Rule confidence ${f.detail.confidence}`].filter(Boolean).join(" · ")}</p>
            )}

            {f.cvss_breakdown.length > 0 && (
              <>
                <h4>How it can be exploited</h4>
                <table className="kv">
                  <tbody>{f.cvss_breakdown.map((m) => <tr key={m.metric}><td>{m.metric}</td><td className={TONE[m.tone]}>{m.value}</td></tr>)}</tbody>
                </table>
                <p className="small muted">{f.cvss_vector}</p>
              </>
            )}

            <h4>Where</h4>
            <table className="kv"><tbody>
              <tr><td>Application</td><td>{f.application}</td></tr>
              <tr><td>Repository</td><td>{f.repository}</td></tr>
              {f.kind === "container"
                ? <><tr><td>Package</td><td>{f.component} <b>{f.version}</b></td></tr><tr><td>Image</td><td>{f.location}</td></tr></>
                : f.kind === "dependency"
                ? <><tr><td>Component</td><td>{f.component} <b>{f.version}</b> ({f.ecosystem})</td></tr><tr><td>Declared in</td><td>{f.manifest_paths.join(", ")}</td></tr></>
                : <tr><td>Location</td><td>{f.location}</td></tr>}
              {f.commit_sha && <tr><td>Commit</td><td>{f.commit_sha.slice(0, 12)}</td></tr>}
              {f.source_url && <tr><td>Source</td><td><a href={f.source_url} target="_blank" rel="noreferrer">Open in GitLab</a></td></tr>}
            </tbody></table>

            {(canWrite || f.exploit_test) && (
              <>
                <h4>Exploitability test</h4>
                {!f.exploit_test && (
                  <>
                    <p className="small muted" style={{ marginTop: 0 }}>Not tested yet. Builds a source checkout of this finding's own commit and has Strix (an AI penetration tester) examine it for this one vulnerability, in a disposable sandbox. No live system is touched.</p>
                    {canWrite && <button disabled={!f.repository} title={f.repository ? "" : "This finding has no repository"} onClick={testExploitability}>Test exploitability</button>}
                  </>
                )}
                {f.exploit_test && (
                  <>
                    {["queued", "running"].includes(f.exploit_test.status)
                      ? <p className="small">{f.exploit_test.status === "queued" ? "Queued…" : "Running…"} started {new Date(f.exploit_test.created_at).toLocaleString()}.</p>
                      : f.exploit_test.conclusion
                      ? <>
                          <p><span className={`pill ${f.exploit_test.conclusion.outcome.includes("exploitable") && !f.exploit_test.conclusion.outcome.startsWith("not_") ? "lvl-Critical" : f.exploit_test.conclusion.outcome === "demonstrated_prevented" ? "lvl-Low" : "stale"}`}>
                            {f.exploit_test.conclusion.outcome.replace(/_/g, " ")}</span> <span className="muted small">confidence: {f.exploit_test.conclusion.confidence}</span></p>
                          <p className="small">{f.exploit_test.conclusion.rationale}</p>
                          {f.exploit_test.scope && <details className="small"><summary className="muted">Scope of this result</summary><pre style={{ whiteSpace: "pre-wrap" }}>{f.exploit_test.scope}</pre></details>}
                        </>
                      : <p className="small error">Test {f.exploit_test.status.replace(/_/g, " ")}: no conclusion was produced.{f.exploit_test.reason && <> {f.exploit_test.reason}</>}</p>}
                    <p className="muted small">Run #{f.exploit_test.id}: the brief, log and evidence are on the DSARI page (Exploitability Intelligence).</p>
                    {canWrite && !["queued", "running"].includes(f.exploit_test.status) && <button onClick={testExploitability}>Test again</button>}
                  </>
                )}
                {testErr && <p className="error small">{testErr}</p>}
              </>
            )}

            <h4>How to fix</h4>
            <p className="pre">{f.kind === "dependency" || f.kind === "container"
              ? (f.fixed_version ? `Upgrade ${f.component} to ${f.fixed_version} or later.` : (f.detail.fix || "No fixed version is known yet. Check the references, or consider a mitigation."))
              : (f.detail.fix || "See the description and references.")}</p>

            {f.clock && clockWhy(f.clock) && (
              <>
                <h4>Remediation deadline <ClockPill c={f.clock} /></h4>
                <p className="small">{clockWhy(f.clock)}</p>
              </>
            )}

            {f.risks.length > 0 && (
              <>
                <h4>In the risk register</h4>
                {f.risks.map((r) => <p key={r.id} className="small"><a href="#" onClick={(e) => { e.preventDefault(); onOpenRisk(r.id); }}>{r.title}</a> · residual {r.residual || "—"} · <RiskStatus status={r.status} /></p>)}
              </>
            )}

            {refs.length > 0 && (
              <>
                <h4>References</h4>
                <ul className="refs">{refs.slice(0, 10).map((u) => <li key={u}><a href={u} target="_blank" rel="noreferrer">{u.replace(/^https?:\/\//, "")}</a></li>)}</ul>
              </>
            )}

            <h4>History</h4>
            <p className="small muted">First seen {day(f.first_seen)} · last seen {day(f.last_seen)} · evidence collected {day(f.observed_at)}{f.state !== "open" ? ` · ${f.state.replace(/_/g, " ")}` : ""}
              {f.advisory.published ? ` · advisory published ${day(f.advisory.published)}` : ""}</p>
          </>
        )}
      </aside>
    </>
  );
}
