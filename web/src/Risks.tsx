import { useEffect, useState } from "react";
import RiskStatus from "./RiskStatus";
import { ClockPill, clockWhy } from "./Clock";
import ProductApp, { sameProduct } from "./ProductApp";
import { api, Application, Control, Finding, Me, Remediation, RiskDetail, RiskRow } from "./api";

const Lvl = ({ v }: { v: string }) => <span className={`pill lvl-${v}`}>{v || "—"}</span>;

export default function Risks({ me, openId }: { me: Me; openId: number | null }) {
  const [rows, setRows] = useState<RiskRow[]>([]);
  const [sel, setSel] = useState<number | null>(openId);
  const [product, setProduct] = useState("");
  const [appId, setAppId] = useState("");
  const [apps, setApps] = useState<Application[]>([]);
  const load = () => api<RiskRow[]>("/risks").then(setRows);
  useEffect(() => { load(); api<Application[]>("/applications").then(setApps); }, [sel]);
  useEffect(() => { if (openId) setSel(openId); }, [openId]);

  const shown = rows.filter((r) => (!product || sameProduct(r.product ?? "", product)) && (!appId || String(r.application_id) === appId));
  if (sel) return <RiskView id={sel} me={me} onBack={() => setSel(null)} />;
  return (
    <>
      <h2>Risk register</h2>
      <Policy />
      <p className="muted small">Business risk scenarios, rated by SRIF methodology v1. CVSS is an input, not the rating. Create risks from the Findings page.</p>
      <div className="row">
        <ProductApp apps={apps} product={product} appId={appId} onChange={(p, a) => { setProduct(p); setAppId(a); }} />
        <span className="muted small">{shown.length} of {rows.length} risks</span>
      </div>
      <table>
        <thead><tr><th>Residual</th><th>Inherent</th><th>Risk</th><th>Application</th><th>Confidence</th><th>Findings</th><th>Status</th></tr></thead>
        <tbody>
          {shown.map((r) => (
            <tr key={r.id} className="click" onClick={() => setSel(r.id)}>
              <td><Lvl v={r.residual} /></td><td><Lvl v={r.inherent} /></td>
              <td><b>{r.title}</b>{r.review_required && <span className="pill stale"> needs review</span>}</td>
              <td>{r.application}</td><td>{r.confidence}</td><td>{r.findings}</td>
              <td><RiskStatus status={r.status} expired={r.acceptance_expired} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 && <p className="muted">No risks yet.</p>}
    </>
  );
}

function RiskView({ id, me, onBack }: { id: number; me: Me; onBack: () => void }) {
  const [r, setR] = useState<RiskDetail | null>(null);
  const [err, setErr] = useState("");
  const [confirmDel, setConfirmDel] = useState(false);
  const [linking, setLinking] = useState(false);
  const load = () => api<RiskDetail>(`/risks/${id}`).then(setR);
  useEffect(() => { load(); }, [id]);
  if (!r) return null;

  const act = async (fn: () => Promise<unknown>) => { setErr(""); try { await fn(); await load(); } catch (x) { setErr((x as Error).message); } };

  return (
    <>
      <button onClick={onBack}>← Register</button>
      <div className="card">
        <h2>{r.title}</h2>
        <p>{r.scenario}</p>
        {r.consequences.length > 0 && (
          <>
            <h4 style={{ marginBottom: 4 }}>If left unaddressed</h4>
            <p className="small muted" style={{ marginTop: 0 }}>{r.context}</p>
            <ul className="small">
              {r.consequences.map((c) => <li key={c.text}>{c.text} <span className="muted">({c.count} of the {c.of} most severe linked findings; from {c.basis.join(", ")})</span></li>)}
            </ul>
          </>
        )}
        <p className="muted small">{r.application} · status <RiskStatus status={r.status} expired={r.acceptance_expired} /> · created by {r.created_by} · methodology {r.methodology}</p>
        <div className="tiles three">
          <div className="tile"><b><Lvl v={r.residual} /></b>Residual risk</div>
          <div className="tile"><b><Lvl v={r.inherent} /></b>Inherent risk</div>
          <div className="tile"><b>{r.confidence}</b>Assessment confidence</div>
        </div>
        {r.clock && clockWhy(r.clock) && <p className="small"><b>Remediation deadline:</b> <ClockPill c={r.clock} /> for {r.clock.source_id}. {clockWhy(r.clock)}</p>}
        {r.review_required && <p className="error">Confidence is Low: complete the application context (exposure, data sensitivity) and evidence, then reassess before treating this as settled.</p>}
        {r.acceptance_expired && <p className="error">The recorded risk acceptance has expired. A new decision is needed.</p>}
        <div className="row">
          {me.can_write && <button onClick={() => act(() => api(`/risks/${id}/reassess`, "POST"))}>Reassess</button>}
          {me.can_decide && !confirmDel && <button className="danger" onClick={() => setConfirmDel(true)}>Delete risk</button>}
        </div>
        {confirmDel && (
          <div className="card">
            <p>Delete this risk? This removes the risk, its decisions, remediation and verification records from the register. A snapshot is kept in the audit log. Jira issues are not closed.</p>
            <div className="row">
              <button className="danger" onClick={async () => {
                try { await api(`/risks/${id}`, "DELETE"); onBack(); } catch (x) { setErr((x as Error).message); setConfirmDel(false); }
              }}>Yes, delete</button>
              <button onClick={() => setConfirmDel(false)}>Keep it</button>
            </div>
          </div>
        )}
        {err && <p className="error">{err}</p>}
      </div>

      <div className="card">
        <h3>How this was rated</h3>
        <table>
          <thead><tr><th>Step</th><th>Points</th><th>Detail</th></tr></thead>
          <tbody>
            {r.rationale.map((s, i) => <tr key={i}><td>{s.step}</td><td>{s.effect > 0 ? `+${s.effect}` : s.effect}</td><td>{s.detail}</td></tr>)}
          </tbody>
        </table>
        <div className="muted small">
          <p><b>How to read the points.</b> Every rating is a score from 1 to 4: Low 1, Medium 2, High 3, Critical 4. The steps add or subtract points and the total is kept between 1 and 4.</p>
          <ul>
            <li><b>Technical severity</b> sets the starting points from the worst open finding: CVSS 9.0 or more is +4 (Critical), 7.0 to 8.9 is +3 (High), 4.0 to 6.9 is +2 (Medium), below 4.0 is +1 (Low). A finding with no CVSS uses the tool's own severity instead.</li>
            <li><b>Threat context</b> is +1 if any open finding is on the CISA known exploited list, otherwise 0.</li>
            <li><b>Exposure</b> is +1 if the application is internet facing, otherwise 0.</li>
            <li><b>Business context</b> is +1 if the application is critical or holds highly sensitive data, -1 if it is both low criticality and low sensitivity, otherwise 0.</li>
            <li>The total of those four (kept between 1 and 4) is the <b>inherent</b> risk, before controls.</li>
            <li><b>Controls</b> take off 1 point in total if at least one validated, in-date control applies, however many there are. The result is the <b>residual</b> risk.</li>
            <li><b>Confidence</b> shows how complete the inputs are. It does not change the rating.</li>
          </ul>
        </div>
        <p className="muted small">Application context: criticality {r.app_context.criticality}, exposure {r.app_context.exposure}, data sensitivity {r.app_context.data_sensitivity}. Edit these on the Applications page.</p>
      </div>

      <div className="card">
        <div className="row"><h3>Linked findings ({r.findings.length})</h3>{me.can_write && !linking && <button onClick={() => setLinking(true)}>Link more findings</button>}</div>
        <p className="muted small">One risk can cover many findings that share a fix, for example several vulnerabilities removed by one Java upgrade. The rating uses the worst open finding. Linking or unlinking re-rates the risk.</p>
        {linking && <LinkFindings r={r} done={() => { setLinking(false); load(); }} />}
        <table>
          <thead><tr><th>CVE</th><th>Component</th><th>CVSS</th><th>KEV</th><th>Fixed in</th><th>State</th>{me.can_write && <th></th>}</tr></thead>
          <tbody>
            {r.findings.map((f) => (
              <tr key={f.id}><td>{f.source_id}</td><td>{f.component} <b>{f.version}</b></td><td>{f.cvss_score ?? f.severity_label}</td>
                <td>{f.kev ? "KEV" : ""}</td><td>{f.fixed_version || "unknown"}</td><td>{f.state.replace(/_/g, " ")}</td>
                {me.can_write && <td>{r.findings.length > 1 && <button onClick={() => act(() => api(`/risks/${id}/findings/${f.id}`, "DELETE"))}>Unlink</button>}</td>}</tr>
            ))}
          </tbody>
        </table>
      </div>

      <Controls r={r} me={me} reload={load} />
      <Decision r={r} me={me} act={act} id={id} />
      <Remediations riskId={id} me={me} reloadRisk={load} />

      <div className="card">
        <h3>Assessment history</h3>
        <table>
          <thead><tr><th>When</th><th>Residual</th><th>Inherent</th><th>Confidence</th><th>Method</th><th>By</th></tr></thead>
          <tbody>{r.assessments.map((a, i) => <tr key={i}><td>{new Date(a.at).toLocaleString()}</td><td><Lvl v={a.residual} /></td><td><Lvl v={a.inherent} /></td><td>{a.confidence}</td><td>{a.methodology}</td><td>{a.actor}</td></tr>)}</tbody>
        </table>
      </div>
    </>
  );
}

function Policy() {
  const [p, setP] = useState<{ pci: { critical: number; high: number }; other: { critical: number; high: number } } | null>(null);
  useEffect(() => { api<typeof p>("/policy").then(setP); }, []);
  if (!p) return null;
  return (
    <details open className="card small">
      <summary><b>How remediation deadlines work (PCI DSS 4.0.1)</b></summary>
      <ul>
        <li><b>Critical:</b> resolved within {p.pci.critical} days of the vendor releasing the fix. This is the PCI SSC's published position.</li>
        <li><b>High:</b> resolved within {p.pci.high} days of the fix being released. This is the company's own timeframe, aligned to the risk ranking; PCI leaves it to the entity.</li>
        <li><b>Everything else:</b> covered by a documented targeted risk analysis (TRA) and company timeframes.</li>
        <li><b>The clock starts when the vendor releases the fix</b>, not when SRIF or a scan first sees the finding. How often scans run does not change it.</li>
        <li><b>No fix available:</b> there is no countdown, but a mitigation must be recorded. <b>A validated mitigating control stops the clock</b>; the finding is flagged Mitigated and the risk is not removed.</li>
        <li>Applications not in PCI scope follow the same tiers: Critical {p.other.critical} days, High {p.other.high} days. Days are set in Admin.</li>
      </ul>
      <p className="muted">Official wording: <a href="https://www.pcisecuritystandards.org/faqs/1597/" target="_blank" rel="noreferrer">PCI SSC FAQ 1597, risk rankings and resolving vulnerabilities</a>, which explains Requirements 6.3.1, 6.3.3 and 11.3.1.</p>
    </details>
  );
}

const PAGE = 25;

function LinkFindings({ r, done }: { r: RiskDetail; done: () => void }) {
  const [rows, setRows] = useState<Finding[]>([]);
  const [kind, setKind] = useState("");
  const [sev, setSev] = useState("");
  const [text, setText] = useState("");  // what is typed; q follows it after a pause so the list is not reloaded on every key
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const [pick, setPick] = useState<Set<number>>(new Set());  // kept across pages and searches
  const [err, setErr] = useState("");
  useEffect(() => { const t = setTimeout(() => setQ(text.trim()), 300); return () => clearTimeout(t); }, [text]);
  useEffect(() => {
    const p = new URLSearchParams({ application_id: String(r.application_id), state: "open", q });
    if (kind) p.set("kind", kind);
    if (sev) p.set("severity", sev);
    api<Finding[]>(`/findings?${p}`).then((x) => { setRows(x); setPage(0); });
  }, [r.application_id, kind, sev, q]);
  const linked = new Set(r.findings.map((f) => f.id));
  const avail = rows.filter((f) => !linked.has(f.id) && !f.duplicate);  // duplicates hidden: the same issue is already listed once
  const pages = Math.max(1, Math.ceil(avail.length / PAGE));
  const shown = avail.slice(page * PAGE, page * PAGE + PAGE);
  const toggle = (id: number) => setPick((s) => { const t = new Set(s); t.has(id) ? t.delete(id) : t.add(id); return t; });
  const allShown = shown.length > 0 && shown.every((f) => pick.has(f.id));
  const togglePage = () => setPick((s) => { const t = new Set(s); shown.forEach((f) => (allShown ? t.delete(f.id) : t.add(f.id))); return t; });
  const save = async () => {
    try { await api(`/risks/${r.id}/findings`, "POST", { finding_ids: [...pick] }); done(); } catch (x) { setErr((x as Error).message); }
  };
  return (
    <div className="card">
      <p><b>Open findings on {r.application} not yet in this risk</b></p>
      <div className="row wrap">
        <input className="grow" value={text} onChange={(e) => setText(e.target.value)} placeholder="Search: CVE or rule, component, title or file" autoFocus />
        <select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All types</option><option value="dependency">Dependencies</option><option value="container">Containers</option>
          <option value="code">Code</option><option value="secret">Secrets</option><option value="misconfig">Misconfiguration</option>
        </select>
        <select value={sev} onChange={(e) => setSev(e.target.value)}>
          <option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option>
          <option value="medium">Medium</option><option value="low">Low</option><option value="unrated">Unrated</option>
        </select>
      </div>
      <table>
        <thead><tr><th><input type="checkbox" title="Select everything on this page" checked={allShown} onChange={togglePage} /></th><th>Finding</th><th>Title</th><th>Where</th><th>Severity</th></tr></thead>
        <tbody>
          {shown.map((f) => (
            <tr key={f.id} className="click" onClick={() => toggle(f.id)}>
              <td><input type="checkbox" checked={pick.has(f.id)} onChange={() => toggle(f.id)} onClick={(e) => e.stopPropagation()} /></td>
              <td>{f.source_id}{f.kev ? " · KEV" : ""}</td>
              <td className="small">{f.title.length > 90 ? f.title.slice(0, 90) + "…" : f.title}</td>
              <td className="brk">{f.component ? `${f.component} ${f.version}` : f.location}</td>
              <td>{f.cvss_score ?? f.severity_label}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {avail.length === 0
        ? <p className="muted small">{q || kind || sev ? "Nothing matches these filters." : "No other open findings on this application."}</p>
        : <div className="row">
            <button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
            <span className="small">{page * PAGE + 1}–{Math.min(avail.length, page * PAGE + PAGE)} of {avail.length}, worst first</span>
            <button disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next</button>
          </div>}
      {err && <p className="error">{err}</p>}
      <div className="row"><button className="primary" disabled={pick.size === 0} onClick={save}>Link {pick.size || ""} selected</button>
        {pick.size > 0 && <button onClick={() => setPick(new Set())}>Clear selection</button>}<button onClick={done}>Cancel</button></div>
    </div>
  );
}

const blankControl = { type: "", description: "", owner: "", evidence: "", last_validated: "", status: "asserted", applies_to: "" };

function Controls({ r, me, reload }: { r: RiskDetail; me: Me; reload: () => void }) {
  const [c, setC] = useState<typeof blankControl | null>(null);
  const [editId, setEditId] = useState<number | null>(null);
  const [err, setErr] = useState("");
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const body = { ...c, last_validated: c!.last_validated || null };
      if (editId) await api(`/controls/${editId}`, "PUT", body); else await api(`/applications/${r.application_id}/controls`, "POST", body);
      setC(null); setEditId(null); setErr(""); reload();
    } catch (x) { setErr((x as Error).message); }
  };
  const set = (k: string, v: string) => setC({ ...c!, [k]: v });
  return (
    <div className="card">
      <div className="row"><h3>Controls on {r.application}</h3>{me.can_write && !c && <button onClick={() => { setEditId(null); setC({ ...blankControl }); }}>Add control</button>}</div>
      <p className="muted small">Controls belong to the application and are shared by its risks. Only a validated control with an owner, evidence, a validation in the last 12 months, and an "applies to" that matches this risk's findings is credited. Credited controls lower residual risk by one level in total (not one each). An asserted control is recorded but not credited. Adding, editing or deleting a control re-rates every risk on this application automatically.</p>
      {c && (
        <form className="grid" onSubmit={save}>
          <label>Type (e.g. WAF, MFA)<input value={c.type} onChange={(e) => set("type", e.target.value)} required /></label>
          <label>Owner<input value={c.owner} onChange={(e) => set("owner", e.target.value)} /></label>
          <label>Status<select value={c.status} onChange={(e) => set("status", e.target.value)}><option>asserted</option><option>validated</option></select></label>
          <label>Applies to<select value={c.applies_to} onChange={(e) => set("applies_to", e.target.value)}>
            <option value="">All finding types</option><option value="dependency">Dependencies only</option><option value="code">Code only</option>
            <option value="secret">Secrets only</option><option value="misconfig">Misconfiguration only</option></select></label>
          <label className="wide">Description<input value={c.description} onChange={(e) => set("description", e.target.value)} /></label>
          <label className="wide">Evidence (link or reference)<input value={c.evidence} onChange={(e) => set("evidence", e.target.value)} /></label>
          <label>Last validated<input type="date" value={c.last_validated} onChange={(e) => set("last_validated", e.target.value)} /></label>
          {err && <p className="error wide">{err}</p>}
          <div className="wide row"><button className="primary">Save</button><button type="button" onClick={() => { setC(null); setEditId(null); }}>Cancel</button></div>
        </form>
      )}
      <table>
        <thead><tr><th>Control</th><th>Owner</th><th>Status</th><th>Applies to</th><th>Last validated</th><th>Credited?</th>{me.can_write && <th></th>}</tr></thead>
        <tbody>
          {r.controls.map((x: Control) => (
            <tr key={x.id}><td>{x.type}<br /><span className="muted small">{x.description}</span></td><td>{x.owner}</td><td>{x.status}</td>
              <td>{x.applies_to || "all"}</td><td>{x.last_validated ?? ""}</td><td>{x.credited ? <span className="pill lvl-Low">yes</span> : <span className="muted small">no: {x.credit_reason}</span>}</td>
              {me.can_write && <td><button onClick={() => { setEditId(x.id); setErr(""); setC({ type: x.type, description: x.description, owner: x.owner, evidence: x.evidence, last_validated: x.last_validated ?? "", status: x.status, applies_to: x.applies_to }); }}>Edit</button> <button onClick={async () => { if (confirm(`Delete control "${x.type}" from ${r.application}? It stops counting for all its risks.`)) { await api(`/controls/${x.id}`, "DELETE"); reload(); } }}>Delete</button></td>}</tr>
          ))}
        </tbody>
      </table>
      {r.controls.length === 0 && <p className="muted small">No controls recorded.</p>}
    </div>
  );
}

function Remediations({ riskId, me, reloadRisk }: { riskId: number; me: Me; reloadRisk: () => void }) {
  const [items, setItems] = useState<Remediation[]>([]);
  const [mode, setMode] = useState("stub");
  const [form, setForm] = useState<{ objective: string; acceptance_criteria: string; complexity: string } | null>(null);
  const [v, setV] = useState<{ id: number; outcome: string; method: string; note: string } | null>(null);
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const load = () => api<{ jira_mode: string; items: Remediation[] }>(`/risks/${riskId}/remediations`).then((d) => { setItems(d.items); setMode(d.jira_mode); });
  useEffect(() => { load(); }, [riskId]);

  const run = async (fn: () => Promise<unknown>) => {
    setErr(""); setNote("");
    try { const r = (await fn()) as { warning?: string } | undefined; if (r?.warning) setNote(r.warning); await load(); reloadRisk(); } catch (x) { setErr((x as Error).message); }
  };

  return (
    <div className="card">
      <div className="row">
        <h3>Remediation</h3>
        <span className={`pill ${mode === "jira" ? "lvl-Low" : "stale"}`}>{mode === "jira" ? "live Jira" : "stub Jira (not configured)"}</span>
        {me.can_write && !form && <button onClick={() => setForm({ objective: "", acceptance_criteria: "", complexity: "" })}>Create Jira work</button>}
      </div>
      {mode === "stub" && <p className="muted small">No Jira is configured, so issues get local SRIF-style keys and nothing is sent anywhere. An admin can add Jira under Admin → Settings.</p>}
      {form && (
        <form className="grid" onSubmit={(e) => { e.preventDefault(); run(async () => { await api(`/risks/${riskId}/remediations`, "POST", form); setForm(null); }); }}>
          <label className="wide">Objective (what must change)<input value={form.objective} onChange={(e) => setForm({ ...form, objective: e.target.value })} required /></label>
          <label className="wide">Acceptance criteria (how we will know)<input value={form.acceptance_criteria} onChange={(e) => setForm({ ...form, acceptance_criteria: e.target.value })} /></label>
          <label>Provisional complexity
            <select value={form.complexity} onChange={(e) => setForm({ ...form, complexity: e.target.value })}>
              <option value="">not set</option><option>R1</option><option>R2</option><option>R3</option><option>R4</option>
            </select>
          </label>
          <div className="wide row"><button className="primary">Create</button><button type="button" onClick={() => setForm(null)}>Cancel</button></div>
        </form>
      )}
      {err && <p className="error">{err}</p>}
      {note && <p className="error">{note}</p>}
      {items.map((m) => (
        <div className="card" key={m.id}>
          <div className="row">
            <b>{m.jira_url ? <a href={m.jira_url} target="_blank" rel="noreferrer">{m.jira_key}</a> : m.jira_key}</b>
            <span className="pill stale">{m.jira_mode === "stub" ? "stub" : "Jira"}</span>
            <span>Jira: {m.jira_status}</span>
            <span className={`pill st-${m.status}`}>{m.status.replace(/_/g, " ")}</span>
            {m.complexity && <span className="muted small">{m.complexity}</span>}
          </div>
          <p>{m.objective}</p>
          {m.acceptance_criteria && <p className="muted small">Acceptance: {m.acceptance_criteria}</p>}
          {me.can_write && (
            <div className="row">
              {m.jira_mode === "jira"
                ? <button onClick={() => run(() => api(`/remediations/${m.id}/sync`, "POST"))}>Sync from Jira</button>
                : <>
                    <span className="small muted">Simulate Jira status:</span>
                    {["To Do", "In Progress", "Done"].map((s) => <button key={s} onClick={() => run(() => api(`/remediations/${m.id}/jira-status`, "POST", { status: s }))}>{s}</button>)}
                  </>}
              {m.status === "awaiting_verification" && me.can_cve && !v && <button className="primary" onClick={() => setV({ id: m.id, outcome: "passed", method: "manual", note: "" })}>Verify…</button>}
            </div>
          )}
          {m.status === "awaiting_verification" && <p className="muted small">The Jira work is Done. This does not close the risk: security must verify the fix.</p>}
          {v?.id === m.id && (
            <form className="grid" onSubmit={(e) => { e.preventDefault(); run(async () => { const r = await api(`/remediations/${m.id}/verify`, "POST", v); setV(null); return r; }); }}>
              <label>Outcome
                <select value={v.outcome} onChange={(e) => setV({ ...v, outcome: e.target.value })}>
                  <option value="passed">passed</option><option value="partially_passed">partially passed</option><option value="failed">failed</option><option value="unable_to_verify">unable to verify</option>
                </select>
              </label>
              <label>Method
                <select value={v.method} onChange={(e) => setV({ ...v, method: e.target.value })}><option>manual</option><option>gitlab</option><option>strix</option></select>
              </label>
              <label className="wide">Evidence (what was checked)<input value={v.note} onChange={(e) => setV({ ...v, note: e.target.value })} required /></label>
              <div className="wide row"><button className="primary">Record verification</button><button type="button" onClick={() => setV(null)}>Cancel</button></div>
            </form>
          )}
          {m.verifications.map((x, i) => (
            <p className="small muted" key={i}>{new Date(x.at).toLocaleString()} · verification <b>{x.outcome.replace(/_/g, " ")}</b> by {x.by} ({x.method}): {x.note}</p>
          ))}
        </div>
      ))}
      {items.length === 0 && !form && <p className="muted small">No remediation work yet.</p>}
    </div>
  );
}

function Decision({ r, me, act, id }: { r: RiskDetail; me: Me; act: (f: () => Promise<unknown>) => void; id: number }) {
  const [d, setD] = useState({ option: "remediate", owner: "", rationale: "", compensating_controls: "", expires_on: "" });
  const set = (k: string, v: string) => setD({ ...d, [k]: v });
  const canAccept = me.role === "admin" || me.role === "cto_ciso";
  return (
    <div className="card">
      <h3>Treatment decision</h3>
      {me.can_write && (
        <form className="grid" onSubmit={(e) => { e.preventDefault(); act(() => api(`/risks/${id}/decisions`, "POST", { ...d, expires_on: d.expires_on || null })); }}>
          <label>Option
            <select value={d.option} onChange={(e) => set("option", e.target.value)}>
              <option>remediate</option><option>mitigate</option><option disabled={!canAccept}>accept</option><option>avoid</option>
            </select>
          </label>
          <label>Risk owner (named person)<input value={d.owner} onChange={(e) => set("owner", e.target.value)} /></label>
          <label>Expiry / review date<input type="date" value={d.expires_on} onChange={(e) => set("expires_on", e.target.value)} /></label>
          <label className="wide">Rationale<input value={d.rationale} onChange={(e) => set("rationale", e.target.value)} /></label>
          <label className="wide">Compensating controls (if relevant)<input value={d.compensating_controls} onChange={(e) => set("compensating_controls", e.target.value)} /></label>
          <div className="wide"><button className="primary">Record decision</button>{!canAccept && <span className="muted small"> Acceptance needs the CISO/CTO role.</span>}</div>
        </form>
      )}
      <table>
        <thead><tr><th>When</th><th>Decision</th><th>Owner</th><th>Recorded by</th><th>Expiry</th><th>Rationale</th><th>Based on</th></tr></thead>
        <tbody>
          {r.decisions.map((x, i) => (
            <tr key={i}><td>{new Date(x.at).toLocaleString()}</td><td><b>{x.option}</b></td><td>{x.owner}</td><td>{x.authority}</td><td>{x.expires_on ?? ""}</td>
              <td>{x.rationale}</td><td className="small muted">{x.basis.residual} residual, {x.basis.confidence} confidence</td></tr>
          ))}
        </tbody>
      </table>
      {r.decisions.length === 0 && <p className="muted small">No decision recorded. High and Critical residual risks should not sit untreated. A decision is needed before the risk can go to the company risk register.</p>}
      {r.decisions.length > 0 && (
        <div style={{ marginTop: 12 }}>
          {r.register
            ? <p className="small">Company risk register: <b>{r.register.url ? <a href={r.register.url} target="_blank" rel="noreferrer">{r.register.key}</a> : r.register.key}</b> {r.register.mode === "stub" && <span className="pill stale">stub</span>} <span className="muted">added by {r.register.by}</span></p>
            : me.can_write && <>
                <button onClick={() => act(() => api(`/risks/${id}/register`, "POST"))}>Add to company risk register</button>
                {r.register_mode === "stub" && <span className="muted small"> Jira is not configured: this creates a local stub entry, not a real register issue.</span>}
              </>}
        </div>
      )}
    </div>
  );
}
