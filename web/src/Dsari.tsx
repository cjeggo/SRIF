import { useEffect, useState } from "react";
import { Evidence } from "./Assessments";
import ProductApp from "./ProductApp";
import { api, Application, Assessment, Me } from "./api";

type Section = "dynamic" | "exploitability" | "remediation";
const SECTIONS: [Section, string][] = [["dynamic", "Dynamic Assessment"], ["exploitability", "Exploitability Intelligence"], ["remediation", "Remediation Intelligence"]];
const ACTIVE = ["queued", "running"];

/** Dynamic Security Assessment & Remediation Intelligence (MVP Phase 2). Only Dynamic Assessment is built; the other two say what is coming. */
export default function Dsari({ me }: { me: Me }) {
  const [section, setSection] = useState<Section>("dynamic");
  return (
    <>
      <h2>Dynamic Security Assessment &amp; Remediation Intelligence</h2>
      <p className="muted small">Evidence over assertion: SRIF builds an application in a disposable sandbox, tests it, keeps the evidence and destroys the sandbox.
        It then establishes whether a vulnerability is actually exploitable, and whether a fix is genuinely available in a release you can install.</p>
      <nav className="sub">
        {SECTIONS.map(([s, label]) => <button key={s} className={section === s ? "active" : ""} onClick={() => setSection(s)}>{label}</button>)}
      </nav>
      {section === "dynamic" && <Dynamic me={me} />}
      {section === "exploitability" && (
        <div className="card"><h3>Exploitability Intelligence</h3>
          <p>Establishes whether a finding is exploitable in its application: is the component present, is the vulnerable code reachable, can attacker input reach it, do the preconditions hold, and do controls prevent it. Conclusions: confirmed exploitable, demonstrated to be prevented, likely, potentially, not currently exploitable on the evidence, or insufficient evidence. A failed exploit attempt is never treated as proof of safety.</p>
          <p className="muted small">Not built yet (Phase 3). It runs on top of Dynamic Assessment.</p></div>
      )}
      {section === "remediation" && (
        <div className="card"><h3>Remediation Intelligence</h3>
          <p>Separates "the library maintainer has fixed it" from "the vendor has shipped a product release that contains the fix", keeps the upstream, vendor, validation and deployment dates apart, watches vendor releases, and checks a candidate fix against the vulnerable baseline under the same tests.</p>
          <p className="muted small">Not built yet (Phases 4 and 5). Today's Findings page shows the upstream fix version and release date only.</p></div>
      )}
    </>
  );
}

function Dynamic({ me }: { me: Me }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [rows, setRows] = useState<Assessment[]>([]);
  const [open, setOpen] = useState<Assessment | null>(null);
  const [prod, setProd] = useState("");
  const [appId, setAppId] = useState("");
  const [repos, setRepos] = useState<string[]>([]);
  const [repo, setRepo] = useState("");
  const [err, setErr] = useState("");
  const [tryAnyway, setTryAnyway] = useState(false);

  // ponytail: filtered client-side from the shared 200-row list; add a kind filter to /assessments if runs outgrow it
  const load = () => api<Assessment[]>("/assessments").then((r) => setRows(r.filter((a) => a.kind === "dynamic")));
  useEffect(() => { api<Application[]>("/applications").then(setApps); load(); }, []);
  useEffect(() => { setRepo(""); if (appId) api<string[]>(`/applications/${appId}/scan-repositories`).then(setRepos); else setRepos([]); }, [appId]);
  const busy = rows.some((r) => ACTIVE.includes(r.status));
  useEffect(() => {
    if (!busy && !open) return;
    const t = setInterval(() => { load(); if (open) api<Assessment>(`/assessments/${open.id}`).then(setOpen); }, 3000);
    return () => clearInterval(t);
  }, [busy, open?.id]);

  const run = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    try {
      const a = await api<Assessment>(`/applications/${appId}/assessments`, "POST", { kind: "dynamic", target: repo, try_anyway: tryAnyway });
      await load(); setOpen(await api<Assessment>(`/assessments/${a.id}`));
    } catch (x) { setErr((x as Error).message); }
  };
  const cancel = async (id: number) => { try { await api(`/assessments/${id}/cancel`, "POST"); load(); } catch (x) { setErr((x as Error).message); } };
  const shown = rows.filter((a) => (!appId || String(a.application_id) === appId) && (!prod || apps.find((x) => x.id === a.application_id)?.product.toLowerCase() === prod.toLowerCase()));

  return (
    <>
      <p className="small">Builds a repository on the separate execution VM, starts it with its supporting services on a network with no way out, probes it, keeps the evidence here and destroys the sandbox.
        Touches no live system. The plan comes from the repository's <code>.srif/plan.json</code> or its Dockerfile. When models are set up under Models in Admin, one first analyses the repository (what it needs, whether it can start alone) and prepares the plan, and revises it if a start fails; without one SRIF uses its own plan. Builds reach only GitLab and the registries allowed in Admin, over HTTPS through the executor's proxy; every host they try is kept as evidence (egress.json).</p>
      <form className="card row" onSubmit={run}>
        <ProductApp apps={apps} product={prod} appId={appId} onChange={(p, a) => { setProd(p); setAppId(a); }} />
        <select value={repo} onChange={(e) => setRepo(e.target.value)} required disabled={!appId}>
          <option value="">{appId ? "Repository…" : "Pick an application first"}</option>
          {repos.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
        <label className="inline" title="Before building, a model analyses the repository. If it is confident the service cannot start on its own (it needs sibling services, for example), the run stops with the reason. Tick this to build it anyway."><input type="checkbox" checked={tryAnyway} onChange={(e) => setTryAnyway(e.target.checked)} /> Try anyway</label>
        {me.can_cve && <button className="primary" disabled={!appId || !repo}>Run</button>}
      </form>
      {err && <p className="error">{err}</p>}
      <table>
        <thead><tr><th>#</th><th>Application / repository</th><th>Stage</th><th>Status</th><th>Result</th><th>Started by</th><th>When</th><th /></tr></thead>
        <tbody>
          {shown.map((a) => (
            <tr key={a.id} className="click" onClick={() => api<Assessment>(`/assessments/${a.id}`).then(setOpen)}>
              <td>{a.id}</td>
              <td><b>{a.application}</b><br /><span className="muted small">{a.target}</span></td>
              <td className="small">{ACTIVE.includes(a.status) ? a.stage.replace("_", " ") || "waiting" : ""}</td>
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}{a.cancel_requested && a.status === "running" ? " (cancelling)" : ""}</span></td>
              <td className="small">{a.summary}</td>
              <td>{a.initiator}</td><td className="small">{new Date(a.created_at).toLocaleString()}</td>
              <td>{me.can_cve && ACTIVE.includes(a.status) && <button onClick={(e) => { e.stopPropagation(); cancel(a.id); }}>Cancel</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {shown.length === 0 && <p className="muted">No dynamic assessments yet.</p>}
      {open && (
        <div className="card">
          <div className="row"><h3>Dynamic assessment #{open.id}</h3><button onClick={() => setOpen(null)}>Close</button></div>
          <p><span className={`pill st-${open.status}`}>{open.status.replace("_", " ")}</span> {open.summary}</p>
          {typeof open.config?.scope === "string" && (
            <div className="small"><b>Scope of this result</b> <span className="muted">(what was real, what was a stand-in, what was not assessed; visible to everyone)</span>
              <pre style={{ whiteSpace: "pre-wrap", margin: "4px 0 10px" }}>{open.config.scope}</pre></div>
          )}
          {me.can_cve
            ? <><pre className="log">{open.log || "No output yet."}</pre><Evidence id={open.id} status={open.status} /></>
            : <p className="muted small">The run log and evidence are visible to the security, CISO/CTO and admin roles.</p>}
        </div>
      )}
    </>
  );
}
