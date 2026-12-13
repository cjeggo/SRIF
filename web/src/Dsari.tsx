import { useEffect, useState } from "react";
import { Evidence } from "./Assessments";
import Pager, { PAGE_SIZE } from "./Pager";
import { StandIns } from "./RunBlock";
import ProductApp from "./ProductApp";
import { api, Application, Assessment, Me } from "./api";
import { productsOf, sameProduct } from "./ProductApp";

type Section = "dynamic" | "apptest" | "pentest" | "exploitability" | "remediation";
const SECTIONS: [Section, string][] = [["dynamic", "Build check"], ["apptest", "Full application test"], ["pentest", "Live pentest"], ["exploitability", "Exploitability Intelligence"], ["remediation", "Remediation Intelligence"]];
const ACTIVE = ["queued", "running"];

/** Dynamic Security Assessment & Remediation Intelligence (MVP Phase 2). Only Dynamic Assessment is built; the other two say what is coming. */
export default function Dsari({ me }: { me: Me }) {
  const [section, setSection] = useState<Section>("dynamic");
  return (
    <>
      <h2>Dynamic Security Assessment &amp; Remediation Intelligence</h2>
      <p className="muted small">Evidence over assertion: SRIF builds an application, runs it in a disposable sandbox with no way out, tests it, keeps the evidence and destroys the sandbox.
        <b> Build check</b> proves an application can be built and started. <b>Exploitability Intelligence</b> then attacks the running application for one vulnerability. <b>Live pentest</b> is for a product's real running system.
        Run numbers count from 1 on each tab.</p>
      <nav className="sub">
        {SECTIONS.map(([s, label]) => <button key={s} className={section === s ? "active" : ""} onClick={() => setSection(s)}>{label}</button>)}
      </nav>
      {section === "dynamic" && <Dynamic me={me} />}
      {section === "apptest" && <AppTest me={me} />}
      {section === "pentest" && <Pentest me={me} />}
      {section === "exploitability" && <Exploitability me={me} />}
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
  const [pg, setPg] = useState(0);
  useEffect(() => setPg(0), [prod, appId]);
  const [repos, setRepos] = useState<string[]>([]);
  const [repo, setRepo] = useState("");
  const [err, setErr] = useState("");
  const [tryAnyway, setTryAnyway] = useState(false);

  // ponytail: filtered client-side from the shared 200-row list; add a kind filter to /assessments if runs outgrow it
  const load = () => api<Assessment[]>("/assessments?kind=dynamic").then(setRows);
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
      <p className="small"><b>Does this application build and start?</b> A build check does <b>not</b> assess security today: it proves buildability and startability, which Exploitability tests need first. It builds a repository on the separate execution VM, starts it with its supporting services on a network with no way out, probes it, keeps the evidence here and destroys the sandbox.
        Touches no live system. The plan comes from the repository's <code>.srif/plan.json</code> or its Dockerfile. When models are set up under Models in Admin, one first analyses the repository (what it needs, whether it can start alone) and prepares the plan, and revises it if a start fails; without one SRIF uses its own plan. Builds reach only GitLab and the registries allowed in Admin, over HTTPS through the executor's proxy; every host they try is kept as evidence (egress.json).</p>
      <form className="card row" onSubmit={run}>
        <ProductApp apps={apps} product={prod} appId={appId} onChange={(p, a) => { setProd(p); setAppId(a); }} />
        <select value={repo} onChange={(e) => setRepo(e.target.value)} required disabled={!appId}>
          <option value="">{appId ? "Repository…" : "Pick an application first"}</option>
          {repos.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
        <label className="inline" title="Before building, a model analyses the repository. If it is confident the service cannot start on its own (it needs sibling services, for example), the run stops with the reason. Tick this to build it anyway."><input type="checkbox" checked={tryAnyway} onChange={(e) => setTryAnyway(e.target.checked)} /> Try anyway</label>
        {me.can_cve && <button className="primary" disabled={!appId || !repo}>Run build check</button>}
      </form>
      {err && <p className="error">{err}</p>}
      <table>
        <thead><tr><th>#</th><th>Application / repository</th><th>Stage</th><th>Status</th><th>Result</th><th>Started by</th><th>When</th><th /></tr></thead>
        <tbody>
          {shown.slice(pg * PAGE_SIZE, (pg + 1) * PAGE_SIZE).map((a) => (
            <tr key={a.id} className="click" onClick={() => api<Assessment>(`/assessments/${a.id}`).then(setOpen)}>
              <td title={`run id ${a.id}`}>{a.n ?? a.id}</td>
              <td><b>{a.application}</b><br /><span className="muted small">{a.target}</span></td>
              <td className="small">{ACTIVE.includes(a.status) ? a.stage.replace("_", " ") || "waiting" : ""}</td>
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}{a.cancel_requested && a.status === "running" ? " (cancelling)" : ""}</span></td>
              <td className="small">{a.summary}{Array.isArray(a.config?.standins) && a.config.standins.length > 0 && <> <span className="pill stale" title="The sandbox used stand-ins (a substituted base image or a model-written build recipe). Open the run for what.">stand-in</span></>}</td>
              <td>{a.initiator}</td><td className="small">{new Date(a.created_at).toLocaleString()}</td>
              <td>{me.can_cve && ACTIVE.includes(a.status) && <button onClick={(e) => { e.stopPropagation(); cancel(a.id); }}>Cancel</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Pager total={shown.length} page={pg} onPage={setPg} />
      {shown.length === 0 && <p className="muted">No build checks yet.</p>}
      {open && (
        <div className="card">
          <div className="row"><h3>Build check #{open.n ?? open.id} <span className="muted small">run id {open.id}</span></h3><button onClick={() => setOpen(null)}>Close</button></div>
          <StandIns list={open.config?.standins as never} />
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

/** AI penetration test of a product's running system (Decision 36). It belongs to a product, not an application: a live URL is part of a wider product.
 *  The runner is still a stub; the form and the production gate are real. */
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
      <p className="small">An AI penetration test of a product's running system. Results belong to the <b>product</b>, not to one application. The runner is still a <b>stub</b>: launch, monitor and cancel work but nothing is tested.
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
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}</span>{a.runner === "stub" && <span className="pill stale"> stub</span>}</td>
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
          <details><summary className="small muted">Authorised configuration (immutable snapshot)</summary><pre className="log">{JSON.stringify(open.config, null, 2)}</pre></details>
        </div>
      )}
    </>
  );
}

/** Targeted exploitability tests (launched from a finding). The detail lives here only; the finding shows the conclusion. */
function Exploitability({ me }: { me: Me }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [rows, setRows] = useState<Assessment[]>([]);
  const [open, setOpen] = useState<Assessment | null>(null);
  const [prod, setProd] = useState("");
  const [appId, setAppId] = useState("");
  const [pg, setPg] = useState(0);
  useEffect(() => setPg(0), [prod, appId]);
  const [err, setErr] = useState("");
  const load = () => api<Assessment[]>("/assessments?kind=exploit").then(setRows);
  useEffect(() => { api<Application[]>("/applications").then(setApps); load(); }, []);
  const busy = rows.some((r) => ACTIVE.includes(r.status));
  useEffect(() => {
    if (!busy && !open) return;
    const t = setInterval(() => { load(); if (open) api<Assessment>(`/assessments/${open.id}`).then(setOpen); }, 3000);
    return () => clearInterval(t);
  }, [busy, open?.id]);
  const cancel = async (id: number) => { try { await api(`/assessments/${id}/cancel`, "POST"); load(); } catch (x) { setErr((x as Error).message); } };
  const shown = rows.filter((a) => (!appId || String(a.application_id) === appId) && (!prod || apps.find((x) => x.id === a.application_id)?.product.toLowerCase() === prod.toLowerCase()));
  const concl = open?.config?.conclusion as { outcome: string; confidence: string; rationale: string } | undefined;
  return (
    <>
      <p className="small">Does this vulnerability actually work in this application? Open a finding and press <b>Test exploitability</b>. SRIF builds the application, runs it in a disposable sandbox with no way out, and Strix attacks the <b>running</b> application for that one vulnerability.
        If the application cannot be started the test is <b>refused with the reason</b>; use <b>AI code review</b> on the finding for a source-only opinion (results on the SAST page). The result shows on the finding; the brief, log and evidence stay here.</p>
      <div className="row"><ProductApp apps={apps} product={prod} appId={appId} onChange={(p, a) => { setProd(p); setAppId(a); }} /></div>
      {err && <p className="error">{err}</p>}
      <table>
        <thead><tr><th>#</th><th>Finding</th><th>Application / repository</th><th>Status</th><th>Result</th><th>Started by</th><th>When</th><th /></tr></thead>
        <tbody>
          {shown.slice(pg * PAGE_SIZE, (pg + 1) * PAGE_SIZE).map((a) => (
            <tr key={a.id} className="click" onClick={() => api<Assessment>(`/assessments/${a.id}`).then(setOpen)}>
              <td title={`run id ${a.id}`}>{a.n ?? a.id}</td>
              <td className="small">{a.finding ?? `finding ${a.finding_id ?? "(deleted)"}`}</td>
              <td><b>{a.application}</b><br /><span className="muted small">{a.target}</span></td>
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}</span>{ACTIVE.includes(a.status) && a.stage && <><br /><span className="muted small">{a.stage}</span></>}</td>
              <td className="small">{a.summary}{Array.isArray(a.config?.standins) && a.config.standins.length > 0 && <> <span className="pill stale" title="The sandbox used stand-ins (a substituted base image or a model-written build recipe). Open the run for what.">stand-in</span></>}</td>
              <td>{a.initiator}</td><td className="small">{new Date(a.created_at).toLocaleString()}</td>
              <td>{me.can_cve && ACTIVE.includes(a.status) && <button onClick={(e) => { e.stopPropagation(); cancel(a.id); }}>Cancel</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Pager total={shown.length} page={pg} onPage={setPg} />
      {shown.length === 0 && <p className="muted">No exploitability tests yet.</p>}
      {open && (
        <div className="card">
          <div className="row"><h3>Exploitability test #{open.n ?? open.id} <span className="muted small">run id {open.id}</span></h3><button onClick={() => setOpen(null)}>Close</button></div>
          <p className="small">{open.finding ?? ""} · {open.target}</p>
          <StandIns list={open.config?.standins as never} />
          <p><span className={`pill st-${open.status}`}>{open.status.replace("_", " ")}</span> {open.summary}</p>
          {concl && <p className="small">{concl.rationale}</p>}
          {typeof open.config?.scope === "string" && (
            <div className="small"><b>Scope of this result</b>
              <pre style={{ whiteSpace: "pre-wrap", margin: "4px 0 10px" }}>{open.config.scope}</pre></div>
          )}
          {me.can_cve
            ? <><pre className="log">{open.log || "No output yet."}</pre><Evidence id={open.id} status={open.status} /></>
            : <p className="muted small">The run log, brief and evidence are visible to the security, CISO/CTO and admin roles.</p>}
        </div>
      )}
    </>
  );
}

/** Full application test (Decision 39): the whole application built in the sandbox, attacked black box. Results become findings (source strix-app). Nothing live is touched. */
function AppTest({ me }: { me: Me }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [rows, setRows] = useState<Assessment[]>([]);
  const [open, setOpen] = useState<Assessment | null>(null);
  const [prod, setProd] = useState("");
  const [appId, setAppId] = useState("");
  const [pg, setPg] = useState(0);
  const [err, setErr] = useState("");
  useEffect(() => setPg(0), [prod, appId]);
  const load = () => api<Assessment[]>("/assessments?kind=app-test").then(setRows);
  useEffect(() => { api<Application[]>("/applications").then(setApps); load(); }, []);
  const busy = rows.some((r) => ACTIVE.includes(r.status));
  useEffect(() => {
    if (!busy && !open) return;
    const t = setInterval(() => { load(); if (open) api<Assessment>(`/assessments/${open.id}`).then(setOpen); }, 3000);
    return () => clearInterval(t);
  }, [busy, open?.id]);
  const launch = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    try { const a = await api<Assessment>(`/applications/${appId}/assessments`, "POST", { kind: "app-test" }); await load(); setOpen(await api<Assessment>(`/assessments/${a.id}`)); }
    catch (x) { setErr((x as Error).message); }
  };
  const cancel = async (id: number) => { try { await api(`/assessments/${id}/cancel`, "POST"); load(); } catch (x) { setErr((x as Error).message); } };
  const shown = rows.filter((a) => (!appId || String(a.application_id) === appId) && (!prod || apps.find((x) => x.id === a.application_id)?.product.toLowerCase() === prod.toLowerCase()));
  return (
    <>
      <p className="small"><b>What can an attacker do to this application?</b> SRIF builds the application with the services it needs in a disposable sandbox with no way out, and Strix attacks everything that listens <b>black box</b>: it is given addresses only, never the source. What it proves becomes <b>findings</b> (source Strix, Full application test, type Proven in sandbox) with the request and response as proof.
        <b> Sandbox, nothing live is touched.</b> Stand-ins (a substituted base image, a made-up supporting service) are listed with every result. This is not the <b>Live pentest</b>, which is for a deployed system.</p>
      <form className="card row" onSubmit={launch}>
        <ProductApp apps={apps} product={prod} appId={appId} onChange={(p, a) => { setProd(p); setAppId(a); }} />
        {me.can_cve && <button className="primary" disabled={!appId || busy} title={busy ? "One full application test runs at a time" : ""}>Run full application test</button>}
      </form>
      {err && <p className="error">{err}</p>}
      <table>
        <thead><tr><th>#</th><th>Application / entry repository</th><th>Stage</th><th>Status</th><th>Result</th><th>Started by</th><th>When</th><th /></tr></thead>
        <tbody>
          {shown.slice(pg * PAGE_SIZE, (pg + 1) * PAGE_SIZE).map((a) => (
            <tr key={a.id} className="click" onClick={() => api<Assessment>(`/assessments/${a.id}`).then(setOpen)}>
              <td title={`run id ${a.id}`}>{a.n ?? a.id}</td>
              <td><b>{a.application}</b><br /><span className="muted small">{a.target}</span></td>
              <td className="small">{ACTIVE.includes(a.status) ? a.stage.replace("_", " ") || "waiting" : ""}</td>
              <td><span className={`pill st-${a.status}`}>{a.status.replace("_", " ")}</span></td>
              <td className="small">{a.summary}{Array.isArray(a.config?.standins) && a.config.standins.length > 0 && <> <span className="pill stale" title="The sandbox used stand-ins. Open the run for what.">stand-in</span></>}</td>
              <td>{a.initiator}</td><td className="small">{new Date(a.created_at).toLocaleString()}</td>
              <td>{me.can_cve && ACTIVE.includes(a.status) && <button onClick={(e) => { e.stopPropagation(); cancel(a.id); }}>Cancel</button>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <Pager total={shown.length} page={pg} onPage={setPg} />
      {shown.length === 0 && <p className="muted">No full application tests yet.</p>}
      {open && (
        <div className="card">
          <div className="row"><h3>Full application test #{open.n ?? open.id} <span className="muted small">run id {open.id}</span></h3><button onClick={() => setOpen(null)}>Close</button></div>
          <StandIns list={open.config?.standins as never} />
          <p><span className={`pill st-${open.status}`}>{open.status.replace("_", " ")}</span> {open.summary}</p>
          {typeof open.config?.scope === "string" && (
            <div className="small"><b>Scope of this result</b><pre style={{ whiteSpace: "pre-wrap", margin: "4px 0 10px" }}>{open.config.scope}</pre></div>
          )}
          {me.can_cve
            ? <><pre className="log">{open.log || "No output yet."}</pre><Evidence id={open.id} status={open.status} /></>
            : <p className="muted small">The run log and evidence are visible to the security, CISO/CTO and admin roles.</p>}
        </div>
      )}
    </>
  );
}
