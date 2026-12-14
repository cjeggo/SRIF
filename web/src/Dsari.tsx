import { useEffect, useState } from "react";
import { Evidence } from "./Assessments";
import Pager, { PAGE_SIZE } from "./Pager";
import { StandIns } from "./RunBlock";
import { api, Application, Assessment, Me } from "./api";
import { productsOf, sameProduct } from "./ProductApp";

type Section = "build" | "apptest" | "exploitability" | "pentest" | "remediation";
const SECTIONS: [Section, string][] = [["build", "Build check"], ["apptest", "Full application test"], ["exploitability", "Exploitability Intelligence"], ["pentest", "Live pentest"], ["remediation", "Remediation Intelligence"]];
const ACTIVE = ["queued", "running"];

const VISION: Record<string, { title: string; vision: string; now: string }> = {
  build: { title: "Build check", vision: "Prove that an application can be built and started from its repository, in a disposable sandbox with no way out, before anything else is tested against it.",
    now: "Parked. SRIF can build simple applications, but a real application needs the exact configuration, services and seed data its team knows, and a model could not reliably work that out (more than a dozen runs against one application)." },
  apptest: { title: "Full application test", vision: "Build the whole application (frontend, backend, identity provider, database, messaging) in the sandbox and have an AI tester attack it from the outside, with no live system touched.",
    now: "Parked. It returns when repositories carry a .srif/plan.json written by someone who knows the application. The developer guide (docs/srif-plan-guide.md) shows how." },
  exploitability: { title: "Exploitability Intelligence", vision: "For one vulnerability, show whether it actually works in this application: read the source, then try it against a running copy, and say how much evidence stands behind the answer.",
    now: "The first step is live: open a finding and press Run AI code review (source only, results on the finding and the Tested column). Trying it against a running copy waits for the application test above; against a live system it will come through Live pentest." },
};

/** Dynamic Security Assessment & Remediation Intelligence. The build-and-attack tabs are parked (decision 2026-12-14): they say what they are for and what is live today. */
export default function Dsari({ me }: { me: Me }) {
  const [section, setSection] = useState<Section>("build");
  const v = VISION[section];
  return (
    <>
      <h2>Dynamic Security Assessment &amp; Remediation Intelligence</h2>
      <p className="muted small">Evidence over assertion. What works today: <b>AI code scan</b> and <b>AI code review of one finding</b> (SAST page), and the <b>Live pentest</b> tab. Building and attacking a whole application in a sandbox is the next step and is parked until applications carry a plan.</p>
      <nav className="sub">
        {SECTIONS.map(([s, label]) => <button key={s} className={section === s ? "active" : ""} onClick={() => setSection(s)}>{label}</button>)}
      </nav>
      {v && <div className="card"><h3>{v.title}</h3><p><b>Vision.</b> {v.vision}</p><p className="muted"><b>Where it is.</b> {v.now}</p></div>}
      {section === "pentest" && <Pentest me={me} />}
      {section === "remediation" && (
        <div className="card"><h3>Remediation Intelligence</h3>
          <p>Separates "the library maintainer has fixed it" from "the vendor has shipped a product release that contains the fix", keeps the upstream, vendor, validation and deployment dates apart, watches vendor releases, and checks a candidate fix against the vulnerable baseline under the same tests.</p>
          <p className="muted small">Not built yet (Phases 4 and 5). Today's Findings page shows the upstream fix version and release date only.</p></div>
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
