import { useEffect, useState } from "react";
import { api } from "./api";

type Host = { slug: string; region: string };
type Cred = { id: number; name: string; provider: string; has_key: boolean; used_by: string[]; created_by: string };
type Entry = {
  id: number; name: string; route: string; model_id: string; endpoint: string; credential_id: number | null; credential: string; has_key: boolean; hosts: Host[]; price_in: number; price_out: number;
  status: string; approved_by: string; approved_at: string | null; approval_note: string; data_allowed: string[]; review_expires: string | null; strix_extra_body: string;
};
type Call = { at: string; entry: string; purpose: string; host: string; tokens: number; cost_usd: number; assessment_id: number | null; outcome: string; note: string };
type Data = { credentials: Cred[]; entries: Entry[]; tasks: Record<string, string>; uses: Record<string, number>; budget: { usd: string; tokens: string }; calls: Call[] };
type Form = { id?: number; name: string; route: string; model_id: string; endpoint: string; credential_id: number | null; hosts: Host[]; price_in: number; price_out: number;
  data_allowed: string[]; approve: boolean; approval_note: string };

const BLANK: Form = { name: "", route: "openrouter", model_id: "", endpoint: "", credential_id: null, hosts: [{ slug: "", region: "EU" }], price_in: 0, price_out: 0, data_allowed: [], approve: false, approval_note: "" };
const ROUTES: Record<string, string> = { anthropic: "Claude API (company licence)", openrouter: "OpenRouter (ZDR, EU or US hosts only)", local: "Local inference" };
const PROVIDER: Record<string, string> = { anthropic: "Claude API", openrouter: "OpenRouter", local: "Local inference" };
const PILL: Record<string, string> = { approved: "lvl-Low", "not approved": "stale", "review expired": "lvl-High" };

/** Admin > Models: which AI models SRIF may call, the conditions enforced on each, which one does what, and the call log (Decision 33). */
export default function Models() {
  const [d, setD] = useState<Data | null>(null);
  const [form, setForm] = useState<Form | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState<Record<number, string>>({});
  const [uses, setUses] = useState<Record<string, number | null>>({});
  const [budget, setBudget] = useState({ usd: "", tokens: "" });
  const [saved, setSaved] = useState("");
  const [cform, setCform] = useState<{ id?: number; name: string; provider: string; api_key: string } | null>(null);
  const load = () => api<Data>("/admin/models").then((x) => { setD(x); setUses(x.uses); setBudget(x.budget); });
  useEffect(() => { load(); }, []);

  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    try {
      await api(form!.id ? `/admin/models/${form!.id}` : "/admin/models", form!.id ? "PUT" : "POST", form);
      setForm(null); load();
    } catch (x) { setErr((x as Error).message); }
  };
  const saveCred = async (e: React.FormEvent) => {
    e.preventDefault(); setErr("");
    try {
      await api(cform!.id ? `/admin/model-credentials/${cform!.id}` : "/admin/model-credentials", cform!.id ? "PUT" : "POST", cform);
      setCform(null); load();
    } catch (x) { setErr((x as Error).message); }
  };
  const revoke = async (en: Entry) => {
    try { await api(`/admin/models/${en.id}`, "PUT", { ...toForm(en), revoke: true }); load(); } catch (x) { setErr((x as Error).message); }
  };
  const test = async (en: Entry) => {
    setMsg((m) => ({ ...m, [en.id]: "Testing…" }));
    try {
      const r = await api<{ ok: boolean; detail: string; reply?: string }>(`/admin/models/${en.id}/test`, "POST");
      setMsg((m) => ({ ...m, [en.id]: (r.ok ? "OK: " : "Failed: ") + r.detail }));
      load();
    } catch (x) { setMsg((m) => ({ ...m, [en.id]: (x as Error).message })); }
  };
  const saveUses = async () => {
    setErr(""); setSaved("");
    try {
      await api("/admin/models-uses", "PUT", { uses, budget_usd: Number(budget.usd), budget_tokens: Number(budget.tokens) });
      setSaved("Saved"); load();
    } catch (x) { setErr((x as Error).message); }
  };

  if (!d) return <p className="muted">Loading…</p>;
  const approved = d.entries.filter((e) => e.status === "approved");
  const set = (k: keyof Form) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setForm({ ...form!, [k]: e.target.value });
  const preview = form && form.route === "openrouter"
    ? JSON.stringify({ provider: { only: form.hosts.map((h) => h.slug).filter(Boolean), zdr: true, data_collection: "deny", allow_fallbacks: false } }) : "";

  return (
    <>
      <h2>Models</h2>
      <p className="muted small">The AI models SRIF may call, and the keys they use. Nothing is sent to a model unless its entry is approved. Claude (company licence) is for SRIF's own steps; OpenRouter is for Strix and vulnerability work and
        is limited to the hosting providers listed on the entry, always with zero data retention and no data collection, in the EU or US only (sign-off: CTO and CISO). API keys are encrypted and never shown again.</p>
      {err && <p className="error">{err}</p>}

      <div className="card">
        <div className="row"><h3>Credentials</h3>{!cform && <button className="primary" onClick={() => setCform({ name: "", provider: "openrouter", api_key: "" })}>Add credential</button>}</div>
        <p className="muted small">One key per provider account, entered once. Models below pick which credential they use, so the key is never repeated.</p>
        <table>
          <thead><tr><th>Name</th><th>Provider</th><th>Key</th><th>Used by</th><th /></tr></thead>
          <tbody>
            {d.credentials.map((c) => (
              <tr key={c.id}>
                <td><b>{c.name}</b></td><td>{PROVIDER[c.provider] ?? c.provider}</td><td>{c.has_key ? "set" : <span className="muted">none</span>}</td>
                <td className="small">{c.used_by.length ? c.used_by.join(", ") : <span className="muted">no model yet</span>}</td>
                <td className="nw"><div className="row" style={{ margin: 0 }}>
                  <button onClick={() => setCform({ id: c.id, name: c.name, provider: c.provider, api_key: "" })}>Replace key</button>
                  <button onClick={() => confirm(`Delete ${c.name}?`) && api(`/admin/model-credentials/${c.id}`, "DELETE").then(load).catch((x) => setErr((x as Error).message))}>Delete</button>
                </div></td>
              </tr>
            ))}
            {d.credentials.length === 0 && <tr><td colSpan={5} className="muted small">No credentials yet. Add the Claude and OpenRouter keys first.</td></tr>}
          </tbody>
        </table>
        {cform && (
          <form className="row wrap" onSubmit={saveCred} style={{ marginTop: 12 }}>
            <input placeholder="Name, e.g. Company OpenRouter" value={cform.name} onChange={(e) => setCform({ ...cform, name: e.target.value })} required maxLength={60} />
            <select value={cform.provider} disabled={!!cform.id} onChange={(e) => setCform({ ...cform, provider: e.target.value })}>
              {Object.entries(PROVIDER).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
            <input type="password" className="grow" autoComplete="new-password" placeholder={cform.id ? "New key (leave empty to keep the stored one)" : cform.provider === "local" ? "Key (optional)" : "API key"}
              value={cform.api_key} onChange={(e) => setCform({ ...cform, api_key: e.target.value })} />
            <button className="primary">Save</button><button type="button" onClick={() => setCform(null)}>Cancel</button>
          </form>
        )}
      </div>

      <div className="card">
        <div className="row"><h3>Models</h3>{!form && <button className="primary" onClick={() => setForm({ ...BLANK, hosts: [{ slug: "", region: "EU" }] })}>Add model</button>}</div>
        <table>
          <thead><tr><th>Name</th><th>Route</th><th>Model</th><th>Allowed hosts</th><th>Credential</th><th>Status</th><th /></tr></thead>
          <tbody>
            {d.entries.map((en) => (
              <tr key={en.id}>
                <td><b>{en.name}</b></td><td className="small">{ROUTES[en.route] ?? en.route}</td><td className="small"><code>{en.model_id}</code></td>
                <td className="small">{en.hosts.length ? en.hosts.map((h) => <div key={h.slug}><code>{h.slug}</code> <span className="pill stale">{h.region}</span></div>) : <span className="muted">n/a</span>}</td>
                <td className="small">{en.credential ? <>{en.credential}{!en.has_key && <span className="muted"> (no key)</span>}</> : <span className="muted">none</span>}</td>
                <td><span className={`pill ${PILL[en.status] ?? "stale"}`}>{en.status}</span>
                  {en.approved_by && <div className="small muted">{en.approved_by}, {en.approval_note}{en.review_expires ? `; review by ${new Date(en.review_expires).toLocaleDateString()}` : ""}</div>}
                  {msg[en.id] && <div className="small">{msg[en.id]}</div>}</td>
                <td className="nw"><div className="row" style={{ margin: 0 }}>
                  <button disabled={en.status !== "approved"} title={en.status === "approved" ? "Send one harmless request" : "Approve the entry first"} onClick={() => test(en)}>Test</button>
                  <button onClick={() => setForm(toForm(en))}>Edit</button>
                  {en.status !== "not approved" && <button onClick={() => confirm(`Revoke approval of ${en.name}? It will stop being usable.`) && revoke(en)}>Revoke</button>}
                  <button onClick={() => confirm(`Delete ${en.name}?`) && api(`/admin/models/${en.id}`, "DELETE").then(load).catch((x) => setErr((x as Error).message))}>Delete</button>
                </div></td>
              </tr>
            ))}
            {d.entries.length === 0 && <tr><td colSpan={7} className="muted small">No models yet.</td></tr>}
          </tbody>
        </table>

        {form && (
          <form onSubmit={save} style={{ marginTop: 12 }}>
            <h3>{form.id ? "Edit model" : "Add model"}</h3>

            <h4 className="sec">1. Which model</h4>
            <div className="grid">
              <label>Name (how SRIF lists it)<input value={form.name} onChange={set("name")} required maxLength={60} placeholder="e.g. Qwen 4-35B" /></label>
              <label>Called through<select value={form.route} onChange={(e) => setForm({ ...form, route: e.target.value, credential_id: null, hosts: e.target.value === "openrouter" ? (form.hosts.length ? form.hosts : [{ slug: "", region: "EU" }]) : [] })}>
                {Object.entries(ROUTES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
              <label>{form.route === "openrouter" ? "Model id on OpenRouter" : form.route === "local" ? "Model name your server uses" : "Model id"}
                <input value={form.model_id} onChange={set("model_id")} required placeholder={form.route === "anthropic" ? "claude-sonnet-5-5" : form.route === "openrouter" ? "qwen/qwen4-35b-a3b" : "the name your server answers to"} /></label>
            </div>
            {form.route === "openrouter" && <p className="small muted">The model id is <b>vendor/model</b>, copied from the model's page on OpenRouter, for example <code>qwen/qwen4-35b-a3b</code>. It is not the host: the host (such as <code>modal/fp8</code>) goes in step 3.</p>}

            <h4 className="sec">2. Which key</h4>
            <div className="grid">
              <label>Credential<select value={form.credential_id ?? ""} onChange={(e) => setForm({ ...form, credential_id: e.target.value ? Number(e.target.value) : null })}>
                <option value="">{form.route === "local" ? "None" : "Pick a credential"}</option>
                {d.credentials.filter((c) => c.provider === form.route).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>
              <label>Endpoint (leave empty unless it is not the provider's standard address)<input value={form.endpoint} onChange={set("endpoint")} placeholder={form.route === "local" ? "http://host:port/v1" : "standard"} /></label>
            </div>
            <p className="small muted">Credentials are added in the panel above, one per provider account. Only credentials for this route are listed.</p>

            {form.route === "openrouter" && (
              <>
                <h4 className="sec">3. Where it may run</h4>
                <p className="small muted">OpenRouter can serve a model from several hosting companies. List the only ones SRIF may use, and say where each runs (EU or US only). Each row is the host's slug, <b>provider/variant</b>, as shown on the model's OpenRouter page under Providers, for example <code>modal/fp8</code> or <code>mistral/nvfp4/eu</code>.</p>
                <div className="row small muted" style={{ margin: "4px 0" }}><span style={{ flex: 1 }}>Hosting provider slug</span><span style={{ width: 70 }}>Region</span><span style={{ width: 74 }} /></div>
                {form.hosts.map((h, i) => (
                  <div className="row" key={i} style={{ margin: "4px 0" }}>
                    <input className="grow" placeholder="provider/variant, e.g. modal/fp8" value={h.slug} onChange={(e) => setForm({ ...form, hosts: form.hosts.map((x, j) => (j === i ? { ...x, slug: e.target.value } : x)) })} />
                    <select value={h.region} onChange={(e) => setForm({ ...form, hosts: form.hosts.map((x, j) => (j === i ? { ...x, region: e.target.value } : x)) })}><option>EU</option><option>US</option></select>
                    <button type="button" onClick={() => setForm({ ...form, hosts: form.hosts.filter((_, j) => j !== i) })}>Remove</button>
                  </div>
                ))}
                <button type="button" onClick={() => setForm({ ...form, hosts: [...form.hosts, { slug: "", region: "EU" }] })}>Add host</button>
                <p className="small muted">What SRIF will send: model <code>{form.model_id || "…"}</code>, restricted to the hosts above. Strix is started with <code>STRIX_LLM=openrouter/{form.model_id || "…"}</code> and <code>LLM_EXTRA_BODY={preview}</code> (SRIF adds zero data retention and no data collection itself).</p>
              </>
            )}

            <h4 className="sec">{form.route === "openrouter" ? "4" : "3"}. Price</h4>
            <div className="row wrap">
              <label className="inline">In (USD per million tokens) <input type="number" step="any" min="0" value={form.price_in} onChange={(e) => setForm({ ...form, price_in: Number(e.target.value) })} style={{ minWidth: 80, width: 90 }} /></label>
              <label className="inline">Out <input type="number" step="any" min="0" value={form.price_out} onChange={(e) => setForm({ ...form, price_out: Number(e.target.value) })} style={{ minWidth: 80, width: 90 }} /></label>
              <span className="small muted">From the model's page. Used for the cost shown in Recent calls and the per-assessment budget.</span>
            </div>

            <h4 className="sec">{form.route === "openrouter" ? "5" : "4"}. Data and approval</h4>
            <div className="row wrap">
              <b className="small">May receive</b>
              {[["source", "Source code"], ["findings", "Vulnerability findings and evidence"]].map(([k, l]) => (
                <label key={k} className="inline"><input type="checkbox" checked={form.data_allowed.includes(k)} onChange={(e) => setForm({ ...form, data_allowed: e.target.checked ? [...form.data_allowed, k] : form.data_allowed.filter((x) => x !== k) })} /> {l}</label>
              ))}
            </div>
            <div className="row">
              <label className="inline"><input type="checkbox" checked={form.approve} onChange={(e) => setForm({ ...form, approve: e.target.checked })} /> Approve this entry (valid for a year)</label>
              {form.approve && <input className="grow" placeholder="Who signed it off and on what conditions, e.g. CTO and CISO: ZDR only, EU or US" value={form.approval_note} onChange={set("approval_note")} maxLength={300} />}
            </div>
            <p className="small muted">Changing the model, its hosts or its credential cancels an existing approval: it has to be signed off again.</p>
            <div className="row"><button className="primary">Save</button><button type="button" onClick={() => setForm(null)}>Cancel</button></div>
          </form>
        )}
      </div>

      <div className="card">
        <h3>What each model does</h3>
        <table>
          <thead><tr><th>Task</th><th>Model</th></tr></thead>
          <tbody>
            {Object.entries(d.tasks).map(([task, label]) => (
              <tr key={task}><td>{label}</td><td>
                <select value={uses[task] ?? ""} onChange={(e) => setUses({ ...uses, [task]: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">Not set</option>{approved.map((en) => <option key={en.id} value={en.id}>{en.name}</option>)}
                </select></td></tr>
            ))}
          </tbody>
        </table>
        <div className="row">
          <label className="inline">Budget per assessment: $<input type="number" step="any" min="0" value={budget.usd} onChange={(e) => setBudget({ ...budget, usd: e.target.value })} style={{ minWidth: 80, width: 90 }} /></label>
          <label className="inline"><input type="number" step="any" min="0" value={budget.tokens} onChange={(e) => setBudget({ ...budget, tokens: e.target.value })} style={{ minWidth: 100, width: 110 }} /> tokens</label>
          <button className="primary" onClick={saveUses}>Save</button>{saved && <span className="muted small">{saved}</span>}
        </div>
      </div>

      <div className="card">
        <h3>Recent calls</h3>
        <p className="muted small">What was called, by whom and what it cost. Prompts and replies are not kept here.</p>
        <table>
          <thead><tr><th>When</th><th>Model</th><th>Purpose</th><th>Host</th><th>Tokens</th><th>Cost</th><th>Result</th></tr></thead>
          <tbody>
            {d.calls.map((c, i) => (
              <tr key={i}><td className="small nw">{new Date(c.at).toLocaleString()}</td><td>{c.entry}</td><td className="small">{c.purpose}{c.assessment_id ? ` #${c.assessment_id}` : ""}</td>
                <td className="small">{c.host}</td><td className="small">{c.tokens}</td><td className="small">${c.cost_usd.toFixed(4)}</td>
                <td className="small"><span className={`pill ${c.outcome === "ok" ? "lvl-Low" : "lvl-High"}`}>{c.outcome}</span>{c.note && <div className="muted">{c.note}</div>}</td></tr>
            ))}
            {d.calls.length === 0 && <tr><td colSpan={7} className="muted small">No calls yet.</td></tr>}
          </tbody>
        </table>
      </div>
      <Spend />
    </>
  );
}

type Spent = { month: string; rows: { model: string; type: string; runs: number; tokens: number; cost: number }[]; total: number; previous: string; previous_total: number };
const usd = (n: number) => `$${n.toFixed(n < 1 ? 4 : 2)}`;

/** Spend by model and type for one calendar month: SRIF's own model calls plus the scans' own cost (Strix reports it). */
function Spend() {
  const [month, setMonth] = useState(new Date().toISOString().slice(0, 7));
  const [s, setS] = useState<Spent | null>(null);
  useEffect(() => { api<Spent>(`/admin/models/spend?month=${month}`).then(setS); }, [month]);
  const csv = () => {
    const lines = ["model,type,calls_or_runs,tokens,cost_usd", ...(s?.rows ?? []).map((r) => `"${r.model}","${r.type}",${r.runs},${r.tokens},${r.cost}`)];
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv" }));
    a.download = `srif-model-spend-${month}.csv`;
    a.click();
  };
  const models = [...new Set(s?.rows.map((r) => r.model))];
  return (
    <div className="card">
      <div className="row"><h3>Spend by model and type</h3>
        <input type="month" value={month} onChange={(e) => e.target.value && setMonth(e.target.value)} />
        <button onClick={csv} disabled={!s?.rows.length}>Download CSV</button></div>
      <p className="muted small">Calendar month. SRIF's own calls are priced from the tokens used and the price set above; scans show Strix's own reported cost (its tokens are not kept). Calls made before a price was set show $0.</p>
      {s && (
        <table>
          <thead><tr><th>Model</th><th>Type</th><th>Calls / runs</th><th>Tokens</th><th>Cost</th></tr></thead>
          <tbody>
            {models.map((m) => (
              <>
                {s.rows.filter((r) => r.model === m).map((r, i) => (
                  <tr key={m + r.type}><td>{i === 0 ? <b>{m}</b> : ""}</td><td>{r.type}</td><td>{r.runs}</td><td className="small">{r.tokens ? r.tokens.toLocaleString() : "—"}</td><td>{usd(r.cost)}</td></tr>
                ))}
                <tr key={m + "sub"}><td /><td className="muted small">{m} total</td><td /><td /><td><b>{usd(s.rows.filter((r) => r.model === m).reduce((a, r) => a + r.cost, 0))}</b></td></tr>
              </>
            ))}
            {s.rows.length === 0 && <tr><td colSpan={5} className="muted small">Nothing was spent in {s.month}.</td></tr>}
            <tr><td colSpan={4}><b>Total {s.month}</b> <span className="muted small">({s.previous}: {usd(s.previous_total)})</span></td><td><b>{usd(s.total)}</b></td></tr>
          </tbody>
        </table>
      )}
    </div>
  );
}

const toForm = (e: Entry): Form => ({ id: e.id, name: e.name, route: e.route, model_id: e.model_id, endpoint: e.endpoint, credential_id: e.credential_id, hosts: e.hosts.length ? e.hosts : e.route === "openrouter" ? [{ slug: "", region: "EU" }] : [],
  price_in: e.price_in, price_out: e.price_out, data_allowed: e.data_allowed, approve: false, approval_note: e.approval_note });
