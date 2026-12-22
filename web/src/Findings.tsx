import { useEffect, useState } from "react";
import FindingCard from "./FindingCard";
import { measureWords, verdictPill, verdictWords } from "./Ladder";
import ProductApp from "./ProductApp";
import { ClockPill } from "./Clock";
import { api, Application, Finding, Me, RefreshSummary } from "./api";
import { Exploitability, ProductFindings, Remediation } from "./FindingViews";

const riskCell = (f: Finding, open: (id: number) => void) => {
  const rs = f.in_risks ?? [];
  if (rs.length === 0) return <span className="muted">—</span>;
  const link = (id: number, text: string, cls: string, title: string) =>
    <a href="#" title={title} onClick={(e) => { e.preventDefault(); e.stopPropagation(); open(id); }}><span className={`pill ${cls}`}>{text}</span></a>;
  if (rs.length > 1) return link(rs[0].id, `${rs.length} risks`, "rs-multi", rs.map((r) => `${r.title} (${r.status})`).join("; "));
  const r = rs[0];
  if (r.expired) return link(r.id, "Acceptance expired", "lvl-Critical", r.title);
  if (r.status === "accepted") return link(r.id, `Accepted${r.expires_on ? ` until ${new Date(r.expires_on).toLocaleDateString()}` : ""}`, "rs-accepted", r.title);
  return link(r.id, r.status.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()), `rs-${r.status}`, r.title);
};

const SEVCLS: Record<string, string> = { critical: "lvl-Critical", high: "lvl-High", medium: "lvl-Medium", low: "lvl-Low" };
const words = (o: string) => o.replace(/_/g, " ");
/** The Tested column: the verdict with the most evidence from the ladder, else the targeted SAST run's own outcome in grey. */
function testedCell(f: Finding) {
  const ev = f.evidence;
  if (ev && ev.state !== "stopped") return <span className="pill lvl-Medium" title={ev.state === "running" ? "SRIF is gathering evidence for this finding now (reading the source, then a sandbox run)." : `Waiting for evidence gathering (${ev.origin === "manual" ? "asked for by a person, goes first" : "automatic"}). Open the finding to see where it stands.`}>{ev.state === "running" ? "Gathering evidence" : "Pending evidence"}</span>;
  const b = f.tested?.best;
  if (b) return <><span className={`pill ${verdictPill(b)}`} title={`${b.name} rung, the result with the most evidence: ${verdictWords(b)}, ${measureWords(b)}. ${b.text} Open the finding for the whole ladder.`}>{b.name}: {verdictWords(b)}</span><br /><span className="muted small">{measureWords(b)}{b.standins ? " · stand-in" : ""}</span></>;
  const r = f.tested?.review;
  if (r?.status && ["queued", "running"].includes(r.status)) return <span className="muted small">reviewing…</span>;
  if (r?.outcome) return <span className="muted small" title={`Targeted Intelligent SAST (source only, not a test): ${words(r.outcome)}, ${r.confidence} confidence`}>targeted SAST: {words(r.outcome)}</span>;
  return <span className="muted" title="Not reviewed">—</span>;
}

function FindingsList({ me, onOpenRisk }: { me: Me; onOpenRisk: (id: number) => void }) {
  const [apps, setApps] = useState<Application[]>([]);
  const [appId, setAppId] = useState("");
  const [product, setProduct] = useState("");
  const [state, setState] = useState("open");
  const [kind, setKind] = useState("");
  const [source, setSource] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [hideDupes, setHideDupes] = useState(false);
  const [riskState, setRiskState] = useState("");
  const [due, setDue] = useState("");
  const [tested, setTested] = useState("");
  const [sevs, setSevs] = useState<Set<string>>(new Set());
  const [q, setQ] = useState("");
  const [rows, setRows] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(0);
  const [msg, setMsg] = useState("");
  const [openId, setOpenId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  const [fresh, setFresh] = useState<Fresh[]>([]);
  const [tick, setTick] = useState(0);  // bumped to reload the current page after a refresh or an edit
  const load = () => setTick((t) => t + 1);
  useEffect(() => {
    let live = true;  // a slow answer for an old filter must not overwrite a newer one
    const p = new URLSearchParams({ state, q, page: String(page), size: String(PAGE) });
    if (hideDupes) p.set("hide_duplicates", "true");
    if (appId) p.set("application_id", appId);
    if (product) p.set("product", product);
    if (kind) p.set("kind", kind);
    if (source) p.set("source", source);
    if (kevOnly) p.set("kev", "true");
    if (riskState) p.set("risk_state", riskState);
    if (due) p.set("due", due);
    if (tested) p.set("tested", tested);
    if (sevs.size) p.set("severity", [...sevs].join(","));
    api<{ total: number; rows: Finding[] }>(`/findings/page?${p}`).then((r) => { if (live) { setRows(r.rows); setTotal(r.total); } });
    return () => { live = false; };
  }, [appId, product, kind, source, state, kevOnly, q, sevs, riskState, due, tested, hideDupes, page, tick]);
  useEffect(() => { api<Application[]>("/applications").then(setApps); }, []);
  useEffect(() => {  // when each application was last synced and refreshed; only asked once a product or application is picked
    if (!product && !appId) { setFresh([]); return; }
    const p = new URLSearchParams(appId ? { application_id: appId } : { product });
    api<Fresh[]>(`/findings/freshness?${p}`).then(setFresh).catch(() => setFresh([]));
  }, [product, appId, tick]);
  useEffect(() => setPage(0), [appId, product, kind, source, state, kevOnly, q, sevs, riskState, due, tested, hideDupes]);

  const needApp = () => { setMsg("Pick a product and an application first (the filters at the top), then try again."); return !appId; };
  const refresh = async () => {
    if (needApp()) return;
    setBusy(true); setMsg("Matching components against OSV and the CISA KEV list…");
    try {
      const s = await api<RefreshSummary>(`/applications/${appId}/findings/refresh`, "POST");
      setMsg(`${s.components_checked} components checked · ${s.created} new · ${s.updated} updated · ${s.no_longer_detected} no longer detected · ${s.kev_hits} known exploited · KEV feed ${s.kev_feed}`);
      load();
    } catch (x) { setMsg((x as Error).message); }
    setBusy(false);
  };

  const shown = rows;
  const pages = Math.max(1, Math.ceil(total / PAGE));

  const importGitlab = async () => {
    if (needApp()) return;
    setBusy(true); setMsg("Reading GitLab's vulnerability report (open and confirmed records only)…");
    try {
      const s = await api<{ created: number; updated: number; no_longer_detected: number; fetched: number; repositories: number }>(`/applications/${appId}/findings/import-gitlab`, "POST");
      setMsg(`GitLab: ${s.fetched} open records in ${s.repositories} repositories · ${s.created} new · ${s.updated} updated · ${s.no_longer_detected} no longer detected`);
      load();
    } catch (x) { setMsg((x as Error).message); }
    setBusy(false);
  };

  return (
    <>
      <div className="row wrap">
        <ProductApp apps={apps} product={product} appId={appId} onChange={(p, a) => { setProduct(p); setAppId(a); }} />
        <select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All types</option>{Object.entries(TYPE).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">All sources</option>{Object.entries(SOURCE).map(([k, v]) => <option key={k} value={k}>{v[0]}</option>)}
        </select>
        <select value={state} onChange={(e) => setState(e.target.value)}>
          <option value="open">Open</option><option value="no_longer_detected">No longer detected</option><option value="false_positive">False positive</option><option value="">Any state</option>
        </select>
        <select value={riskState} onChange={(e) => setRiskState(e.target.value)} title="Where the finding stands in the risk register">
          <option value="">Any risk status</option><option value="none">Not yet in a risk</option><option value="any">In a risk</option><option value="accepted">Risk accepted</option>
        </select>
        <select value={tested} onChange={(e) => setTested(e.target.value)} title="What kind of evidence stands behind the finding beyond the scanner that reported it">
          <option value="">Any evidence</option><option value="any">Has evidence</option><option value="isast">Intelligent SAST</option><option value="targeted">Targeted Intelligent SAST</option><option value="dast">External DAST</option><option value="sandbox">Sandbox DAST</option><option value="pending">Pending evidence</option><option value="none">No evidence yet</option>
        </select>
        <select value={due} onChange={(e) => setDue(e.target.value)} title="Remediation deadline: counted from the earliest date the fix could be installed">
          <option value="">Any deadline</option><option value="running">Clock running</option><option value="soon">Due within 14 days or overdue</option><option value="overdue">Overdue</option><option value="pending">Pending vendor</option><option value="undated">Fix available, date unknown</option><option value="nofix">No fix known</option><option value="changed">Fix newly available (14 days)</option>
        </select>
        <span className="row sevs" role="group" aria-label="Severity">
          <button className={sevs.size === 0 ? "active" : ""} onClick={() => setSevs(new Set())}>All severities</button>
          {SEVS.map(([k, l]) => (
            <button key={k} className={sevs.has(k) ? "active" : ""} aria-pressed={sevs.has(k)}
              onClick={() => setSevs((s) => { const t = new Set(s); t.has(k) ? t.delete(k) : t.add(k); return t; })}>{l}</button>
          ))}
        </span>
        <label className="inline" title="Where two sources report the same issue, show one copy. Dependencies keep SRIF (OSV + KEV); code, secrets and misconfiguration keep GitLab, then Semgrep, then Trivy. The other copy stays visible on the card as 'also reported by'."><input type="checkbox" checked={hideDupes} onChange={(e) => setHideDupes(e.target.checked)} /> Hide duplicates</label>
        <label className="inline"><input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} /> Exploited in the wild only</label>
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE, component or text" />
        {me.can_cve && <button disabled={busy} title={appId ? "Match this application's components against OSV and the CISA KEV list" : "Pick a product and an application first"} onClick={refresh}>Refresh findings</button>}
        {me.can_cve && <button disabled={busy} title={appId ? "Pull the open vulnerabilities GitLab has recorded (Ultimate vulnerability report)" : "Pick a product and an application first"} onClick={importGitlab}>Import from GitLab</button>}
      </div>
      {fresh.length > 0 && <Freshness rows={fresh} />}
      {msg && <p className="muted small">{msg}</p>}
      <details className="card small">
        <summary><b>Where do findings come from, and what do the columns mean?</b></summary>
        <table className="kv"><tbody>
          {Object.entries(SOURCE).map(([k, v]) => <tr key={k}><td className="nw"><b>{v[0]}</b></td><td>{v[2]}</td></tr>)}
          <tr><td className="nw"><b>Tested column</b></td><td>The strongest evidence on the finding, not the highest step: "SAST" is an AI reading of the source, whole-repository (Intelligent SAST) or aimed at this one finding (Targeted Intelligent SAST): an opinion, never proof of safety. "Sandbox" is a result kept from an earlier test run in a disposable build, and "External DAST" is a pentest of the deployed system. "Read, not confirmed" means the source was read and the reading neither found an attack path nor ruled one out. A negative result says what was tried and is never "safe". The finding card shows each step.</td></tr>
          <tr><td className="nw"><b>Risk column</b></td><td>Where the finding stands in the risk register. Blank means it is not in a risk yet (still to triage). Otherwise it shows the risk's status: open, treating, accepted (until the acceptance expires) or avoided. A finding in several risks shows the count. Accepting a risk never hides its findings; they stay visible here.</td></tr>
          <tr><td className="nw"><b>Due column</b></td><td>The remediation deadline for Critical and High dependency and container findings, counted from the earliest day the fix could be installed (not the day it was found). Pending vendor means the maintainer has fixed it but our vendor or distribution has not released it yet, so no clock runs. Amber means due within 14 days, red means overdue. Mitigated means a validated control stops the clock. The finding card explains each one.</td></tr>
          <tr><td className="nw"><b>"also …" tag</b></td><td>The same CVE in the same repository, or the same file and line, was also reported by another source. It is probably the same issue seen twice. Nothing is merged or hidden.</td></tr>
        </tbody></table>
        <p className="muted">A finding that disappears is "no longer detected", never "resolved". Only verification resolves a risk.</p>
      </details>

      <table>
        <thead><tr><th>Finding</th><th>Type</th><th>Where</th><th>Source</th><th title="Critical (9.0+), High (7.0+), Medium (4.0+), Low, from the CVSS score where there is one, otherwise the scanner's own label. The score is in the tooltip and on the finding.">Severity</th><th title="Listed by CISA as exploited in the wild">Exploited</th><th title="The result with the most evidence: External DAST, an earlier sandbox run, or a code review. Hover for detail. A code review alone (source only) shows in grey and is an opinion, not a test.">Tested</th><th title="Where this finding stands in the risk register">Risk</th><th title="Remediation deadline, counted from the earliest date the fix could be installed. Open a finding for the detail.">Due</th><th>Fixed in</th><th>Application / repo</th><th>Seen</th></tr></thead>
        <tbody>
          {shown.map((f) => (
            <tr key={f.id} className={`click ${f.state !== "open" ? "dim" : ""} ${f.state === "false_positive" ? "fp" : ""}`} onClick={() => setOpenId(f.id)}>
              <td className="brk"><b title={f.source_id}>{PKG(f.kind) ? f.source_id : f.source_id.split(".").slice(-1)[0]}</b><br /><span className="muted small clamp" title="Click the row for the full details">{f.title}</span></td>
              <td className="nw">{TYPE[f.kind] ?? f.kind}</td>
              <td className="brk">{PKG(f.kind)
                ? <>{f.component}<br /><b>{f.version}</b> <span className="muted small">{f.kind === "container" ? f.location : f.ecosystem}</span></>
                : <><span className="small">{f.location}</span></>}</td>
              <td className="nw">{SOURCE[f.source]?.[0] ?? f.source}<br /><span className="muted small">{SOURCE[f.source]?.[1] ?? ""}</span>
                {!!f.also_found_by?.length && <><br /><span className="pill stale" title={`Possibly the same issue as one reported by ${f.also_found_by.map((s) => SOURCE[s]?.[0] ?? s).join(", ")}`}>also {f.also_found_by.map((s) => SOURCE[s]?.[0] ?? s).join(", ")}</span></>}</td>
              <td className="nw">{f.suggest_fp && <><span className="pill stale" title={f.suggest_fp}>suggested false positive</span><br /></>}{f.state === "false_positive" && <span className="pill lvl-Critical fpmark" title={f.false_positive ? `Marked by ${f.false_positive.by} on ${new Date(f.false_positive.at).toLocaleString()}: ${f.false_positive.reason}` : ""}>false positive</span>}{f.state !== "false_positive" && <span className={`pill ${SEVCLS[f.severity] ?? "lvl-Informational"}`} title={f.cvss_score !== null ? `CVSS score ${f.cvss_score.toFixed(1)}` : "Severity reported by the scanner (no CVSS score)"}>{f.severity === "unrated" ? "Unrated" : f.severity.charAt(0).toUpperCase() + f.severity.slice(1)}</span>}</td>
              <td className="nw">
                {f.kev
                  ? <span className="pill lvl-Critical" title={`CISA KEV: added ${day(f.kev_detail.added)}, fix due ${day(f.kev_detail.due)}${f.kev_detail.ransomware === "Known" ? ", used in ransomware campaigns" : ""}. ${f.kev_detail.action ?? ""}`}>Yes</span>
                  : <span className="muted" title="Not on the CISA KEV list. This does not mean it cannot be exploited.">—</span>}
              </td>
              <td className="nw small">{testedCell(f)}</td>
              <td className="nw small">{riskCell(f, onOpenRisk)}</td>
              <td className="nw small"><ClockPill c={f.clock} /></td>
              <td className="nw">{PKG(f.kind) ? (f.fixed_version || <span className="muted small">unknown</span>) : <span className="muted small">n/a</span>}</td>
              <td className="brk">{f.application}<br /><span className="muted small">{f.repository.split("/").slice(-1)[0]} · {f.manifest_paths.join(", ")}{f.commit_sha ? ` @${f.commit_sha.slice(0, 8)}` : ""}</span></td>
              <td className="nw small">{new Date(f.first_seen).toLocaleDateString()}<br />{f.state === "open" ? "" : <span className="pill stale" title={f.false_positive ? `Marked by ${f.false_positive.by} on ${new Date(f.false_positive.at).toLocaleString()}: ${f.false_positive.reason}` : undefined}>{f.state.replace(/_/g, " ")}</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {shown.length === 0
        ? <p className="muted">No findings. Pick an application and choose Refresh findings.</p>
        : <div className="row">
            <button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
            <span className="small">{page * PAGE + 1}–{Math.min(total, page * PAGE + PAGE)} of {total}, worst first</span>
            <button disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next</button>
          </div>}
      {openId && <FindingCard canWrite={me.can_write} onChanged={load} id={openId} onClose={() => setOpenId(null)} onOpenRisk={(id) => { setOpenId(null); onOpenRisk(id); }}
        typeLabel={TYPE[rows.find((r) => r.id === openId)?.kind ?? ""] ?? ""} sourceLabel={SOURCE[rows.find((r) => r.id === openId)?.source ?? ""]?.[0] ?? ""} />}
    </>
  );
}

const PAGE = 25;
// Where a finding came from. Dependency findings are SRIF's own matching of the GitLab inventory against advisories.
const SEVS: [string, string][] = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["unrated", "Unrated"]];
const PKG = (k: string) => k === "dependency" || k === "container";
const TYPE: Record<string, string> = { dependency: "Vulnerable dependency", container: "Container image vulnerability", code: "Code issue", secret: "Committed secret", misconfig: "Misconfiguration", exploit: "Proven exploit" };
// [name, short line for the table, what it is and where it comes from (shown in the legend)]
const SOURCE: Record<string, [string, string, string]> = {
  "srif-osv": ["SRIF (OSV + KEV)", "dependency match", "SRIF's own check. It reads the packages and versions declared in each repository's build files (pom.xml, package-lock.json, requirements.txt) and matches them against the OSV advisory database, then flags anything on the CISA known-exploited list. It means: a declared component has a known vulnerability."],
  gitlab: ["GitLab", "vulnerability report", "Imported from GitLab's own vulnerability report, which comes from the scanners in your GitLab pipelines (dependency, container image, code and secret scanning). SRIF brings in only what GitLab still has open. It means: GitLab's scanners found this, and GitLab decides when it is resolved. A GitLab finding with no SRIF twin is normal: GitLab and OSV do not carry the same advisories (OSV has nothing for some old libraries such as c3p0, and is slower on very recent CVEs)."],
  semgrep: ["Semgrep", "pattern scan", "SRIF's on-demand code scan (SAST). It reads a repository's source for insecure patterns. It means: the code contains a risky pattern at this file and line."],
  "strix-sast": ["Intelligent SAST", "intelligent SAST", "An AI reading of the repository's whole source found this weakness (Testing > Intelligent SAST). It means: reading the code found this; it is not a confirmed exploit. A later scan that no longer reports it marks it no longer detected."],
  "strix-app": ["Sandbox DAST", "sandbox attack", "The whole running application was attacked in a disposable sandbox, black box, and kept the proof. Found by Sandbox DAST (Testing > Sandbox DAST). It means: this worked against the sandbox build; whether the real deployment behaves the same depends on the stand-ins listed on the run."],
  trivy: ["Trivy", "secrets / config scan", "SRIF's on-demand scan for committed secrets and Dockerfile or infrastructure misconfiguration (SAST). It means: a credential or an insecure setting is in the repository."],
  "strix-dast": ["External DAST", "pentest", "A penetration test of the deployed system (Testing > External DAST) exploited this and kept the proof. It means: it worked against the real system, as an outsider would see it. It is linked to the application it belongs to, and you can move or remove the link under DSARI > External DAST."],
};

const day = (d?: string) => (d ? new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "n/a");

type Fresh = { id: number; name: string; inventory_sync: string | null; gitlab_import: string | null; refresh: string | null; auto_failed: { at: string; error: string } | null };
const STALE_DAYS = 7;
const age = (at: string | null) => (at ? Math.floor((Date.now() - new Date(at).getTime()) / 86400000) : null);
const isStale = (at: string | null) => (age(at) ?? Infinity) > STALE_DAYS;
const ago = (at: string | null) => (at ? `${day(at)} (${age(at) === 0 ? "today" : `${age(at)}d ago`})` : "never");

// Per application under the filters: when the data behind the findings was last brought up to date, each on its own line, and what to do if it is old.
function Freshness({ rows }: { rows: Fresh[] }) {
  const parts: [keyof Fresh, string, string][] = [["inventory_sync", "Inventory synced", "press Sync from GitLab on the Applications screen (it runs all three steps)"],
    ["gitlab_import", "GitLab findings imported", "choose Import from GitLab"], ["refresh", "Findings refreshed", "choose Refresh findings"]];
  const shown = rows.slice(0, 8);
  return (
    <div className="small card">
      {shown.map((r) => {
        const old = parts.filter(([k]) => isStale(r[k] as string | null));
        return (
          <div key={r.id} style={{ marginBottom: 6 }}>
            <b>{r.name}</b>
            {parts.map(([k, label]) => <div key={k} className="muted">{label}: <span className={isStale(r[k] as string | null) ? "pill stale" : ""}>{ago(r[k] as string | null)}</span></div>)}
            {r.auto_failed && <div><span className="pill lvl-High">Automatic sync failed</span> {day(r.auto_failed.at)}: {r.auto_failed.error}. It retries every hour; the manual buttons still work.</div>}
            {old.length > 0 && <div><b>Out of date (over {STALE_DAYS} days or never).</b> To bring it up to date: {old.map(([, , todo]) => todo).join(", then ")}.</div>}
          </div>
        );
      })}
      {rows.length > shown.length && <div className="muted">…and {rows.length - shown.length} more applications in this product. Pick one to see it.</div>}
    </div>
  );
}


type View = "list" | "exploitability" | "remediation" | "pentest" | "sandbox";

/** Findings and what is known about them: the list, what the testing evidence says, when each fix could be installed, and what pentests found that matched no finding. */
export default function Findings({ me, onOpenRisk }: { me: Me; onOpenRisk: (id: number) => void }) {
  const [view, setView] = useState<View>("list");
  const [apps, setApps] = useState<Application[]>([]);
  const [unlinked, setUnlinked] = useState<Record<string, number>>({});
  useEffect(() => {
    api<Application[]>("/applications").then(setApps).catch(() => undefined);
    api<{ id: number; application_id: number | null; state: string; origin: string }[]>("/product-findings").then((r) => setUnlinked({ pentest: r.filter((x) => !x.application_id && x.state === "open" && x.origin !== "sandbox-dast").length, sandbox: r.filter((x) => !x.application_id && x.state === "open" && x.origin === "sandbox-dast").length })).catch(() => undefined);
  }, [view]);
  const tabs: [View, string][] = [["list", "Findings"], ["exploitability", "Exploitability"], ["remediation", "Remediation"], ["pentest", "External DAST issues"], ["sandbox", "Sandbox DAST issues"]];
  return (
    <>
      <nav className="sub">
        {tabs.map(([v, label]) => <button key={v} className={view === v ? "active" : ""} onClick={() => setView(v)}>{label}{(unlinked[v] ?? 0) > 0 && <span className="pill lvl-High" title="Not linked to an application"> {unlinked[v]}</span>}</button>)}
      </nav>
      {view === "list" && <FindingsList me={me} onOpenRisk={onOpenRisk} />}
      {view === "exploitability" && <Exploitability />}
      {view === "remediation" && <Remediation />}
      {view === "pentest" && <ProductFindings apps={apps} me={me} origin="external-dast" />}
      {view === "sandbox" && <ProductFindings apps={apps} me={me} origin="sandbox-dast" />}
    </>
  );
}
