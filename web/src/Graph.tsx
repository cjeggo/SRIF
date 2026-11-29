import { useEffect, useRef, useState } from "react";
import { api, Application, Finding } from "./api";
import ProductApp from "./ProductApp";

type Colour = "red" | "yellow" | "grey" | "green";
type GNode = {
  name: string; path: string; type: "group" | "repository"; colour: Colour; application: string | null;
  counts: { critical?: number; high?: number; medium?: number; low?: number; kev?: number }; children: GNode[]; repos: string[];
};
type Placed = { n: GNode; x: number; y: number; depth: number; w: number; parent?: Placed };

const FILL: Record<Colour, string> = { red: "var(--red)", yellow: "var(--amber)", grey: "var(--grey)", green: "var(--green)" };
const MEANING: Record<Colour, string> = {
  red: "Critical or high risk", yellow: "Medium risk", green: "Low risk, evidence present", grey: "Not assessed: no evidence yet",
};
const DX = 150, DY = 100, PAD = 80;  // top-down: one column per visible leaf, one row per GitLab level

const labelOf = (n: GNode) => { const t = n.name.length > 20 ? n.name.slice(0, 19) + "…" : n.name; return t + (n.counts.kev ? " ⚑" : ""); };

function layout(root: GNode, closed: Set<string>) {
  const out: Placed[] = [];
  let col = 0;
  const place = (n: GNode, depth: number, parent?: Placed): Placed => {
    const me: Placed = { n, x: 0, y: depth * DY + 30, depth, w: 0, parent };
    out.push(me);
    const kids = closed.has(n.path) ? [] : n.children.map((k) => place(k, depth + 1, me));
    me.x = kids.length ? (kids[0].x + kids[kids.length - 1].x) / 2 : col++ * DX + PAD;
    return me;
  };
  place(root, 0);
  return { placed: out, w: Math.max(...out.map((p) => p.x)) + PAD, h: Math.max(...out.map((p) => p.y)) + 70 };
}

// ponytail: opens fully collapsed (only the first level under the root shows); the user opens what they want
const allClosed = (n: GNode, acc = new Set<string>()): Set<string> => {
  if (n.children.length) acc.add(n.path);
  n.children.forEach((c) => allClosed(c, acc));
  return acc;
};

const lvl = (f: Finding) =>
  f.cvss_score !== null ? (f.cvss_score >= 9 ? "Critical" : f.cvss_score >= 7 ? "High" : f.cvss_score >= 4 ? "Medium" : "Low")
    : ({ CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", MODERATE: "Medium", LOW: "Low" } as Record<string, string>)[f.severity_label.toUpperCase()] ?? "Informational";

const ORDER = ["Critical", "High", "Medium", "Low", "Informational"];  // the API sorts by CVSS, which would bury scanner findings that only have a label

const badge = (c: GNode["counts"]) =>
  [c.critical && `${c.critical}C`, c.high && `${c.high}H`, c.medium && `${c.medium}M`].filter(Boolean).join(" ");

export default function Graph() {
  const [root, setRoot] = useState<GNode | null>(null);
  const [closed, setClosed] = useState<Set<string>>(new Set());
  const [sel, setSel] = useState<GNode | null>(null);
  const [product, setProduct] = useState("");
  const [appId, setAppId] = useState("");
  const [apps, setApps] = useState<Application[]>([]);
  const [err, setErr] = useState("");
  const [fl, setFl] = useState<Finding[] | null>(null);
  const [hideDup, setHideDup] = useState(true);  // same rule as the Findings page: where two sources report one issue, show one copy
  const [v, setV] = useState({ k: 1, x: 0, y: 0 });  // zoom and pan
  const box = useRef<SVGSVGElement>(null);
  const moved = useRef(false);
  const [vw, setVw] = useState(0), [vh, setVh] = useState(0);  // measured size of the drawing area: the tree is centred and fitted to it
  const geo = useRef({ w: 0, vw: 0 });
  const base = (k: number) => (geo.current.vw - geo.current.w * k) / 2;  // x that centres the tree at zoom k; the pan offset is added to it
  useEffect(() => {
    setRoot(null); setSel(null); setV({ k: 1, x: 0, y: 0 });
    api<GNode>(`/graph/tree?${new URLSearchParams({ view: "product", ...(product && { product }), ...(appId && { application_id: appId }) })}`)
      .then((t) => { const c = allClosed(t); c.delete(t.path); setRoot(t); setClosed(c); })
      .catch((x) => setErr((x as Error).message));
  }, [product, appId]);
  useEffect(() => {  // the open findings beneath the selected node, worst first (the API orders by KEV then CVSS)
    setFl(null);
    if (sel?.repos.length) api<Finding[]>(`/findings?${new URLSearchParams({ state: "open", repositories: sel.repos.join(",") })}`).then((r) => setFl([...r].sort((a, b) => ORDER.indexOf(lvl(a)) - ORDER.indexOf(lvl(b)) || Number(b.kev) - Number(a.kev)))).catch(() => setFl([]));
  }, [sel]);
  useEffect(() => { api<Application[]>("/applications").then(setApps); }, []);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const size = () => { setVw(el.clientWidth); setVh(el.clientHeight); };
    const ro = new ResizeObserver(size);
    ro.observe(el);
    size();
    return () => ro.disconnect();
  }, [root]);
  useEffect(() => {  // Esc closes the detail panel
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setSel(null); };
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  useEffect(() => {  // Ctrl or Cmd + scroll (and trackpad pinch) zooms around the pointer; plain scroll still scrolls the page
    const el = box.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const r = el.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      setV((o) => { const k = Math.min(3, Math.max(0.3, o.k * Math.exp(-e.deltaY * 0.01))); return { k, x: px - (px - base(o.k) - o.x) * (k / o.k) - base(k), y: py - (py - o.y) * (k / o.k) }; });
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [root]);

  const lay = root ? layout(root, closed) : null;
  const w = lay?.w ?? 0, h = lay?.h ?? 0;
  geo.current = { w, vw };
  const fitK = () => Math.max(0.15, Math.min(1, vw / w, vh / h));
  // zoom to fit whenever the shape of the tree or the window changes (open or close a node, filter, resize); the user can still zoom and pan after that
  useEffect(() => { if (root && vw && vh) setV({ k: fitK(), x: 0, y: 0 }); }, [root, w, h, vw, vh]);
  if (err) return <p className="error">{err}</p>;
  if (!root || !lay) return <p className="muted">Loading…</p>;
  const { placed } = lay;
  const shown = fl && (hideDup ? fl.filter((f) => !f.duplicate) : fl), nHidden = fl ? fl.filter((f) => f.duplicate).length : 0;
  const toggle = (n: GNode) => {  // a group only opens or closes; only a repository (the last node) opens its findings
    if (n.type === "repository" || !n.children.length) setSel(n);
    else setClosed((s) => { const t = new Set(s); t.has(n.path) ? t.delete(n.path) : t.add(n.path); return t; });
  };
  const zoom = (f: number) => { const r = box.current!.getBoundingClientRect(); setV((o) => { const k = Math.min(3, Math.max(0.3, o.k * f)); return { k, x: r.width / 2 - (r.width / 2 - base(o.k) - o.x) * (k / o.k) - base(k), y: vh / 2 - (vh / 2 - o.y) * (k / o.k) }; }); };
  const fit = () => setV({ k: fitK(), x: 0, y: 0 });
  const pan = (e: React.MouseEvent) => {
    if (e.button !== 0) return;
    const sx = e.clientX, sy = e.clientY, o = v;
    moved.current = false;
    const move = (m: MouseEvent) => {
      if (Math.abs(m.clientX - sx) + Math.abs(m.clientY - sy) > 3) moved.current = true;
      if (moved.current) setV({ k: o.k, x: o.x + m.clientX - sx, y: o.y + m.clientY - sy });
    };
    const up = () => { window.removeEventListener("mousemove", move); window.removeEventListener("mouseup", up); };
    window.addEventListener("mousemove", move);
    window.addEventListener("mouseup", up);
  };

  return (
    <div className="gpage">
      <div className="gbar">
        <h2 style={{ margin: "0 0 4px" }}>Relationships</h2>
        <p className="muted small" style={{ margin: "0 0 8px" }}>
          Each node takes the worst colour of everything beneath it. Click a group to open or close it, or any node to see its detail.
          Drag to move, Ctrl or ⌘ + scroll (or pinch) to zoom. Product comes from the Product field on each application.
          {" "}{(Object.keys(MEANING) as Colour[]).map((c) => <span key={c} style={{ marginRight: 14 }}><span style={{ color: FILL[c] }}>●</span> {MEANING[c]}</span>)}
          <span style={{ marginRight: 14 }}>⚑ On the CISA KEV list (known to be exploited)</span>
          <br />Counts and colours count each issue once: where two sources report the same finding (for example SRIF and GitLab), only one copy is counted. The detail panel does the same by default and can show the duplicates.
        </p>
        <div className="row wrap" style={{ marginBottom: 8 }}>
          <ProductApp apps={apps} product={product} appId={appId} onChange={(p, a) => { setProduct(p); setAppId(a); }} />
          <button onClick={() => setClosed(new Set())}>Expand all</button>
          <button onClick={() => { const c = allClosed(root); c.delete(root.path); setClosed(c); }}>Collapse all</button>
          <button onClick={() => zoom(1.25)} aria-label="Zoom in">+</button>
          <button onClick={() => zoom(0.8)} aria-label="Zoom out">−</button>
          <button onClick={fit}>Fit</button>
          <button onClick={() => setV({ k: 1, x: 0, y: 0 })}>100%</button>
        </div>
      </div>
      <div className="gbody">
        <div className="gview">
          {root.children.length === 0 && <p className="muted" style={{ padding: 16 }}>No applications for this product yet.</p>}
          <svg ref={box} onMouseDown={pan} style={{ width: "100%", height: "100%", display: "block", cursor: "grab", userSelect: "none" }} role="img" aria-label="Relationship tree coloured by risk">
            <g transform={`translate(${base(v.k) + v.x},${v.y}) scale(${v.k})`}>
            {placed.filter((p) => p.parent).map((p) => (
              <path key={"e" + p.n.path} fill="none" stroke="var(--line)" strokeWidth={1.5}
                d={`M${p.parent!.x} ${p.parent!.y} C${p.parent!.x} ${p.parent!.y + DY / 2},${p.x} ${p.y - DY / 2},${p.x} ${p.y}`} />
            ))}
            {placed.map((p) => (
              <g key={p.n.path} transform={`translate(${p.x},${p.y})`} style={{ cursor: "pointer" }} onClick={() => { if (!moved.current) toggle(p.n); }}>
                <circle r={8} fill={FILL[p.n.colour]} stroke={sel?.path === p.n.path ? "var(--fg)" : "none"} strokeWidth={2} />
                {closed.has(p.n.path) && <text y={4} textAnchor="middle" fontSize={11} fill="#fff">+</text>}
                <title>{p.n.path}</title>
                <text y={25} textAnchor="middle" fontSize={13} fill="var(--fg)">{labelOf(p.n)}</text>
                <text y={39} textAnchor="middle" fontSize={10.5} fill="var(--muted)">{badge(p.n.counts)}</text>
                {closed.has(p.n.path) && p.n.repos.length > 0 && <text y={52} textAnchor="middle" fontSize={10.5} fill="var(--muted)">{p.n.repos.length} repos</text>}
              </g>
            ))}
          </g>
        </svg>
        </div>
        {sel && (
        <aside className="gpanel">
          <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}><h3 style={{ margin: 0 }}>{sel.name}</h3><button onClick={() => setSel(null)} aria-label="Close panel">Close (Esc)</button></div>
          <p className="small muted" style={{ margin: "0 0 8px", wordBreak: "break-all" }}>{sel.path}</p>
          <p><span className="pill" style={{ color: FILL[sel.colour] }}>{MEANING[sel.colour]}</span></p>
          {sel.application && <p className="small">Application {sel.application}</p>}
          <p className="small">
            Open findings beneath this node (duplicates counted once): {sel.counts.critical || 0} critical, {sel.counts.high || 0} high, {sel.counts.medium || 0} medium, {sel.counts.low || 0} low
            {sel.counts.kev ? `, ${sel.counts.kev} on the CISA KEV list (⚑)` : ""}.
          </p>
          {fl && nHidden > 0 && (
            <label className="inline" title="Where two sources report the same issue, show one copy. Dependencies keep SRIF (OSV + KEV); code, secrets and misconfiguration keep GitLab, then Semgrep, then Trivy."><input type="checkbox" checked={hideDup} onChange={(e) => setHideDup(e.target.checked)} /> Hide duplicates ({nHidden} duplicate{nHidden === 1 ? "" : "s"})</label>
          )}
          {shown && shown.map((f) => {
            const pkg = f.kind === "dependency" || f.kind === "container";
            return (
              <div key={f.id} className="gitem">
                <div><span className={`pill lvl-${lvl(f)}`}>{lvl(f)}</span>{f.kev && " ⚑"}</div>
                <div><b>{pkg ? `${f.component} ${f.version}` : f.source_id.split(".").slice(-1)[0]}</b>{pkg && <span className="muted small"> {f.cve_id ?? f.source_id}</span>}</div>
                <div className="small muted">{f.title.slice(0, 200)}{!pkg && f.location && <><br />{f.location}</>}</div>
              </div>
            );
          })}
          {shown && shown.length > 0 && <p className="muted small">{shown.length} open finding{shown.length === 1 ? "" : "s"}{hideDup && nHidden > 0 ? `, ${nHidden} duplicate${nHidden === 1 ? "" : "s"} hidden` : ""}, worst first.</p>}
          {fl === null && sel.repos.length > 0 && <p className="muted small">Loading findings…</p>}
        </aside>
        )}
      </div>
    </div>
  );
}
