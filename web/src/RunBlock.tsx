import { RunSummary, Standin } from "./api";

const ACTIVE = ["queued", "running"];

/** Colour for a conclusion: red only for a proven or likely exploit, green only for "prevented", grey for everything weak. */
/** What the sandbox was NOT: a base image or build recipe the model substituted. Shown wherever a result is, never hidden behind the scope text. */
export function StandIns({ list }: { list?: Standin[] }) {
  if (!list?.length) return null;
  return (
    <div className="small" style={{ borderLeft: "3px solid #b58900", paddingLeft: 8, margin: "6px 0" }}>
      <b>Stand-in{list.length > 1 ? "s" : ""} in the sandbox</b> <span className="muted">(not the application's real build or runtime; a negative result is capped at low confidence)</span>
      <ul style={{ margin: "2px 0" }}>{list.map((s, i) => <li key={i}>{s.kind === "base_image" ? <>Base image <code>{s.from}</code> was replaced by <code>{s.to}</code>: {s.reason}</> : s.what}{s.by ? <span className="muted"> ({s.by})</span> : null}</li>)}</ul>
    </div>
  );
}

export const outcomePill = (outcome: string) => outcome.includes("exploitable") && !outcome.startsWith("not_") ? "lvl-Critical" : outcome === "demonstrated_prevented" ? "lvl-Low" : "stale";

/** One Strix test on a finding card: the button, the state, the conclusion with its scope, and why a run stopped. Detail stays on the SAST / DSARI pages. */
export default function RunBlock({ title, note, intro, run, button, where, canRun, disabledWhy, onRun, error, showVerdict = true }: {
  title: string; note: string; intro: string; run: RunSummary | null; button: string; where: string; canRun: boolean; disabledWhy: string; onRun: () => void; error: string; showVerdict?: boolean;
}) {
  const c = run?.conclusion;
  const pill = c ? outcomePill(c.outcome) : "stale";
  return (
    <>
      <h4>{title} <span className="muted small">({note})</span></h4>
      {!run && (
        <>
          <p className="small muted" style={{ marginTop: 0 }}>{intro}</p>
          {canRun && <button disabled={!!disabledWhy} title={disabledWhy} onClick={onRun}>{button}</button>}
        </>
      )}
      {run && (
        <>
          {ACTIVE.includes(run.status)
            ? <p className="small">{run.status === "queued" ? "Queued…" : "Running…"} started {new Date(run.created_at).toLocaleString()}.</p>
            : c
            ? <>
                <StandIns list={run.standins} />
                {showVerdict && <p><span className={`pill ${pill}`}>{c.outcome.replace(/_/g, " ")}</span> <span className="muted small">confidence: {c.confidence}</span></p>}
                <p className="small">{c.rationale}</p>
                {run.scope && <details className="small"><summary className="muted">Scope of this result</summary><pre style={{ whiteSpace: "pre-wrap" }}>{run.scope}</pre></details>}
              </>
            : <p className="small error" style={{ whiteSpace: "pre-wrap" }}>{run.status.replace(/_/g, " ")}: no conclusion was produced. {run.reason}</p>}
          <p className="muted small">Run #{run.id}: the brief, log and evidence are on the {where}.</p>
          {canRun && !ACTIVE.includes(run.status) && <button onClick={onRun}>Run again</button>}
        </>
      )}
      {error && <p className="error small">{error}</p>}
    </>
  );
}
