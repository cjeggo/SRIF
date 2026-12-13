import { RunSummary } from "./api";

const ACTIVE = ["queued", "running"];

/** Colour for a conclusion: red only for a proven or likely exploit, green only for "prevented", grey for everything weak. */
export const outcomePill = (outcome: string) => outcome.includes("exploitable") && !outcome.startsWith("not_") ? "lvl-Critical" : outcome === "demonstrated_prevented" ? "lvl-Low" : "stale";

/** One Strix test on a finding card: the button, the state, the conclusion with its scope, and why a run stopped. Detail stays on the SAST / DSARI pages. */
export default function RunBlock({ title, note, intro, run, button, where, canRun, disabledWhy, onRun, error }: {
  title: string; note: string; intro: string; run: RunSummary | null; button: string; where: string; canRun: boolean; disabledWhy: string; onRun: () => void; error: string;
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
                <p><span className={`pill ${pill}`}>{c.outcome.replace(/_/g, " ")}</span> <span className="muted small">confidence: {c.confidence}</span></p>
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
