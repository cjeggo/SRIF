import { Rung } from "./api";

export const verdictPill = (r: Rung) => r.verdict === "confirmed" ? "lvl-Critical" : r.verdict === "possible" ? "lvl-High" : r.verdict === "not_confirmed" && r.strength === "strong" ? "lvl-Low" : "stale";
/** The one measure shown for a result: a targeted SAST run gives its own confidence, a sandbox or live test gives the derived evidence strength. Used by the ladder and the Tested column so they cannot disagree. */
export const measureWords = (r: Rung) => r.rung === 1 ? `confidence ${r.confidence}` : `evidence ${r.strength}`;
export const verdictWords = (r: Rung) => (r.verdict === "unable" || (r.verdict === "not_confirmed" && r.strength !== "strong")) && r.rung === 1 ? "read, not confirmed" : ({ confirmed: "exploit path found", possible: "possible attack path", not_confirmed: "no attack path found", unable: "could not conclude" }[r.verdict]);

const TITLES: Record<number, string> = { 1: "SAST result: the source as it is now", 2: "Sandbox: Sandbox DAST attacked a disposable build of the application", 3: "External DAST: a pentest of the deployed system" };

/** The evidence ladder of one finding: what each rung has said, the verdict with the most evidence as the headline, and what to try next. */
export default function Ladder({ ladder, claimedBy }: { ladder: { rungs: Rung[]; headline: Rung | null; sufficient: boolean; next: number }; claimedBy: string }) {
  const by = Object.fromEntries(ladder.rungs.map((r) => [r.rung, r]));
  const h = ladder.headline;
  return (
    <>
      <h4>Evidence ladder</h4>
      <table className="kv"><tbody>
        <tr><td>Claimed</td><td className="small">reported by {claimedBy}</td></tr>
        {[1, 2, 3].map((n) => {
          const r = by[n];
          return (
            <tr key={n}>
              <td>{TITLES[n].split(":")[0]}</td>
              <td className="small">{r ? <><span className={`pill ${verdictPill(r)}`}>{verdictWords(r)}</span> {measureWords(r)}{r.run ? <span className="muted"> · run #{r.run}</span> : null}{r.standins ? <span className="muted"> · {r.standins} stand-in{r.standins > 1 ? "s" : ""}</span> : null}</>
                : <span className="muted">{n === 3 ? "not available yet (External DAST)" : n === 2 ? "not run yet: Testing > Sandbox DAST tries this finding along with everything else" : "not run yet: press Run Targeted Intelligent SAST below"}</span>}
                <br /><span className="muted">{TITLES[n].split(": ")[1]}</span></td>
            </tr>
          );
        })}
      </tbody></table>
      {h && (
        <p className="small muted">{ladder.sufficient ? "Enough to answer the question. Escalate only if the real system differs from what was tested." : "Reading the source cannot prove a vulnerability works. An External DAST test will add stronger evidence; until then this is an opinion from the code."}</p>
      )}
    </>
  );
}
