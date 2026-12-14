import { Rung } from "./api";

export const verdictPill = (r: Rung) => r.verdict === "confirmed" ? "lvl-Critical" : r.verdict === "possible" ? "lvl-High" : r.verdict === "not_confirmed" && r.strength === "strong" ? "lvl-Low" : "stale";
export const verdictWords = (r: Rung) => ({ confirmed: "confirmed", possible: "possible", not_confirmed: "not confirmed", unable: "unable to conclude" }[r.verdict]);

const TITLES: Record<number, string> = { 1: "Read: AI reads the source as it is now", 2: "Sandbox: an earlier run attacked a disposable build", 3: "Live: a deployed non-production system" };

/** The evidence ladder of one finding: what each rung has said, the verdict with the most evidence as the headline, and what to try next. */
export default function Ladder({ ladder, claimedBy }: { ladder: { rungs: Rung[]; headline: Rung | null; sufficient: boolean; next: number }; claimedBy: string }) {
  const by = Object.fromEntries(ladder.rungs.map((r) => [r.rung, r]));
  const h = ladder.headline;
  return (
    <>
      <h4>Evidence ladder</h4>
      <p style={{ marginTop: 0 }}>
        {h ? <><span className={`pill ${verdictPill(h)}`}>{h.name}: {verdictWords(h)}</span> <span className="muted small">evidence: <b>{h.strength}</b>. {h.text}</span></>
           : <span className="muted small">Only claimed so far (reported by {claimedBy}). Nothing has tried to prove or disprove it.</span>}
      </p>
      <table className="kv"><tbody>
        <tr><td>Claimed</td><td className="small">reported by {claimedBy}</td></tr>
        {[1, 2, 3].filter((n) => n !== 2 || by[2]).map((n) => {  // the sandbox rung is parked: shown only where an earlier run produced it
          const r = by[n];
          return (
            <tr key={n}>
              <td>{TITLES[n].split(":")[0]}</td>
              <td className="small">{r ? <><span className={`pill ${verdictPill(r)}`}>{verdictWords(r)}</span> evidence {r.strength}{r.run ? <span className="muted"> · run #{r.run}</span> : null}{r.standins ? <span className="muted"> · {r.standins} stand-in{r.standins > 1 ? "s" : ""}</span> : null}</>
                : <span className="muted">{n === 3 ? "not available yet (Live pentest)" : "not run: press Run AI code review below"}</span>}
                <br /><span className="muted">{TITLES[n].split(": ")[1]}</span></td>
            </tr>
          );
        })}
      </tbody></table>
      {h && (
        <p className="small muted">{ladder.sufficient ? "Enough to answer the question. Escalate only if the real system differs from what was tested." : "Reading the source cannot prove a vulnerability works. A live test (Live pentest) will add stronger evidence; until then this is an opinion from the code."}</p>
      )}
    </>
  );
}
