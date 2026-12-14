import { useState } from "react";
import { api, FindingDetail } from "./api";

const STATE: Record<string, string> = { fix_available: "Fix available", pending_vendor: "Pending vendor", no_fix: "No fix known", "": "Not investigated" };
const day = (d?: string | null) => (d ? new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "no date");

/** The finding's remediation history and the override form. Anyone signed in may state the fact; SRIF never overwrites it, clearing hands it back. */
export default function Remediation({ f, onChanged }: { f: FindingDetail; onChanged: () => void }) {
  const [open, setOpen] = useState(false);
  const [state, setState] = useState("fix_available");
  const [released, setReleased] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState("");
  const call = async (method: string, body?: unknown) => {
    setErr("");
    try { await api(`/findings/${f.id}/remediation`, method, body); setOpen(false); setNote(""); onChanged(); } catch (x) { setErr((x as Error).message); }
  };
  return (
    <>
      <h4>Remediation record {f.rem_by && <span className="pill rs-open" title="A person set this; SRIF will not overwrite it">set by {f.rem_by}</span>}</h4>
      {f.rem_events.length === 0 ? <p className="small muted">Not recorded yet.</p> : (
        <ul className="small">
          {f.rem_events.map((e, i) => (
            <li key={i}>{day(e.at)} · <b>{STATE[e.state] ?? e.state}</b>{e.channel && ` (${e.channel})`}{e.released && ` · earliest consumable release ${day(e.released)}`} · <span className="muted">{e.by === "srif" ? e.basis || "SRIF" : e.note}</span></li>
          ))}
        </ul>
      )}
      {!open ? (
        <p className="small">
          <a href="#" onClick={(e) => { e.preventDefault(); setOpen(true); }}>State the remediation fact</a>
          {f.rem_by && <> · <a href="#" onClick={(e) => { e.preventDefault(); call("DELETE"); }}>hand back to SRIF</a></>}
        </p>
      ) : (
        <div className="small">
          <select value={state} onChange={(e) => setState(e.target.value)}>
            {Object.entries(STATE).filter(([k]) => k).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>{" "}
          {state === "fix_available" && <input type="date" value={released} onChange={(e) => setReleased(e.target.value)} title="Earliest date the fix could be installed" />}{" "}
          <input placeholder="Evidence (link or source)" value={note} onChange={(e) => setNote(e.target.value)} style={{ width: "20em" }} />{" "}
          <button disabled={!note.trim()} onClick={() => call("POST", { state, released: released || null, note })}>Save</button>{" "}
          <button className="secondary" onClick={() => setOpen(false)}>Cancel</button>
          {err && <p className="err">{err}</p>}
        </div>
      )}
    </>
  );
}
