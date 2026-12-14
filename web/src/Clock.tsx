// One look for a finding's remediation clock everywhere (Findings table, finding card, risk page, Dashboard). See Product Decisions 19.
export type Clock = {
  state: string; tier: string | null; days: number | null; released: string | null; due: string | null; days_left: number | null;
  basis: string; pci: boolean; finding_id?: number; source_id?: string;
};
const day = (d: string) => new Date(d).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
const scope = (c: Clock) => `${c.pci ? "PCI" : "non-PCI"} ${c.tier}`;

export const STAGES: [string, string][] = [
  ["overdue", "Overdue (out of compliance)"], ["due_7", "Due within 7 days"], ["due_14", "Due within 14 days"], ["later", "Due later"],
  ["date_unknown", "Fix available, release date unknown"], ["pending_vendor", "Pending vendor (fixed upstream, no clock yet)"], ["no_fix", "No fix yet (mitigation needed)"], ["mitigated", "Mitigated (clock stopped)"],
];

export function clockWhy(c: Clock): string {
  switch (c.state) {
    case "overdue": case "due_7": case "due_14": case "later":
      return `Earliest consumable release ${day(c.released!)} (${c.basis}). ${c.days} days for ${scope(c)} gives a due date of ${day(c.due!)}. The clock starts when the fix first reached something we can install, not when it was found.`;
    case "date_unknown": return `A fix exists but SRIF could not find when the vendor released it, so no deadline can be counted. Check the vendor's release date. Policy: ${c.days} days for ${scope(c)}.`;
    case "pending_vendor": return "The maintainer has fixed this, but the vendor or distribution we install it from has not released the fix yet. The clock starts when it does, because only then is there something we can deploy.";
    case "no_fix": return "No fix has been released, so there is no countdown. A mitigation must be recorded: link it to a risk that has a validated control.";
    case "mitigated": return `This finding is in a risk with a validated, in-date control, so the clock is stopped${c.due ? ` (it would be due ${day(c.due)})` : ""}. The finding still stands and the risk is not removed.`;
    case "tra": return "Not Critical or High, so it is covered by the company's documented targeted risk analysis and timeframes.";
    case "not_vendor_fix": return "Code, secret and configuration findings have no vendor patch, so the patch deadline does not apply. Fix within company timeframes.";
    default: return "";
  }
}

export function clockLabel(c: Clock): string {
  const n = c.days_left ?? 0;
  return c.state === "overdue" ? `Overdue ${-n}d` : c.state === "due_7" || c.state === "due_14" || c.state === "later" ? `Due in ${n}d`
    : c.state === "date_unknown" ? "Date unknown" : c.state === "pending_vendor" ? "Pending vendor" : c.state === "no_fix" ? "No fix yet" : c.state === "mitigated" ? "Mitigated" : "";
}

const CLS: Record<string, string> = { overdue: "lvl-Critical", due_7: "stale", due_14: "stale", date_unknown: "rs-open", pending_vendor: "rs-open", no_fix: "rs-open", mitigated: "rs-mitigated" };

export function ClockPill({ c }: { c?: Clock }) {
  if (!c || !clockLabel(c)) return <span className="muted">—</span>;
  return c.state === "later" ? <span className="muted small" title={clockWhy(c)}>{clockLabel(c)}</span> : <span className={`pill ${CLS[c.state]}`} title={clockWhy(c)}>{clockLabel(c)}</span>;
}
