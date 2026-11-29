// One look for a risk's status everywhere (a separate colour family from severity).
const LABEL: Record<string, string> = { open: "Open", treating: "Treating", accepted: "Accepted", avoided: "Avoided", closed: "Closed" };

export default function RiskStatus({ status, expired, label }: { status: string; expired?: boolean; label?: string }) {
  if (expired) return <span className="pill lvl-Critical">Acceptance expired</span>;
  return <span className={`pill rs-${status}`}>{label ?? LABEL[status] ?? status}</span>;
}
