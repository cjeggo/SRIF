"""Decommissioning an application: a soft delete. Nothing is removed (findings, risks, decisions, assessments and evidence stay for audit); the application drops out of every
list, scan, sync and automatic evidence. Reversible until a hard delete in Admin (later; it waits for the evidence-retention decision)."""
from .models import Application, Assessment, EvidenceRequest, Finding, Risk, now

ACTIVE = ("queued", "running")


def decommission(db, a: Application, who: str, reason: str) -> dict:
    """Mark it, stop everything in flight for it. Returns the counts for the audit log."""
    a.status, a.decommissioned_at, a.decommissioned_by, a.decommission_reason = "decommissioned", now(), who, reason.strip()
    cancelled = stopped = 0
    for x in db.query(Assessment).filter(Assessment.application_id == a.id, Assessment.status.in_(ACTIVE)):
        if x.status == "queued":
            x.status, x.finished_at = "cancelled", now()
            x.log = (x.log or "") + "Cancelled: the application was decommissioned.\n"
        else:
            x.cancel_requested = True  # takes effect between steps, as for any cancel
        cancelled += 1
    for r in db.query(EvidenceRequest).filter(EvidenceRequest.application_id == a.id, EvidenceRequest.state.in_(ACTIVE)):
        r.state, r.stop_reason, r.updated_at = "stopped", "the application was decommissioned", now()
        stopped += 1
    return {"reason": a.decommission_reason, "open_findings": db.query(Finding).filter_by(application_id=a.id, state="open").count(),
            "open_risks": db.query(Risk).filter(Risk.application_id == a.id, Risk.status != "avoided").count(), "assessments_cancelled": cancelled, "evidence_requests_stopped": stopped}


def reinstate(a: Application) -> None:
    """Back to active. Findings were never changed, so they are simply visible again; the next sync refreshes them and their clocks run on from their own dates."""
    a.status, a.decommissioned_at, a.decommissioned_by, a.decommission_reason = "active", None, "", ""
