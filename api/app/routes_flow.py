"""Remediation (Jira) with verification, and assessment jobs.

Rules from the design: Jira closure moves work to 'awaiting_verification', never straight to resolved (FR-JIRA-07);
repeat requests must not create duplicate tickets (FR-JIRA-05); the API queues assessments but never runs scanners.
"""
from datetime import date
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from . import config, jira, pentest_store, scans
from .auth import ACCEPTERS, SECURITY, WRITERS, audit, current_user, require
from .db import get_db
from .models import Application, Assessment, AssessmentFinding, Decision, ProductFinding, EvidenceArtifact, Finding, ModelCall, Observation, Remediation, Risk, RiskFinding, User, Verification, now
from .routes_risk import reassess

PARKED = ("dynamic", "app-test", "exploit")  # kinds that build and run an application
router = APIRouter()
OUTCOMES = ("passed", "partially_passed", "failed", "unable_to_verify")
OPEN_STATES = ("open", "in_progress", "awaiting_verification")


# ---- remediation ----
def rem_out(m: Remediation, db: Session) -> dict:
    v = db.query(Verification).filter_by(remediation_id=m.id).order_by(Verification.id.desc()).all()
    return {
        "id": m.id, "risk_id": m.risk_id, "objective": m.objective, "acceptance_criteria": m.acceptance_criteria,
        "complexity": m.complexity, "jira_key": m.jira_key, "jira_url": m.jira_url, "jira_status": m.jira_status,
        "jira_mode": m.jira_mode, "status": m.status, "created_by": m.created_by, "created_at": m.created_at, "updated_at": m.updated_at,
        "verifications": [{"at": x.at, "outcome": x.outcome, "method": x.method, "note": x.note, "by": x.by} for x in v],
    }


def apply_jira_status(m: Remediation, status: str, category: str):
    m.jira_status, m.updated_at = status, now()
    if m.status not in ("verified", "failed"):
        m.status = {"done": "awaiting_verification", "indeterminate": "in_progress"}.get(category, "open")


class RemediationIn(BaseModel):
    objective: str
    acceptance_criteria: str = ""
    complexity: str = ""


@router.get("/risks/{risk_id}/remediations")
def list_remediations(risk_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    return {"jira_mode": "jira" if jira.configured() else "stub",
            "items": [rem_out(m, db) for m in db.query(Remediation).filter_by(risk_id=risk_id).order_by(Remediation.id.desc())]}


@router.post("/risks/{risk_id}/remediations", status_code=201)
def create_remediation(risk_id: int, b: RemediationIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    risk = db.get(Risk, risk_id)
    if not risk:
        raise HTTPException(404)
    objective = b.objective.strip()
    if not objective:
        raise HTTPException(422, "an objective is required")
    if b.complexity not in ("", "R1", "R2", "R3", "R4"):
        raise HTTPException(422, "complexity must be R1-R4 or blank")
    dup = [m for m in db.query(Remediation).filter_by(risk_id=risk_id) if m.status in OPEN_STATES and m.objective.strip().lower() == objective.lower()]
    if dup:
        raise HTTPException(409, f"an outstanding remediation with this objective already exists ({dup[0].jira_key})")

    app = db.get(Application, risk.application_id)
    project = app.jira_project or config.get("jira.default_project") or "SRIF"
    findings = db.query(Finding).join(RiskFinding, RiskFinding.finding_id == Finding.id).filter(RiskFinding.risk_id == risk.id).all()
    m = Remediation(risk_id=risk.id, objective=objective, acceptance_criteria=b.acceptance_criteria, complexity=b.complexity, created_by=user.username)
    db.add(m)
    db.flush()
    lines = [f"SRIF risk #{risk.id}: {risk.title}", f"Application: {app.name}", f"Residual risk: {risk.residual} (inherent {risk.inherent}, confidence {risk.confidence})", "",
             f"Objective: {objective}", f"Acceptance criteria: {b.acceptance_criteria or 'not specified'}", "", "Linked findings:"]
    lines += [f"- {f.source_id} {f.component} {f.version}" + (f" (fixed in {f.fixed_version})" if f.fixed_version else "") for f in findings[:50]]
    lines += ["", "Closing this ticket triggers security verification in SRIF; it does not by itself resolve the risk."]
    try:
        issue = jira.create_issue(project, f"[SRIF-{risk.id}] {objective}", "\n".join(lines), m.id)
    except jira.JiraError as e:
        db.rollback()
        raise HTTPException(502, str(e))
    m.jira_mode, m.jira_key, m.jira_url, m.jira_status = issue["mode"], issue["key"], issue["url"], issue["status"]
    if risk.status == "open":
        risk.status = "treating"
    audit(db, user, "remediation.create", f"risk:{risk.id}", {"jira_key": m.jira_key, "mode": m.jira_mode})
    db.commit()
    return rem_out(m, db)


@router.post("/risks/{risk_id}/register", status_code=201)
def add_to_register(risk_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """Log the risk in the company risk register (a Jira project). One risk, one register issue; a repeat is refused."""
    risk = db.get(Risk, risk_id)
    if not risk:
        raise HTTPException(404)
    if risk.register_key:
        raise HTTPException(409, f"already in the company risk register as {risk.register_key}")
    d = db.query(Decision).filter_by(risk_id=risk.id).order_by(Decision.id.desc()).first()
    if not d:
        raise HTTPException(409, "Record a treatment decision first; only decided risks go to the company risk register")
    live = jira.configured()
    project = config.get("jira.risk_register_project")
    if live and not project:
        raise HTTPException(409, "Set the Company Risk Register Project in Admin > Settings first")
    project = project or "RISKREG"  # ponytail: stub-mode placeholder key only; real Jira always needs the setting
    app = db.get(Application, risk.application_id)
    lines = [f"SRIF risk #{risk.id}: {risk.title}", f"Application: {app.name}" + (f" (product {app.product})" if app.product else ""),
             f"Status in SRIF: {risk.status}", f"Residual risk: {risk.residual} (inherent {risk.inherent}, confidence {risk.confidence})"]
    lines += ["", f"Decision: {d.option} by {d.authority}, owner {d.owner or 'not set'}", f"Rationale: {d.rationale or 'not given'}"]
    if d.expires_on:
        lines.append(f"Review/expiry date: {d.expires_on}")
    lines += ["", "Evidence, findings and rating steps stay in SRIF."]
    try:
        issue = jira.create_issue(project, f"[SRIF-{risk.id}] {risk.title}", "\n".join(lines), risk.id)
    except jira.JiraError as e:
        raise HTTPException(502, str(e))
    risk.register_key, risk.register_url, risk.register_mode = issue["key"], issue["url"], issue["mode"]
    risk.registered_by, risk.registered_at = user.username, now()
    audit(db, user, "risk.register", f"risk:{risk.id}", {"key": risk.register_key, "mode": risk.register_mode})
    db.commit()
    return {"key": risk.register_key, "url": risk.register_url, "mode": risk.register_mode}


@router.post("/remediations/{rem_id}/sync")
def sync_remediation(rem_id: int, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    m = db.get(Remediation, rem_id)
    if not m:
        raise HTTPException(404)
    if m.jira_mode == "jira":
        try:
            s = jira.get_status(m.jira_key)
        except jira.JiraError as e:
            raise HTTPException(502, str(e))
        apply_jira_status(m, s["status"], s["category"])
        audit(db, user, "remediation.sync", f"remediation:{m.id}", {"jira_status": m.jira_status})
        db.commit()
    return rem_out(m, db)


class StubStatus(BaseModel):
    status: str


@router.post("/remediations/{rem_id}/jira-status")
def stub_status(rem_id: int, b: StubStatus, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    """Stub mode only: stands in for the Jira webhook so the flow can be exercised without Jira."""
    m = db.get(Remediation, rem_id)
    if not m:
        raise HTTPException(404)
    if m.jira_mode != "stub":
        raise HTTPException(409, "this issue lives in real Jira; change its status there and use Sync")
    if b.status not in jira.CATEGORY:
        raise HTTPException(422, f"status must be one of {', '.join(jira.CATEGORY)}")
    apply_jira_status(m, b.status, jira.CATEGORY[b.status])
    audit(db, user, "remediation.stub_status", f"remediation:{m.id}", {"status": b.status})
    db.commit()
    return rem_out(m, db)


class VerifyIn(BaseModel):
    outcome: str
    method: str = "manual"
    note: str


@router.post("/remediations/{rem_id}/verify")
def verify(rem_id: int, b: VerifyIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    m = db.get(Remediation, rem_id)
    if not m:
        raise HTTPException(404)
    if b.outcome not in OUTCOMES or b.method not in ("manual", "gitlab", "strix"):
        raise HTTPException(422, f"outcome must be one of {', '.join(OUTCOMES)}; method manual, gitlab or strix")
    if not b.note.strip():
        raise HTTPException(422, "verification needs a note describing the evidence")
    if m.status != "awaiting_verification":
        raise HTTPException(409, "verification starts once the Jira work is Done (status is awaiting_verification)")
    db.add(Verification(remediation_id=m.id, outcome=b.outcome, method=b.method, note=b.note.strip(), by=user.username))
    warning = ""
    if b.outcome == "passed":
        m.status = "verified"
    elif b.outcome == "failed":
        m.status = "failed"  # needs a follow-up remediation; the old one stays on record
    m.updated_at = now()

    risk = db.get(Risk, m.risk_id)
    if b.outcome == "passed":
        reassess(db, risk, user)
        still_open = db.query(Finding).join(RiskFinding, RiskFinding.finding_id == Finding.id).filter(RiskFinding.risk_id == risk.id, Finding.state == "open").count()
        pending = [r for r in db.query(Remediation).filter_by(risk_id=risk.id) if r.status in OPEN_STATES]
        if still_open == 0 and not pending:
            risk.status = "closed"
        else:
            warning = f"{still_open} linked finding(s) are still open. Re-sync from GitLab and refresh findings to confirm the fix; the risk stays open until the evidence shows it."
    audit(db, user, "remediation.verify", f"remediation:{m.id}", {"outcome": b.outcome, "method": b.method})
    db.commit()
    return {**rem_out(m, db), "warning": warning, "risk_status": risk.status}


# ---- assessments ----
ACTIVE = ("queued", "running")


def run_costs(db: Session, ids: list[int]) -> dict[int, dict]:
    """What each run cost in USD: the scan (Strix's own figure, read from its saved report) and SRIF's own model calls (tokens x the price set in Admin > Models)."""
    if not ids:
        return {}
    scan = dict(db.execute(text(r"""select assessment_id, sum((substring(content from '"cost":\s*([0-9.eE+-]+),\s*"providers"'))::float)
                                    from evidence_artifacts where assessment_id = any(:ids) and name like '%strix-run.json' group by 1"""), {"ids": ids}).all())
    own = dict(db.query(ModelCall.assessment_id, func.sum(ModelCall.cost_usd)).filter(ModelCall.assessment_id.in_(ids)).group_by(ModelCall.assessment_id).all())
    return {i: {"scan": round(scan.get(i) or 0, 4), "srif": round(own.get(i) or 0, 4), "total": round((scan.get(i) or 0) + (own.get(i) or 0), 4)} for i in ids}


def asm_out(a: Assessment, app_name: str = "", with_log: bool = False) -> dict:
    out = {"id": a.id, "application_id": a.application_id, "application": app_name, "product": a.product, "finding_id": a.finding_id, "target": a.target, "environment": a.environment,
           "profile": a.profile, "kind": a.kind, "status": a.status, "stage": a.stage, "summary": a.summary, "cancel_requested": a.cancel_requested, "runner": a.runner, "initiator": a.initiator,
           "created_at": a.created_at, "started_at": a.started_at, "finished_at": a.finished_at, "config": a.config}
    if with_log:
        out["log"], out["justification"] = a.log, a.justification
    return out


class AssessmentIn(BaseModel):
    target: str = ""  # full application test: empty = SRIF picks the entry repository
    profile: str = ""
    kind: str = "strix"
    justification: str = ""
    try_anyway: bool = False  # dynamic assessment: build even if the pre-build analysis says it cannot start alone


@router.get("/assessment-kinds")
def kinds(_: User = Depends(current_user)):
    return scans.KINDS


@router.get("/applications/{app_id}/scan-repositories")
def scan_repositories(app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    """Projects SRIF has seen for this application (from the GitLab sync): the only repositories a scan may target."""
    return sorted(db.scalars(select(Observation.repository).where(Observation.application_id == app_id).distinct()))


@router.get("/assessment-profiles")
def profiles(_: User = Depends(current_user)):
    return config.profiles()


@router.get("/assessments")
def list_assessments(application_id: int | None = None, kind: str = "", db: Session = Depends(get_db), _: User = Depends(current_user)):
    st = db.query(Assessment, Application.name).outerjoin(Application).filter(or_(Assessment.application_id.is_(None), Application.status == "active"))
    if application_id:
        st = st.filter(Assessment.application_id == application_id)
    if kind:
        st = st.filter(Assessment.kind == kind)
    # each run type counts from 1 on its own tab (the id is one counter shared by every type, so a tab's ids jump around): n = position within its type
    seq = {i: n for i, n in db.query(Assessment.id, func.row_number().over(partition_by=Assessment.kind, order_by=Assessment.id))}
    rows = st.order_by(Assessment.id.desc()).limit(200).all()
    fids = {a.finding_id for a, _ in rows if a.finding_id}
    fnd = {f.id: f for f in db.query(Finding).filter(Finding.id.in_(fids))} if fids else {}
    cost = run_costs(db, [a.id for a, _ in rows])
    return [{**asm_out(a, n or ""), "cost": cost[a.id], "n": seq.get(a.id, a.id), **({"finding": f"{fnd[a.finding_id].cve_id or fnd[a.finding_id].source_id} · {fnd[a.finding_id].component} {fnd[a.finding_id].version}"} if a.finding_id in fnd else {})} for a, n in rows]


@router.get("/assessments/{asm_id}")
def get_assessment(asm_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    a = db.get(Assessment, asm_id)
    if not a:
        raise HTTPException(404)
    app = db.get(Application, a.application_id) if a.application_id else None
    out = asm_out(a, app.name if app else "", with_log=True)
    out["n"] = db.query(Assessment).filter(Assessment.kind == a.kind, Assessment.id <= a.id).count()
    out["cost"] = run_costs(db, [a.id])[a.id]
    if a.kind in ("dynamic", "exploit", "code-review", "app-test", "sandbox-dast") and user.role not in SECURITY:  # Decision 26: the conclusion for everyone, the detail for security roles
        out["log"] = ""
    return out


@router.get("/assessments/{asm_id}/evidence")
def list_evidence(asm_id: int, db: Session = Depends(get_db), _: User = Depends(require(*SECURITY))):
    return [{"id": e.id, "name": e.name, "size": e.size, "sha256": e.sha256, "created_at": e.created_at}
            for e in db.query(EvidenceArtifact).filter_by(assessment_id=asm_id).order_by(EvidenceArtifact.id)]


@router.get("/assessments/{asm_id}/evidence/{ev_id}")
def get_evidence(asm_id: int, ev_id: int, db: Session = Depends(get_db), _: User = Depends(require(*SECURITY))):
    e = db.get(EvidenceArtifact, ev_id)
    if not e or e.assessment_id != asm_id:
        raise HTTPException(404)
    return {"id": e.id, "name": e.name, "sha256": e.sha256, "content": e.content}


@router.post("/applications/{app_id}/assessments", status_code=201)
def launch(app_id: int, b: AssessmentIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    app = db.get(Application, app_id)
    if not app:
        raise HTTPException(404)
    if app.status != "active":
        raise HTTPException(409, "this application is decommissioned")
    if b.kind not in scans.KINDS or b.kind == "strix":  # the live pentest is launched per product, below
        raise HTTPException(422, f"kind must be one of {', '.join(k for k in scans.KINDS if k != 'strix')}")
    if b.kind in PARKED and config.get("dsari.build_tests") != "1":  # ponytail: parked, not removed; the setting brings it back
        raise HTTPException(409, "Building and attacking an application is parked (parked, see docs/srif-plan-guide.md). Switch dsari.build_tests to 1 in settings to bring it back.")
    if b.kind in ("app-test", "sandbox-dast") and not b.target:  # black box, everything of the application: the entry repository is the one that last built, else the first
        seen = scan_repositories(app.id, db)
        last = {r: db.query(func.max(Assessment.id)).filter(Assessment.kind.in_(("dynamic", "exploit")), Assessment.target == r, Assessment.status == "completed").scalar() or 0 for r in seen}
        built = sorted((r for r in seen if last[r]), key=lambda r: -last[r])  # most recently built first
        if not seen:
            raise HTTPException(422, "this application has no repositories yet (run Sync from GitLab first)")
        b.target = (built or seen)[0]
    if b.kind in ("app-test", "sandbox-dast") and db.query(Assessment).filter(Assessment.kind.in_(("app-test", "sandbox-dast")), Assessment.status.in_(ACTIVE)).first():
        raise HTTPException(409, "a sandbox application test is already queued or running (one at a time)")
    if db.query(Assessment).filter(Assessment.target == b.target, Assessment.kind == b.kind, Assessment.status.in_(ACTIVE)).first():
        raise HTTPException(409, "an assessment of this target is already queued or running")
    base = {"kind": b.kind, "target": b.target, "application": app.name, "testing_policy": app.testing_policy,
            "authorised_by": user.username, "authorised_on": str(date.today())}
    if scans.KINDS[b.kind]["target"] == "repository":
        # Read-only: the repository is cloned, scanned and deleted, so no production gate. Only repositories SRIF has seen for this application.
        if b.target not in scan_repositories(app.id, db):
            raise HTTPException(422, "target is not a repository synced for this application (run Sync from GitLab first)")
        env_type, profile, cfg = "repository", "scan", {**base, "max_minutes": {"dynamic": 60, "app-test": 150, "sandbox-dast": 150}.get(b.kind, 20), **({"try_anyway": True} if b.try_anyway and b.kind == "dynamic" else {})}
    else:
        profs = config.profiles()
        if b.profile not in profs:
            raise HTTPException(422, f"profile must be one of {', '.join(profs)}")
        env = next((e for e in app.environments if e.target and e.target == b.target), None)
        if not env:
            raise HTTPException(422, "target is not an approved environment target for this application")
        if env.type == "prod":
            if user.role not in ACCEPTERS:
                raise HTTPException(403, "testing a production target needs CISO/CTO authorisation")
            if not b.justification.strip():
                raise HTTPException(422, "a justification is required for production testing")
        env_type, profile, cfg = env.type, b.profile, {**base, "profile": b.profile, **profs[b.profile], "environment": env.type}
    a = Assessment(application_id=app.id, target=b.target, environment=env_type, profile=profile, kind=b.kind, initiator=user.username,
                   justification=b.justification.strip(), config=cfg)
    db.add(a)
    db.flush()
    audit(db, user, "assessment.launch", f"assessment:{a.id}", {"kind": a.kind, "target": a.target, "profile": a.profile, "environment": a.environment})
    db.commit()
    return asm_out(a, app.name)


class PentestIn(BaseModel):
    product: str
    target: str
    profile: str
    justification: str = ""
    authorised: bool = False  # "I am authorised to test this host"


def _norm_url(u: str) -> str:
    return u.strip().lower().rstrip("/")


@router.post("/pentests", status_code=201)
def launch_pentest(b: PentestIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """Live pentest of a product's running system (Decision 36). The target is typed, so the production gate is decided here:
    only a target that matches a non-production environment of one of the product's applications skips CISO/CTO authorisation."""
    apps = [a for a in db.scalars(select(Application)) if a.product and a.product.lower() == b.product.strip().lower()]
    if not apps:
        raise HTTPException(422, "unknown product")
    u = urlparse(b.target.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise HTTPException(422, "target must be an http(s) URL")
    profs = config.profiles()
    if b.profile not in profs:
        raise HTTPException(422, f"profile must be one of {', '.join(profs)}")
    if not b.authorised:
        raise HTTPException(422, "confirm you are authorised to test this host")
    env = next((e for a in apps for e in a.environments if e.target and _norm_url(e.target) == _norm_url(b.target)), None)
    env_type = env.type if env else "unlisted"  # ponytail: no host deny-list yet; unlisted counts as production-like
    if env_type in ("prod", "unlisted"):
        if user.role not in ACCEPTERS:
            raise HTTPException(403, "this target is production or not a listed environment of the product: CISO/CTO authorisation is needed")
        if not b.justification.strip():
            raise HTTPException(422, "a justification is required for production or unlisted targets")
    target = b.target.strip()
    if db.query(Assessment).filter(Assessment.target == target, Assessment.kind == "strix", Assessment.status.in_(ACTIVE)).first():
        raise HTTPException(409, "a pentest of this target is already queued or running")
    cfg = {"kind": "strix", "target": target, "product": apps[0].product, "profile": b.profile, **profs[b.profile], "environment": env_type,
           "authorised_by": user.username, "authorised_on": str(date.today()), "authorised_host_confirmed": True}
    a = Assessment(product=apps[0].product, target=target, environment=env_type, profile=b.profile, kind="strix", initiator=user.username,
                   justification=b.justification.strip(), config=cfg)
    db.add(a)
    db.flush()
    audit(db, user, "assessment.launch", f"assessment:{a.id}", {"kind": "strix", "product": a.product, "target": a.target, "profile": a.profile, "environment": env_type})
    db.commit()
    return asm_out(a)


def pf_out(p: ProductFinding, apps: dict) -> dict:
    return {"id": p.id, "product": p.product, "title": p.title, "endpoint": p.endpoint, "severity": p.severity_label, "state": p.state, "assessment_id": p.assessment_id,
            "first_seen": p.first_seen, "last_seen": p.last_seen, "application_id": p.application_id, "application": apps.get(p.application_id, ""), "finding_id": p.finding_id,
            "linked_by": p.linked_by, "link_reason": p.link_reason, "detail": p.detail, "false_positive": (p.detail or {}).get("false_positive"), "origin": p.origin, "cvss": p.cvss_score}


@router.get("/product-findings")
def product_findings(product: str = "", assessment_id: int = 0, origin: str = "", db: Session = Depends(get_db), user: User = Depends(current_user)):
    """What External DAST and Sandbox DAST proved that matched no finding, with the application it is linked to (or none: unlinked ones are counted on the dashboard)."""
    apps = {a.id: a.name for a in db.scalars(select(Application))}
    q = db.query(ProductFinding).filter(or_(ProductFinding.application_id.is_(None), ProductFinding.application_id.in_(select(Application.id).where(Application.status == "active")))).order_by(ProductFinding.id.desc())
    if product:
        q = q.filter(ProductFinding.product == product)
    if assessment_id:
        q = q.filter(ProductFinding.assessment_id == assessment_id)
    if origin:
        q = q.filter(ProductFinding.origin == origin)
    return [pf_out(p, apps) for p in q.limit(500)]


class LinkIn(BaseModel):
    application_id: int


class FpIn(BaseModel):
    reason: str


@router.post("/product-findings/{pf_id}/false-positive")
def pf_false_positive(pf_id: int, b: FpIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """The same judgement as on a finding, made from the test tab; the finding it is linked to follows."""
    p = db.get(ProductFinding, pf_id)
    if not p or p.state == "false_positive":
        raise HTTPException(404, "Issue not found, or already a false positive")
    if not b.reason.strip():
        raise HTTPException(422, "A reason is required")
    pentest_store.fp_mark(db, p, user.username, b.reason.strip()[:300])
    audit(db, user, "product_finding.false_positive", f"product_finding:{p.id}", {"reason": b.reason.strip()[:300]})
    db.commit()
    if p.finding_id:
        pentest_store.rerate(db, [p.finding_id])
    return {"ok": True}


@router.delete("/product-findings/{pf_id}/false-positive")
def pf_clear_false_positive(pf_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    p = db.get(ProductFinding, pf_id)
    if not p or p.state != "false_positive":
        raise HTTPException(404, "This issue is not marked as a false positive")
    pentest_store.fp_clear(db, p, user.username)
    audit(db, user, "product_finding.false_positive_cleared", f"product_finding:{p.id}", {})
    db.commit()
    if p.finding_id:
        pentest_store.rerate(db, [p.finding_id])
    return {"ok": True}


@router.post("/product-findings/{pf_id}/link")
def pf_link(pf_id: int, b: LinkIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """A person links (or moves) a product finding to an application. It becomes a normal finding there; a link made earlier is removed."""
    from . import pentest_store
    p, app = db.get(ProductFinding, pf_id), db.get(Application, b.application_id)
    if not p or not app:
        raise HTTPException(404)
    a = db.get(Assessment, p.assessment_id) if p.assessment_id else None
    pentest_store.link(db, p, app.id, user.username, f"linked by {user.username}", urlparse(a.target).hostname if a else "")
    audit(db, user, "product_finding.link", f"product_finding:{p.id}", {"application_id": app.id})
    db.commit()
    return pf_out(p, {app.id: app.name})


@router.post("/product-findings/{pf_id}/unlink")
def pf_unlink(pf_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    from . import pentest_store
    p = db.get(ProductFinding, pf_id)
    if not p:
        raise HTTPException(404)
    pentest_store.unlink(db, p)
    audit(db, user, "product_finding.unlink", f"product_finding:{p.id}")
    db.commit()
    return pf_out(p, {})


@router.get("/assessments/{asm_id}/findings")
def asm_findings(asm_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """What a pentest said about each existing finding it was asked to try."""
    rows = db.query(AssessmentFinding, Finding).join(Finding, Finding.id == AssessmentFinding.finding_id).filter(AssessmentFinding.assessment_id == asm_id).order_by(AssessmentFinding.id)
    return [{"finding_id": f.id, "title": f.title or f.source_id, "component": f.component, "verdict": r.verdict, "confidence": r.confidence, "quote": r.quote, "reasoning": r.reasoning, "model": r.model} for r, f in rows]


@router.post("/assessments/{asm_id}/cancel")
def cancel(asm_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    a = db.get(Assessment, asm_id)
    if not a:
        raise HTTPException(404)
    if a.status not in ACTIVE:
        raise HTTPException(409, f"assessment is already {a.status}")
    if a.status == "queued":
        a.status, a.finished_at = "cancelled", now()
        a.log += "Cancelled before start.\n"
    a.cancel_requested = True  # a running job is stopped by the worker at its next check
    audit(db, user, "assessment.cancel", f"assessment:{a.id}")
    db.commit()
    return asm_out(a)
