import re
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session, defer

from . import config, cve, cvss, deadline, enrich, fixdate, gitlab, gitlab_vulns, jira, ladder, pentest_store
from . import findings as fnd
from . import risk as meth
from .auth import ACCEPTERS, SECURITY, WRITERS, audit, current_user, require
from .consequence import app_context, consequence
from .db import get_db
from .models import (Application, EvidenceRequest, Assessment, AssessmentFinding, AuditEvent, Control, Decision, Finding, Remediation, RemediationEvent, Risk, RiskAssessment, RiskFinding, User,
                     Verification, now)

router = APIRouter()
OPTIONS = {"remediate": "treating", "mitigate": "treating", "accept": "accepted", "avoid": "avoided"}


def finding_out(f: Finding, app_name: str) -> dict:
    return {
        "id": f.id, "application_id": f.application_id, "application": app_name, "source": f.source, "source_id": f.source_id,
        "cve_id": f.cve_id, "vuln_ids": f.vuln_ids, "title": f.title, "ecosystem": f.ecosystem, "component": f.component,
        "version": f.version, "fixed_version": deadline.fix_version(f), "repository": f.repository, "manifest_paths": f.manifest_paths,
        "commit_sha": f.commit_sha, "kind": f.kind, "location": f.location, "cvss_score": f.cvss_score, "severity_label": f.severity_label, "kev": f.kev,
        "kev_date_added": f.kev_date_added, "kev_detail": f.kev_detail or {}, "state": f.state, "false_positive": (f.detail or {}).get("false_positive"), "first_seen": f.first_seen, "last_seen": f.last_seen,
        "observed_at": f.observed_at, "rem_state": f.rem_state, "rem_channel": f.rem_channel, "rem_evidence": f.rem_evidence or [], "rem_by": f.rem_by, "severity": bucket(f),
    }


def clocks(db: Session, fs: list[Finding]) -> dict[int, dict]:
    """Remediation clock per finding id. A finding stops its clock ("mitigated") only if it is linked to a risk AND its application has a validated, in-date control that applies to it."""
    today = date.today()
    apps = {a.id: a for a in db.query(Application).filter(Application.id.in_({f.application_id for f in fs}))} if fs else {}
    covers: dict[int, list[str]] = {}
    for c in db.query(Control).filter(Control.application_id.in_(list(apps))) if apps else []:
        if meth.control_state(_cdict(c), today)[0]:
            covers.setdefault(c.application_id, []).append(c.applies_to)
    linked = {x for (x,) in db.query(RiskFinding.finding_id).filter(RiskFinding.finding_id.in_([f.id for f in fs]))} if fs else set()
    return {f.id: deadline.clock(f, bucket(f), apps[f.application_id].pci_scope,
                                 f.id in linked and any(k in ("", f.kind) for k in covers.get(f.application_id, [])), today) for f in fs}


def _fdict(f: Finding, proof: str | None = None) -> dict:
    return {"proof": proof, "kind": f.kind, "source_id": f.source_id, "component": f.component, "cvss_score": f.cvss_score, "severity_label": f.severity_label,
            "kev": f.kev, "state": f.state, "observed_at": f.observed_at}


def _cdict(c: Control) -> dict:
    return {"type": c.type, "status": c.status, "owner": c.owner, "evidence": c.evidence, "last_validated": c.last_validated, "applies_to": c.applies_to}


def control_out(c: Control, kinds: set | None = None) -> dict:
    ok, reason = meth.control_state(_cdict(c), date.today(), kinds)
    return {"applies_to": c.applies_to, "id": c.id, "application_id": c.application_id, "type": c.type, "description": c.description, "owner": c.owner,
            "evidence": c.evidence, "last_validated": c.last_validated, "status": c.status, "credited": ok, "credit_reason": reason}


def reassess(db: Session, risk: Risk, user: User, only_if_changed: bool = False) -> Risk:
    app = db.get(Application, risk.application_id)
    fs = db.query(Finding).join(RiskFinding, RiskFinding.finding_id == Finding.id).filter(RiskFinding.risk_id == risk.id).all()
    cs = db.query(Control).filter_by(application_id=app.id).all()
    res = meth.assess({"criticality": app.criticality, "exposure": app.exposure, "data_sensitivity": app.data_sensitivity},
                      [_fdict(f, _proof(db, f)) for f in fs], [_cdict(c) for c in cs], date.today())
    if only_if_changed and (risk.inherent, risk.residual, risk.confidence) == (res["inherent"], res["residual"], res["confidence"]):
        return risk  # no history row when a control change did not move the rating
    risk.inherent, risk.residual, risk.confidence = res["inherent"], res["residual"], res["confidence"]
    risk.review_required, risk.rationale, risk.methodology, risk.updated_at = res["review_required"], res["steps"], meth.VERSION, now()
    db.add(RiskAssessment(risk_id=risk.id, methodology=meth.VERSION, inherent=risk.inherent, residual=risk.residual,
                          confidence=risk.confidence, rationale=res["steps"], actor=user.username))
    return risk


def risk_row(r: Risk, app_name: str, n_findings: int, accept_expiry: date | None = None) -> dict:
    return {"id": r.id, "application_id": r.application_id, "application": app_name, "title": r.title, "inherent": r.inherent,
            "residual": r.residual, "confidence": r.confidence, "review_required": r.review_required, "status": r.status,
            "findings": n_findings, "updated_at": r.updated_at,
            "acceptance_expired": bool(r.status == "accepted" and accept_expiry and accept_expiry < date.today())}


# ---- findings ----
def bucket(f: Finding) -> str:
    """critical | high | medium | low | unrated. CVSS decides when present, otherwise the tool's own severity label."""
    s = f.cvss_score
    if s is not None:
        return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
    label = {"moderate": "medium"}.get((f.severity_label or "").lower(), (f.severity_label or "").lower())
    return label if label in ("critical", "high", "medium", "low") else "unrated"


def _overlap_key(f: Finding):
    """What makes two findings from different sources "possibly the same": same CVE in the same repo (packages), or same file:line (code, secrets, IaC)."""
    if f.cve_id and f.kind in ("dependency", "container"):
        return ("cve", f.application_id, f.repository, f.kind, f.cve_id)
    if f.kind in ("code", "secret", "misconfig") and f.location and not f.location.endswith(":0"):
        return ("loc", f.application_id, f.repository, f.location)
    return None


def _overlaps(db: Session) -> dict:
    idx: dict = {}
    for f in db.query(Finding).options(*LIGHT).filter(Finding.state == "open"):
        k = _overlap_key(f)
        if k:
            idx.setdefault(k, set()).add(f.source)
    return idx


def _also(idx: dict, f: Finding) -> list[str]:
    k = _overlap_key(f)
    return sorted(idx.get(k, set()) - {f.source}) if k else []


# When two sources report the same issue, the first source listed here is the copy to keep. SRIF's OSV match carries CVSS and a fixed-in version, which GitLab's does not.
KEEP_ORDER = {"dependency": ["srif-osv", "gitlab"], "container": ["gitlab"]}
KEEP_DEFAULT = ["gitlab", "semgrep", "trivy"]


def _is_duplicate(f: Finding, also: list[str]) -> bool:
    """True when another source that outranks this one has reported the same issue (the UI can then hide this copy)."""
    order = KEEP_ORDER.get(f.kind, KEEP_DEFAULT)
    rank = lambda s: order.index(s) if s in order else len(order)
    return any(rank(s) < rank(f.source) for s in also)


LIGHT = (defer(Finding.detail), defer(Finding.kev_detail), defer(Finding.vuln_ids), defer(Finding.manifest_paths))  # the big JSON columns, not needed to filter and sort


def _proof(db: Session, f: Finding) -> str | None:
    """What this finding's tests entitle the risk methodology to use (ladder.risk_state): exploitable, safe or nothing."""
    return ladder.risk_state(ladder.build(f.source, _test_summary(db, [f.id]).get(f.id, {}).get("runs", []))["headline"])


def _test_summary(db: Session, ids: list[int] | None = None) -> dict[int, dict]:
    """finding id -> {"dsari": latest Test exploitability run, "review": latest AI code review}, each {id, status, outcome, confidence}. Never mixed: only DSARI
    (a running application) may speak for exploitability; a code review is shown beside it, never in its place."""
    out: dict[int, dict] = {}
    q = db.query(Assessment.id, Assessment.finding_id, Assessment.kind, Assessment.status, Assessment.config).filter(
        Assessment.finding_id.isnot(None) if ids is None else Assessment.finding_id.in_(ids), Assessment.kind.in_(("exploit", "code-review"))).order_by(Assessment.id)
    for aid, fid, kind, status, cfg in q:
        c = (cfg or {}).get("conclusion") or {}
        t = out.setdefault(fid, {})
        t["dsari" if kind == "exploit" else "review"] = {"id": aid, "status": status, "outcome": c.get("outcome", ""), "confidence": c.get("confidence", ""), "standins": len((cfg or {}).get("standins") or [])}
        if status == "completed" and c:
            t.setdefault("runs", []).append({"id": aid, "kind": kind, "outcome": c.get("outcome", ""), "confidence": c.get("confidence", ""), "standins": len((cfg or {}).get("standins") or [])})
    # External DAST (rung 3): what a pentest said about this finding, once code had checked it against the run's evidence; "not tested" says nothing
    # and Sandbox DAST (rung 2): the same kind of verdict from an attack on a disposable build, whose stand-ins lower how much a negative counts
    pq = db.query(AssessmentFinding, Assessment.kind, Assessment.config).join(Assessment, Assessment.id == AssessmentFinding.assessment_id).filter(AssessmentFinding.verdict != "not_tested")
    for r, kind, cfg in (pq if ids is None else pq.filter(AssessmentFinding.finding_id.in_(ids))).order_by(AssessmentFinding.id):
        sandbox = kind == "sandbox-dast"
        out.setdefault(r.finding_id, {}).setdefault("runs", []).append({"id": r.assessment_id, "kind": kind if kind in ("sandbox-dast", "code-review") else "pentest", "outcome": r.outcome,
                                                                         "confidence": r.confidence, "standins": len((cfg or {}).get("standins") or []) if sandbox else 0, "quoted": bool(r.quote)})
    return out


def _ev(r: EvidenceRequest | None) -> dict | None:
    return {"state": r.state, "origin": r.origin, "stop_reason": r.stop_reason, "assessment_id": r.assessment_id, "tried": r.tried or [], "updated_at": r.updated_at} if r else None


def _tested(f: Finding, t: dict) -> dict:
    """The run summary plus the ladder's headline (the verdict with the most evidence), for the Tested column."""
    best = ladder.build(f.source, t.get("runs", []))["headline"]
    return {**{k: v for k, v in t.items() if k != "runs"}, **({"best": best} if best else {})}


def _find(db: Session, offset: int = 0, limit: int = 2000, hide_duplicates: bool = False, application_id: int | None = None, product: str = "", kind: str = "",
          source: str = "", severity: str = "", state: str = "", kev: bool = False, q: str = "", repositories: str = "", risk_state: str = "", due: str = "", tested: str = "") -> tuple[int, list[dict]]:
    """(total matching, the rows from offset). Filtering and ordering use only the light columns over every match; the heavy work (clocks, JSON) is done for the page alone,
    except when filtering by deadline, which needs the clock of every match."""
    st = db.query(Finding, Application.name).join(Application).filter(Application.status == "active")
    if not due:
        st = st.options(*LIGHT)
    if application_id:
        st = st.filter(Finding.application_id == application_id)
    if kind:
        st = st.filter(Finding.kind == kind)
    if source:
        st = st.filter(Finding.source == source)
    if product:
        st = st.filter(func.lower(Application.product) == product.lower())
    if state:
        st = st.filter(Finding.state == state)
    if repositories:  # comma-separated GitLab paths, used by the Relationships node detail
        st = st.filter(Finding.repository.in_(repositories.split(",")))
    if kev:
        st = st.filter(Finding.kev.is_(True))
    if q.strip():
        like = f"%{q.strip()}%"
        st = st.filter(Finding.source_id.ilike(like) | Finding.component.ilike(like) | Finding.title.ilike(like) | Finding.location.ilike(like))
    # Worst first: severity bucket (CVSS, or the tool's label when there is no CVSS; one level higher when shown exploitable), then known-exploited, then CVSS, then id.
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4}
    runs = _test_summary(db)  # finding id -> latest DSARI test and latest AI code review, and every test's verdict (needed here: a proven exploit moves a finding up the list)
    def proven(f: Finding) -> bool:
        return (f.id in runs or f.source in ("strix-app", "strix-dast")) and ladder.risk_state(ladder.build(f.source, runs.get(f.id, {}).get("runs", []))["headline"]) == "exploitable"
    rows = sorted(st, key=lambda r: (r[0].state == "false_positive", max(rank.get(bucket(r[0]), 5) - (1 if proven(r[0]) else 0), 0), not r[0].kev, -(r[0].cvss_score or 0), r[0].source_id, r[0].id))  # a finding shown exploitable counts one level higher, as in the risk method
    want = {s for s in severity.lower().split(",") if s}  # severity is derived, so it is filtered here, before paging
    if want:
        rows = [r for r in rows if bucket(r[0]) in want]
    if due == "changed":  # a fix that has become available in the last 14 days after an earlier answer of pending or none
        since = now() - timedelta(days=14)
        new = {fid for (fid,) in db.query(RemediationEvent.finding_id).filter(RemediationEvent.at > since, RemediationEvent.state == "fix_available")
               if db.query(RemediationEvent.id).filter(RemediationEvent.finding_id == fid, RemediationEvent.state != "fix_available").first()}
        rows = [r for r in rows if r[0].id in new]
    elif due:  # running = a clock is counting; soon = due within 14 days or already overdue
        ck = clocks(db, [f for f, _ in rows])
        ok = {"running": ("overdue", "due_7", "due_14", "later"), "soon": ("overdue", "due_7", "due_14"), "overdue": ("overdue",),
              "pending": ("pending_vendor",), "undated": ("date_unknown",), "nofix": ("no_fix",)}.get(due, ())
        rows = [r for r in rows if ck[r[0].id]["state"] in ok]
    mine: dict[int, list[dict]] = {}  # finding id -> the risks it sits in, for the Risk column
    acc = {d.risk_id: d.expires_on for d in db.query(Decision).filter_by(option="accept").order_by(Decision.id)}  # latest acceptance wins
    for fid, r in db.query(RiskFinding.finding_id, Risk).join(Risk, Risk.id == RiskFinding.risk_id):
        exp = acc.get(r.id) if r.status == "accepted" else None
        mine.setdefault(fid, []).append({"id": r.id, "title": r.title, "status": r.status, "expires_on": exp,
                                         "expired": bool(exp and exp < date.today())})
    if risk_state == "none":
        rows = [r for r in rows if r[0].id not in mine]
    elif risk_state == "any":
        rows = [r for r in rows if r[0].id in mine]
    elif risk_state == "accepted":
        rows = [r for r in rows if any(x["status"] == "accepted" for x in mine.get(r[0].id, []))]
    if tested == "dsari":
        rows = [r for r in rows if runs.get(r[0].id, {}).get("dsari", {}).get("outcome")]
    elif tested in ("isast", "targeted", "dast", "sandbox"):  # the same ladder the Tested column shows, so the filter and the column cannot disagree
        def has(f: Finding) -> bool:
            t = runs.get(f.id, {})
            lad = {r["rung"] for r in ladder.build(f.source, t.get("runs", []))["rungs"]}
            return {"isast": f.source == "strix-sast", "targeted": "review" in t, "dast": 3 in lad, "sandbox": 2 in lad}[tested]
        rows = [r for r in rows if has(r[0])]
    elif tested == "pending":  # waiting for, or going through, automatic or requested evidence gathering
        wait = {fid for (fid,) in db.query(EvidenceRequest.finding_id).filter(EvidenceRequest.state.in_(("queued", "running")))}
        rows = [r for r in rows if r[0].id in wait]
    elif tested == "refused":
        rows = [r for r in rows if runs.get(r[0].id, {}).get("dsari", {}).get("status") == "requires_intervention"]
    elif tested == "none":  # no evidence beyond the scanner's own claim, and no test attempted
        rows = [r for r in rows if r[0].id not in runs and r[0].source not in ("strix-sast", "strix-app", "strix-dast")]
    elif tested == "any":
        rows = [r for r in rows if r[0].id in runs or r[0].source in ("strix-sast", "strix-app", "strix-dast")]
    idx = _overlaps(db)
    if hide_duplicates:
        rows = [r for r in rows if not _is_duplicate(r[0], _also(idx, r[0]))]
    total = len(rows)
    page = rows[offset:offset + limit]
    evs = {r.finding_id: r for r in db.query(EvidenceRequest).filter(EvidenceRequest.finding_id.in_([r[0].id for r in page] or [0]))}
    full = {f.id: f for f in db.query(Finding).filter(Finding.id.in_([f.id for f, _ in page]))} if page else {}  # the heavy columns, for this page only
    ck = clocks(db, list(full.values()))
    return total, [{**finding_out(full[f.id], n), "also_found_by": _also(idx, f), "duplicate": _is_duplicate(f, _also(idx, f)), "in_risks": mine.get(f.id, []), "clock": ck[f.id], "tested": _tested(f, runs.get(f.id, {})), "evidence": _ev(evs.get(f.id))} for f, n in page]


@router.get("/findings")
def list_findings(application_id: int | None = None, product: str = "", kind: str = "", source: str = "", severity: str = "", state: str = "", kev: bool = False, q: str = "", repositories: str = "", risk_state: str = "", due: str = "", tested: str = "",
                  db: Session = Depends(get_db), _: User = Depends(current_user)):
    """Everything that matches, worst first, to a cap of 2000. Used by the pickers; the Findings screen uses /findings/page."""
    return _find(db, 0, 2000, False, application_id, product, kind, source, severity, state, kev, q, repositories, risk_state, due, tested)[1]


@router.get("/findings/page")
def findings_page(page: int = 0, size: int = Query(25, ge=1, le=200), hide_duplicates: bool = False, application_id: int | None = None, product: str = "", kind: str = "", source: str = "",
                  severity: str = "", state: str = "", kev: bool = False, q: str = "", repositories: str = "", risk_state: str = "", due: str = "", tested: str = "",
                  db: Session = Depends(get_db), _: User = Depends(current_user)):
    """One page of findings plus the total that match, so the screen can show page numbers."""
    total, rows = _find(db, max(page, 0) * size, size, hide_duplicates, application_id, product, kind, source, severity, state, kev, q, repositories, risk_state, due, tested)
    return {"total": total, "page": max(page, 0), "size": size, "rows": rows}


def consequence_for(f: Finding) -> dict:
    """"This leads to" text for one finding. Packages without a stored vector or CWE (GitLab imports) are completed from OSV by CVE id."""
    vec, cwes = f.cvss_vector, list((f.detail or {}).get("cwe", []))
    if f.kind in ("dependency", "container") and f.cve_id and not (vec and cwes):
        v2, c2 = cve.osv_facts((f.cve_id, *f.vuln_ids))
        vec, cwes = vec or v2, cwes + [c for c in c2 if c not in cwes]
    return consequence(vec, cwes, f.kev_detail if f.kev else None, f.kind, f.severity_label, (f.detail or {}).get("description") or f.title)


FRESH = {"gitlab.sync": "inventory_sync", "findings.import_gitlab": "gitlab_import", "findings.refresh": "refresh"}


@router.get("/findings/freshness")
def findings_freshness(application_id: int | None = None, product: str = "", db: Session = Depends(get_db), _: User = Depends(current_user)):
    """When each application in the selection last had its GitLab inventory synced, its GitLab findings imported and its findings refreshed (from the audit log). None = never."""
    q = db.query(Application).filter(Application.status == "active")
    if application_id:
        q = q.filter(Application.id == application_id)
    if product:
        q = q.filter(func.lower(Application.product) == product.lower())
    apps = q.order_by(Application.name).all()
    last: dict[tuple, object] = {}
    for ent, act, at in db.query(AuditEvent.entity, AuditEvent.action, func.max(AuditEvent.at)).filter(
            AuditEvent.action.in_(list(FRESH)), AuditEvent.entity.in_([f"application:{a.id}" for a in apps])).group_by(AuditEvent.entity, AuditEvent.action):
        last[(ent, act)] = at
    fails = {e: (at, d) for e, at, d in db.query(AuditEvent.entity, AuditEvent.at, AuditEvent.detail).filter(AuditEvent.action == "sync.auto_failed", AuditEvent.entity.in_([f"application:{a.id}" for a in apps])).order_by(AuditEvent.id)}
    oks = {e: at for e, at in db.query(AuditEvent.entity, func.max(AuditEvent.at)).filter(AuditEvent.action == "sync.auto").group_by(AuditEvent.entity)}

    def failed(a):  # the automatic sync's latest attempt failed (and nothing succeeded since)
        f = fails.get(f"application:{a.id}")
        return {"at": f[0], "error": f[1].get("error", "")} if f and f[0] > (oks.get(f"application:{a.id}") or f[0] - timedelta(seconds=1)) else None
    return [{"id": a.id, "name": a.name, **{k: last.get((f"application:{a.id}", act)) for act, k in FRESH.items()}, "auto_failed": failed(a)} for a in apps]


def _latest_run(db: Session, finding_id: int, kind: str) -> dict | None:
    a = db.query(Assessment).filter_by(kind=kind, finding_id=finding_id).order_by(Assessment.id.desc()).first()
    if not a:
        return None
    entries = re.split(r"(?m)^\[\d\d:\d\d:\d\d\] ", a.log or "")  # log lines are timestamped; a Stop message can span several lines
    why = entries[-1].strip() if len(entries) > 1 else ""  # the run's last entry: the reason it stopped
    return {"id": a.id, "status": a.status, "summary": a.summary, "created_at": a.created_at, "reason": why[:1500] if a.status not in ("queued", "running", "completed") else "",
            "conclusion": (a.config or {}).get("conclusion"), "scope": (a.config or {}).get("scope"), "standins": (a.config or {}).get("standins") or []}


@router.post("/findings/{finding_id}/code-review", status_code=201)
def code_review(finding_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """Launch an AI code review (Strix reading the source at the finding's own commit) for this one finding. Source only: it never builds
    or runs the application. DSARI exploitability testing, which does, is a separate flow (Decision 37)."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if not f.repository:
        raise HTTPException(422, "this finding has no repository to test")
    if db.query(Assessment).filter_by(kind="code-review", finding_id=f.id).filter(Assessment.status.in_(("queued", "running"))).first():
        raise HTTPException(409, "a test for this finding is already queued or running")
    a = Assessment(application_id=f.application_id, target=f.repository, environment="repository", profile="code-review", kind="code-review",
                   finding_id=f.id, initiator=user.username, config={"finding": f.source_id, "application": f.application_id})
    db.add(a)
    db.flush()
    audit(db, user, "findings.code_review", f"finding:{f.id}", {"assessment_id": a.id})
    db.commit()
    return {"id": a.id, "status": a.status}


@router.post("/findings/{finding_id}/evidence-request", status_code=201)
def evidence_request(finding_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """Ask SRIF to gather evidence for this finding now: reading, then a sandbox run, until the evidence is strong or only External DAST is left. It goes before any automatic request
    (an automatic one for this finding becomes yours) and is the only way to run a finding again once it has been tried."""
    from . import evidence
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if not f.repository:
        raise HTTPException(422, "this finding has no repository to test")
    if f.state != "open":
        raise HTTPException(422, "only an open finding can be tested")
    r = evidence.request(db, f, "manual")
    audit(db, user, "findings.evidence_request", f"finding:{f.id}", {"state": r.state})
    db.commit()
    return _ev(r)


class FpIn(BaseModel):
    reason: str


@router.post("/findings/{finding_id}/false-positive")
def mark_false_positive(finding_id: int, b: FpIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """A person judges the finding wrong. It stays, struck through and unrated, at the bottom of the list; who and when are kept, with the rating it had, so it can be undone."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if f.state == "false_positive":
        raise HTTPException(409, "Already marked as a false positive")
    if not b.reason.strip():
        raise HTTPException(422, "A reason is required")
    f.detail = {**(f.detail or {}), "false_positive": {"by": user.username, "at": now().isoformat(), "reason": b.reason.strip()[:300], "was_state": f.state,
                                                      "was_severity": f.severity_label, "was_cvss": f.cvss_score}}
    f.state, f.severity_label, f.cvss_score = "false_positive", "", None
    audit(db, user, "finding.false_positive", f"finding:{f.id}", {"reason": b.reason.strip()[:300]})
    db.commit()
    pentest_store.rerate(db, [f.id])
    return {"ok": True}


@router.delete("/findings/{finding_id}/false-positive")
def clear_false_positive(finding_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """Not a false positive after all: the rating and the state it had come back."""
    f = db.get(Finding, finding_id)
    fp = (f.detail or {}).get("false_positive") if f else None
    if not f or f.state != "false_positive" or not fp:
        raise HTTPException(404, "This finding is not marked as a false positive")
    f.state, f.severity_label, f.cvss_score = fp.get("was_state") or "open", fp.get("was_severity") or "", fp.get("was_cvss")
    f.detail = {**f.detail, "false_positive": None, "false_positive_cleared": {"by": user.username, "at": now().isoformat(), "was": fp}}
    audit(db, user, "finding.false_positive_cleared", f"finding:{f.id}", {})
    db.commit()
    pentest_store.rerate(db, [f.id])
    return {"ok": True}


@router.post("/findings/{finding_id}/test-exploitability", status_code=201)
def test_exploitability(finding_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """DSARI: build and run the application in a sandbox and have Strix test this one vulnerability against the running app (Decision 37).
    Refused with a reason, by the worker, if the application cannot be started."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if config.get("dsari.build_tests") != "1":  # ponytail: parked, not removed
        raise HTTPException(409, "Building and attacking an application is parked (parked, see docs/srif-plan-guide.md). Switch dsari.build_tests to 1 in settings to bring it back.")
    if not f.repository:
        raise HTTPException(422, "this finding has no repository to test")
    if db.query(Assessment).filter_by(kind="exploit", finding_id=f.id).filter(Assessment.status.in_(("queued", "running"))).first():
        raise HTTPException(409, "an exploitability test for this finding is already queued or running")
    a = Assessment(application_id=f.application_id, target=f.repository, environment="repository", profile="exploit", kind="exploit",
                   finding_id=f.id, initiator=user.username, config={"finding": f.source_id, "application": f.application_id, "max_minutes": 90})
    db.add(a)
    db.flush()
    audit(db, user, "findings.test_exploitability", f"finding:{f.id}", {"assessment_id": a.id})
    db.commit()
    return {"id": a.id, "status": a.status}


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    """Everything the finding card shows. Scanner text is stored on the finding; CVE text is fetched from OSV (cached)."""
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    out = finding_out(f, db.get(Application, f.application_id).name)
    out["also_found_by"] = _also(_overlaps(db), f)
    out["clock"] = clocks(db, [f])[f.id]
    out["consequence"] = consequence_for(f)
    out["detail"] = f.detail or {}
    out["cvss_vector"] = f.cvss_vector
    out["cvss_breakdown"] = cvss.describe(f.cvss_vector or "")
    out["advisory"] = cve.advisory_text(f.cve_id or f.source_id) if f.kind in ("dependency", "container") and not f.source_id.startswith("GL-") else {}
    path = (f.manifest_paths or [""])[0] if f.kind == "dependency" else (f.location.rsplit(":", 1)[0] if f.kind in ("code", "secret", "misconfig") else "")
    line = "" if f.kind not in ("code", "secret", "misconfig") or ":" not in f.location else "#L" + f.location.rsplit(":", 1)[1]
    out["source_url"] = (f"{config.get('gitlab.url').rstrip('/')}/{f.repository}/-/blob/{f.commit_sha or 'HEAD'}/{path}{line}" if path else "")  # HEAD = latest when no commit was recorded
    out["risks"] = [{"id": r.id, "title": r.title, "residual": r.residual, "status": r.status}
                    for r in db.query(Risk).join(RiskFinding, RiskFinding.risk_id == Risk.id).filter(RiskFinding.finding_id == f.id)]
    out["rem_events"] = [{"at": e.at, "by": e.by, "state": e.state, "channel": e.channel, "released": e.released, "basis": e.basis, "note": e.note}
                         for e in db.query(RemediationEvent).filter_by(finding_id=f.id).order_by(RemediationEvent.id.desc()).limit(20)]
    out["ladder"] = ladder.build(f.source, _test_summary(db).get(f.id, {}).get("runs", []))
    out["code_review"] = _latest_run(db, f.id, "code-review")
    out["exploit_test"] = _latest_run(db, f.id, "exploit")
    out["evidence_request"] = _ev(db.query(EvidenceRequest).filter_by(finding_id=f.id).first())
    return out


@router.get("/policy")
def remediation_policy(_: User = Depends(current_user)):
    return {scope: {t: deadline.days_for(scope == "pci", t) for t in ("critical", "high")} for scope in ("pci", "other")}


class RemIn(BaseModel):
    state: str
    released: date | None = None
    note: str


@router.post("/findings/{finding_id}/remediation")
def override_remediation(finding_id: int, b: RemIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """A person states the remediation fact (any signed-in user). SRIF will not overwrite it; clearing it hands the finding back to SRIF."""
    f = db.get(Finding, finding_id)
    if not f or f.kind not in deadline.VENDOR_KINDS:
        raise HTTPException(404, "Finding not found, or it has no vendor fix")
    if b.state not in ("fix_available", "pending_vendor", "no_fix") or not b.note.strip():
        raise HTTPException(422, "A state and a note (the evidence) are required")
    if b.released and b.released > date.today():
        raise HTTPException(422, "The release date cannot be in the future")
    fixdate.apply(db, f, b.state, None, b.released if b.state == "fix_available" else None, f"Set by {user.username}: {b.note.strip()[:100]}", None, user.username, b.note.strip()[:300])
    audit(db, user, "finding.remediation", f"finding:{f.id}", {"state": b.state, "released": str(b.released or ""), "note": b.note})
    db.commit()
    return {"ok": True}


@router.delete("/findings/{finding_id}/remediation")
def clear_remediation_override(finding_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    f.rem_by, f.rem_state, f.fix_released, f.fix_basis = "", "", None, ""
    audit(db, user, "finding.remediation_cleared", f"finding:{f.id}")
    db.commit()
    fixdate.start()  # SRIF investigates again
    return {"ok": True}


@router.get("/remediation/summary")
def remediation_summary(db: Session = Depends(get_db), _: User = Depends(current_user)):
    """The Findings > Remediation tab: where open dependency and container findings stand, by channel, and what changed lately."""
    rows = db.query(Finding.rem_channel, Finding.rem_state, Finding.fix_released.isnot(None), func.count()).filter(
        Finding.state == "open", Finding.kind.in_(deadline.VENDOR_KINDS)).group_by(Finding.rem_channel, Finding.rem_state, Finding.fix_released.isnot(None)).all()
    since = now() - timedelta(days=14)
    recent = db.query(RemediationEvent, Finding.component, Finding.source_id).join(Finding, Finding.id == RemediationEvent.finding_id).filter(
        RemediationEvent.at > since, RemediationEvent.by != "srif").order_by(RemediationEvent.id.desc()).limit(10).all()
    return {"rows": [{"channel": c, "state": st, "dated": d, "n": n} for c, st, d, n in rows],
            "changes": [{"at": e.at, "finding_id": e.finding_id, "component": comp, "state": e.state, "by": e.by, "note": e.note} for e, comp, _sid in recent]}


@router.post("/findings/fix-dates")
def lookup_fix_dates(user: User = Depends(require(*SECURITY))):
    """Look up when vendors released the fixes (runs in the background; also runs after every refresh and GitLab import)."""
    return {"started": fixdate.start(), **fixdate.STATE}


@router.post("/applications/{app_id}/findings/refresh")
def refresh_findings(app_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    app = db.get(Application, app_id)
    if not app:
        raise HTTPException(404)
    if app.status != "active":
        raise HTTPException(409, "this application is decommissioned")
    try:
        summary = fnd.refresh(db, app)
    except Exception as e:
        db.rollback()
        raise HTTPException(502, f"advisory source unavailable: {e}")
    audit(db, user, "findings.refresh", f"application:{app.id}", summary)
    db.commit()
    fixdate.start()
    return summary


@router.post("/applications/{app_id}/findings/import-gitlab")
def import_gitlab_findings(app_id: int, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    app = db.get(Application, app_id)
    if not app:
        raise HTTPException(404)
    if app.status != "active":
        raise HTTPException(409, "this application is decommissioned")
    if not app.repositories:
        raise HTTPException(422, "application has no GitLab paths configured")
    try:
        summary = gitlab_vulns.import_app(db, app)
    except gitlab.GitLabError as e:
        db.rollback()
        raise HTTPException(502, str(e))
    audit(db, user, "findings.import_gitlab", f"application:{app.id}", summary)
    db.commit()
    fixdate.start()
    enrich.start()  # rates what GitLab left unrated, in the background
    return summary


def reassess_app(db: Session, app_id: int, user: User):
    """A control change re-rates every risk on the application, so nobody has to remember to press Reassess."""
    for r in db.query(Risk).filter_by(application_id=app_id):
        before = (r.inherent, r.residual, r.confidence)
        reassess(db, r, user, only_if_changed=True)
        if before != (r.inherent, r.residual, r.confidence):
            audit(db, user, "risk.reassess", f"risk:{r.id}", {"before": before, "after": [r.inherent, r.residual, r.confidence], "reason": "control change"})


# ---- controls ----
class ControlIn(BaseModel):
    type: str
    description: str = ""
    owner: str = ""
    evidence: str = ""
    last_validated: date | None = None
    status: str = "asserted"
    applies_to: str = ""  # blank = all finding kinds


def _check_control(b: ControlIn):
    if b.applies_to not in ("", "dependency", "code", "secret", "misconfig"):
        raise HTTPException(422, "applies_to must be blank or one of dependency, code, secret, misconfig")
    if b.status not in ("asserted", "validated"):
        raise HTTPException(422, "status must be asserted or validated")
    if b.status == "validated" and not (b.owner and b.evidence and b.last_validated):
        raise HTTPException(422, "a validated control needs an owner, evidence and a last-validated date; otherwise record it as asserted")


@router.get("/applications/{app_id}/controls")
def list_controls(app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [control_out(c) for c in db.query(Control).filter_by(application_id=app_id).order_by(Control.id)]


@router.post("/applications/{app_id}/controls", status_code=201)
def add_control(app_id: int, b: ControlIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    if not db.get(Application, app_id):
        raise HTTPException(404)
    _check_control(b)
    c = Control(application_id=app_id, **b.model_dump())
    db.add(c)
    db.flush()
    audit(db, user, "control.create", f"control:{c.id}", b.model_dump(mode="json"))
    db.flush()
    reassess_app(db, app_id, user)
    db.commit()
    return control_out(c)


@router.put("/controls/{control_id}")
def update_control(control_id: int, b: ControlIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    c = db.get(Control, control_id)
    if not c:
        raise HTTPException(404)
    _check_control(b)
    for k, v in b.model_dump().items():
        setattr(c, k, v)
    audit(db, user, "control.update", f"control:{c.id}", b.model_dump(mode="json"))
    db.flush()
    reassess_app(db, c.application_id, user)
    db.commit()
    return control_out(c)


@router.delete("/controls/{control_id}")
def delete_control(control_id: int, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    c = db.get(Control, control_id)
    if not c:
        raise HTTPException(404)
    audit(db, user, "control.delete", f"control:{c.id}", {"application_id": c.application_id, "type": c.type, "status": c.status})
    db.delete(c)
    db.flush()
    reassess_app(db, c.application_id, user)
    db.commit()
    return {"deleted": control_id}


# ---- risks ----
class RiskIn(BaseModel):
    application_id: int
    title: str
    scenario: str = ""
    finding_ids: list[int]


@router.get("/risks")
def list_risks(application_id: int | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    st = db.query(Risk, Application.name, Application.product).join(Application).filter(Application.status == "active")
    if application_id:
        st = st.filter(Risk.application_id == application_id)
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    out = []
    for r, name, product in st:
        n = db.query(RiskFinding).filter_by(risk_id=r.id).count()
        acc = db.query(Decision.expires_on).filter_by(risk_id=r.id, option="accept").order_by(Decision.id.desc()).first()
        out.append({**risk_row(r, name, n, acc[0] if acc else None), "product": product})
    return sorted(out, key=lambda r: (order.get(r["residual"], 9), r["id"]))


@router.post("/risks", status_code=201)
def create_risk(b: RiskIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    app = db.get(Application, b.application_id)
    if not app:
        raise HTTPException(404, "application not found")
    fs = db.query(Finding).filter(Finding.id.in_(b.finding_ids), Finding.application_id == app.id).all()
    if not fs or len(fs) != len(set(b.finding_ids)):
        raise HTTPException(422, "findings must exist and belong to the application")
    r = Risk(application_id=app.id, title=b.title.strip() or "Untitled risk", scenario=b.scenario, created_by=user.username)
    db.add(r)
    db.flush()
    db.add_all(RiskFinding(risk_id=r.id, finding_id=f.id) for f in fs)
    reassess(db, r, user)
    audit(db, user, "risk.create", f"risk:{r.id}", {"findings": [f.id for f in fs], "residual": r.residual})
    db.commit()
    return {"id": r.id}


class LinkIn(BaseModel):
    finding_ids: list[int]


@router.post("/risks/{risk_id}/findings")
def link_findings(risk_id: int, b: LinkIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    r = db.get(Risk, risk_id)
    if not r:
        raise HTTPException(404)
    ids = set(b.finding_ids)
    fs = db.query(Finding).filter(Finding.id.in_(ids), Finding.application_id == r.application_id).all()
    if not ids or len(fs) != len(ids):
        raise HTTPException(422, "findings must exist and belong to the same application as the risk")
    have = {x.finding_id for x in db.query(RiskFinding).filter_by(risk_id=r.id)}
    new = [f.id for f in fs if f.id not in have]
    db.add_all(RiskFinding(risk_id=r.id, finding_id=i) for i in new)
    db.flush()
    before = (r.inherent, r.residual, r.confidence)
    reassess(db, r, user)
    audit(db, user, "risk.link_findings", f"risk:{r.id}", {"added": new, "before": before, "after": [r.inherent, r.residual, r.confidence]})
    db.commit()
    return {"added": len(new)}


@router.delete("/risks/{risk_id}/findings/{finding_id}")
def unlink_finding(risk_id: int, finding_id: int, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    r = db.get(Risk, risk_id)
    link = db.get(RiskFinding, (risk_id, finding_id))
    if not r or not link:
        raise HTTPException(404)
    if db.query(RiskFinding).filter_by(risk_id=risk_id).count() <= 1:
        raise HTTPException(409, "A risk needs at least one finding. Delete the risk instead.")
    db.delete(link)
    db.flush()
    before = (r.inherent, r.residual, r.confidence)
    reassess(db, r, user)
    audit(db, user, "risk.unlink_finding", f"risk:{r.id}", {"removed": finding_id, "before": before, "after": [r.inherent, r.residual, r.confidence]})
    db.commit()
    return {"removed": finding_id}


def _risk_clock(ck: dict[int, dict], fs: list[Finding]) -> dict | None:
    """The most urgent clock among a risk's findings: overdue first, then the soonest due date, then the least settled state."""
    order = {"overdue": 0, "due_7": 1, "due_14": 2, "later": 3, "date_unknown": 4, "pending_vendor": 5, "no_fix": 6, "mitigated": 7}
    live = [(order[c["state"]], c["days_left"] if c["days_left"] is not None else 99999, f.id, c) for f in fs if (c := ck[f.id])["state"] in order]
    if not live:
        return None
    _, _, fid, c = min(live, key=lambda x: x[:3])
    return {**c, "finding_id": fid, "source_id": next(f.source_id for f in fs if f.id == fid)}


def _risk_consequences(fs: list[Finding], limit: int = 12, show: int = 3) -> list[dict]:
    """Distinct consequences across a risk's findings, worst first, with how many findings share each. Looks at the worst `limit` findings only."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4}
    worst = sorted((f for f in fs if f.state == "open"), key=lambda f: (not f.kev, order[bucket(f)]))[:limit]
    seen: dict[str, dict] = {}
    for f in worst:
        c = consequence_for(f)
        if c["grounded"]:
            e = seen.setdefault(c["text"], {"text": c["text"], "basis": c["basis"], "count": 0, "of": len(worst)})
            e["count"] += 1
    return list(seen.values())[:show]


@router.get("/risks/{risk_id}")
def get_risk(risk_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    r = db.get(Risk, risk_id)
    if not r:
        raise HTTPException(404)
    app = db.get(Application, r.application_id)
    fs = db.query(Finding).join(RiskFinding, RiskFinding.finding_id == Finding.id).filter(RiskFinding.risk_id == r.id).all()
    decisions = db.query(Decision).filter_by(risk_id=r.id).order_by(Decision.id.desc()).all()
    acc = next((d.expires_on for d in decisions if d.option == "accept"), None)
    return {
        **risk_row(r, app.name, len(fs), acc), "scenario": r.scenario, "methodology": r.methodology, "rationale": r.rationale,
        "created_by": r.created_by, "created_at": r.created_at,
        "register": {"key": r.register_key, "url": r.register_url, "mode": r.register_mode, "by": r.registered_by, "at": r.registered_at} if r.register_key else None,
        "register_mode": "jira" if jira.configured() else "stub",
        "app_context": {"criticality": app.criticality, "exposure": app.exposure, "data_sensitivity": app.data_sensitivity},
        "findings": [finding_out(f, app.name) for f in fs], "clock": _risk_clock(clocks(db, fs), fs),
        "consequences": _risk_consequences(fs), "context": app_context(app.name, app.exposure, app.data_sensitivity, app.criticality),
        "controls": [control_out(c, {f.kind for f in fs if f.state == "open"}) for c in db.query(Control).filter_by(application_id=app.id).order_by(Control.id)],
        "decisions": [{"at": d.at, "option": d.option, "owner": d.owner, "authority": d.authority, "rationale": d.rationale,
                       "compensating_controls": d.compensating_controls, "expires_on": d.expires_on, "basis": d.basis} for d in decisions],
        "assessments": [{"at": a.at, "methodology": a.methodology, "inherent": a.inherent, "residual": a.residual,
                         "confidence": a.confidence, "actor": a.actor}
                        for a in db.query(RiskAssessment).filter_by(risk_id=r.id).order_by(RiskAssessment.id.desc())],
    }


@router.post("/risks/{risk_id}/reassess")
def reassess_risk(risk_id: int, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    r = db.get(Risk, risk_id)
    if not r:
        raise HTTPException(404)
    before = (r.inherent, r.residual, r.confidence)
    reassess(db, r, user)
    audit(db, user, "risk.reassess", f"risk:{r.id}", {"before": before, "after": [r.inherent, r.residual, r.confidence]})
    db.commit()
    return {"inherent": r.inherent, "residual": r.residual, "confidence": r.confidence}


@router.delete("/risks/{risk_id}")
def delete_risk(risk_id: int, db: Session = Depends(get_db), user: User = Depends(require(*ACCEPTERS))):
    """Remove a risk (and its history) from the register. A snapshot stays in the audit log."""
    r = db.get(Risk, risk_id)
    if not r:
        raise HTTPException(404)
    rems = db.query(Remediation).filter_by(risk_id=r.id).all()
    decisions = db.query(Decision).filter_by(risk_id=r.id).all()
    snapshot = {
        "title": r.title, "application_id": r.application_id, "status": r.status, "inherent": r.inherent, "residual": r.residual,
        "confidence": r.confidence, "created_by": r.created_by, "created_at": r.created_at.isoformat(),
        "finding_ids": [x for (x,) in db.query(RiskFinding.finding_id).filter_by(risk_id=r.id)],
        "decisions": [{"option": d.option, "owner": d.owner, "by": d.authority, "expires_on": str(d.expires_on)} for d in decisions],
        "remediations": [{"jira_key": m.jira_key, "mode": m.jira_mode, "status": m.status} for m in rems],
        "register": {"key": r.register_key, "mode": r.register_mode},
    }
    for m in rems:
        db.query(Verification).filter_by(remediation_id=m.id).delete()
    db.query(Remediation).filter_by(risk_id=r.id).delete()
    for model in (Decision, RiskAssessment, RiskFinding):
        db.query(model).filter_by(risk_id=r.id).delete()
    db.delete(r)
    audit(db, user, "risk.delete", f"risk:{risk_id}", snapshot)
    db.commit()
    return {"deleted": risk_id, "jira_issues_not_closed": [m.jira_key for m in rems if m.jira_mode == "jira"] + ([r.register_key] if r.register_mode == "jira" else [])}


class DecisionIn(BaseModel):
    option: str
    owner: str = ""
    rationale: str = ""
    compensating_controls: str = ""
    expires_on: date | None = None


@router.post("/risks/{risk_id}/decisions", status_code=201)
def decide(risk_id: int, b: DecisionIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    r = db.get(Risk, risk_id)
    if not r:
        raise HTTPException(404)
    if b.option not in OPTIONS:
        raise HTTPException(422, f"option must be one of {', '.join(OPTIONS)}")
    if b.option == "accept":
        if user.role not in ACCEPTERS:
            raise HTTPException(403, "risk acceptance needs an authorised risk owner (CISO/CTO)")
        if not (b.owner and b.rationale and b.expires_on):
            raise HTTPException(422, "acceptance needs a named risk owner, a rationale and an expiry/review date")
        if not date.today() < b.expires_on <= date.today() + timedelta(days=366):
            raise HTTPException(422, "expiry must be in the future and within 12 months")
    fids = [x for (x,) in db.query(RiskFinding.finding_id).filter_by(risk_id=r.id)]
    db.add(Decision(risk_id=r.id, option=b.option, owner=b.owner, authority=user.username, rationale=b.rationale,
                    compensating_controls=b.compensating_controls, expires_on=b.expires_on,
                    basis={"methodology": r.methodology, "inherent": r.inherent, "residual": r.residual, "confidence": r.confidence,
                           "finding_ids": fids, "assessed_at": r.updated_at.isoformat()}))
    r.status, r.updated_at = OPTIONS[b.option], now()
    audit(db, user, f"risk.decision.{b.option}", f"risk:{r.id}", {"owner": b.owner, "expires_on": str(b.expires_on)})
    db.commit()
    return {"status": r.status}
