"""Executive and application dashboards. Read-only views over the records the rest of SRIF already holds (FR-REP-05): nothing here rates anything."""
from collections import Counter, defaultdict
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import cve
from .auth import current_user
from .db import get_db
from .eol import runtime_status
from .models import Application, Assessment, Decision, Finding, Observation, ProductFinding, Remediation, Risk, RiskFinding, User, Verification, now
from .deadline import STAGES, VENDOR_KINDS
from .routes_risk import _also, _is_duplicate, _overlaps, bucket, clocks

router = APIRouter()
LEVELS = ("critical", "high", "medium", "low")
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}
def _false_positives(db, ids):
    """How often each source is wrong: findings a person judged false, against every finding that source has raised (the open ones, the fixed ones and these)."""
    rows = db.query(Finding.source, Finding.state, func.count()).filter(Finding.application_id.in_(ids or [0])).group_by(Finding.source, Finding.state).all()
    by: dict[str, list[int]] = {}
    for src, st, n in rows:
        v = by.setdefault(src, [0, 0])
        v[1] += n
        v[0] += n if st == "false_positive" else 0
    return {"total": sum(v[0] for v in by.values()), "by_source": sorted(({"source": k, "false_positive": v[0], "raised": v[1], "rate": round(v[0] / v[1], 3)} for k, v in by.items() if v[0]), key=lambda x: -x["rate"])}

OPEN_REM = ("open", "in_progress", "awaiting_verification")


def _lvl(s: str | None) -> str:
    return (s or "").lower()


def summary(db: Session, apps: list[Application]) -> dict:
    ids = [a.id for a in apps]
    names = {a.id: a.name for a in apps}
    t, today = now(), date.today()
    risks = db.query(Risk).filter(Risk.application_id.in_(ids), Risk.status != "avoided").all() if ids else []

    by_level = Counter(_lvl(r.residual) if _lvl(r.residual) in (*LEVELS, "informational") else "unrated" for r in risks)
    needs = sorted((r for r in risks if r.status == "open"), key=lambda r: (RANK.get(_lvl(r.residual), 4), r.created_at))
    latest_accept = {}
    for d in db.query(Decision).filter(Decision.risk_id.in_([r.id for r in risks]), Decision.option == "accept").order_by(Decision.id):
        latest_accept[d.risk_id] = d
    decisions = {}
    for d in db.query(Decision).filter(Decision.risk_id.in_([r.id for r in risks])).order_by(Decision.id):
        decisions[d.risk_id] = d  # last one wins: the current decision
    work = defaultdict(list)
    for m in db.query(Remediation).filter(Remediation.risk_id.in_([r.id for r in risks] or [0])):
        work[m.risk_id].append({"jira_key": m.jira_key, "status": m.status})
    treating = [{"id": r.id, "title": r.title, "application": names[r.application_id], "residual": _lvl(r.residual),
                 "option": decisions[r.id].option if r.id in decisions else "", "owner": decisions[r.id].owner if r.id in decisions else "",
                 "since_days": (t - decisions[r.id].at).days if r.id in decisions else (t - r.updated_at).days, "work": work.get(r.id, [])}
                for r in sorted((r for r in risks if r.status == "treating"), key=lambda r: RANK.get(_lvl(r.residual), 4))]
    accepted = []
    for r in risks:
        d = latest_accept.get(r.id)
        if r.status == "accepted" and d and d.expires_on and (d.expires_on - today).days <= 90:
            accepted.append({"id": r.id, "title": r.title, "application": names[r.application_id], "owner": d.owner, "expires_on": d.expires_on,
                             "days_left": (d.expires_on - today).days})
    accepted.sort(key=lambda x: x["days_left"])

    obs_last = dict(db.query(Observation.application_id, func.max(Observation.collected_at)).filter(Observation.application_id.in_(ids)).group_by(Observation.application_id)) if ids else {}
    low_conf = Counter(r.application_id for r in risks if _lvl(r.confidence) == "low")
    unknowns = []
    for a in apps:
        issues = []
        if a.exposure == "unknown":
            issues.append("exposure not set")
        if a.data_sensitivity == "unknown":
            issues.append("data sensitivity not set")
        if a.id not in obs_last:
            issues.append("no inventory yet")
        elif t - obs_last[a.id] > cve.STALE_AFTER:
            issues.append(f"inventory {(t - obs_last[a.id]).days} days old")
        if low_conf[a.id]:
            issues.append(f"{low_conf[a.id]} risk{'s' if low_conf[a.id] > 1 else ''} rated with low confidence")
        if issues:
            unknowns.append({"id": a.id, "name": a.name, "issues": issues})

    open_f = db.query(Finding).filter(Finding.application_id.in_(ids), Finding.state == "open").all() if ids else []
    linked = {x for (x,) in db.query(RiskFinding.finding_id)}
    idx = _overlaps(db)
    loose = [f for f in open_f if f.id not in linked and not _is_duplicate(f, _also(idx, f))]  # not in any risk; each issue counted once
    ck = clocks(db, [f for f in open_f if f.kind in VENDOR_KINDS and bucket(f) in ("critical", "high") and not _is_duplicate(f, _also(idx, f))])
    clock = {"pci": Counter(), "other": Counter()}  # compliance clock, each issue counted once
    for f in open_f:
        if f.id in ck and ck[f.id]["state"] in STAGES:
            clock["pci" if ck[f.id]["pci"] else "other"][ck[f.id]["state"]] += 1
    kev = defaultdict(lambda: {"findings": 0, "components": set(), "apps": set()})
    for f in open_f:
        if f.kev:
            k = kev[f.cve_id or f.source_id]
            k["findings"] += 1
            k["components"].add(f.component)
            k["apps"].add(names[f.application_id])
    eol = defaultdict(lambda: {"declarations": 0, "repositories": set(), "apps": set()})
    for o in db.query(Observation).filter(Observation.application_id.in_(ids), Observation.ecosystem == "Runtime") if ids else []:
        if runtime_status(o.name, o.version) == "end_of_life":
            e = eol[(o.name, o.version)]
            e["declarations"] += 1
            e["repositories"].add(o.repository)
            e["apps"].add(names[o.application_id])

    rems = db.query(Remediation, Risk.application_id).join(Risk, Risk.id == Remediation.risk_id).filter(Risk.application_id.in_(ids)).all() if ids else []
    awaiting = [m for m, _ in rems if m.status == "awaiting_verification"]
    ver = db.query(Verification).join(Remediation, Remediation.id == Verification.remediation_id).join(Risk, Risk.id == Remediation.risk_id).filter(Risk.application_id.in_(ids)).all() if ids else []
    month = t - timedelta(days=30)

    real = db.query(Assessment.application_id).filter(Assessment.application_id.in_(ids), Assessment.status == "completed", Assessment.runner.notin_(("", "stub"))).distinct().all() if ids else []
    return {
        "as_of": t,
        "risks": {"by_residual": {k: by_level.get(k, 0) for k in (*LEVELS, "informational", "unrated")}, "total": len(risks)},
        "needs_decision": [{"id": r.id, "title": r.title, "application": names[r.application_id], "residual": _lvl(r.residual), "confidence": r.confidence,
                            "age_days": (t - r.created_at).days} for r in needs[:8]],
        "needs_decision_total": len(needs),
        "treating": treating,
        "acceptances": accepted,
        "unknowns": unknowns,
        "clock": {scope: {k: c.get(k, 0) for k in STAGES} for scope, c in clock.items()},
        "false_positives": _false_positives(db, ids),
        "not_in_risk": {"total": len(loose), "by_severity": dict(Counter(bucket(f) for f in loose)), "kev": sum(1 for f in loose if f.kev)},
        "unlinked_pentest_findings": {"count": db.query(ProductFinding).filter(ProductFinding.state == "open", ProductFinding.origin == "external-dast", ProductFinding.application_id.is_(None)).count(),
                                      "oldest": db.query(func.min(ProductFinding.first_seen)).filter(ProductFinding.state == "open", ProductFinding.origin == "external-dast", ProductFinding.application_id.is_(None)).scalar()},
        "known_exploited": sorted(({"cve": k, "findings": v["findings"], "components": sorted(v["components"])[:3], "apps": sorted(v["apps"])} for k, v in kev.items()), key=lambda x: -x["findings"]),
        "end_of_life": sorted(({"name": n, "version": v, "declarations": e["declarations"], "repositories": len(e["repositories"]), "apps": sorted(e["apps"])} for (n, v), e in eol.items()), key=lambda x: (x["name"], x["version"])),
        "remediation": {"by_status": {s: sum(1 for m, _ in rems if m.status == s) for s in OPEN_REM},
                        "oldest_awaiting_days": max(((t - m.updated_at).days for m in awaiting), default=None),
                        "verified_passed_30d": sum(1 for v in ver if v.outcome == "passed" and v.at >= month),
                        "verified_failed_30d": sum(1 for v in ver if v.outcome == "failed" and v.at >= month),
                        "jira_stub": any(m.jira_mode == "stub" for m, _ in rems)},
        "coverage": {"applications": len(apps), "with_repositories": sum(1 for a in apps if a.repositories), "with_inventory": sum(1 for a in apps if a.id in obs_last),
                     "scanned": len(real), "with_gitlab_findings": db.query(Finding.application_id).filter(Finding.application_id.in_(ids), Finding.source == "gitlab").distinct().count() if ids else 0},
        "findings": {"open": len(open_f), "by_severity": dict(Counter(bucket(f) for f in open_f)), "by_source": dict(Counter(f.source for f in open_f))},
    }


@router.get("/dashboard")
def portfolio(product: str = "", db: Session = Depends(get_db), _: User = Depends(current_user)):
    apps = [a for a in db.query(Application).filter(Application.status == "active").order_by(Application.name) if not product or a.product.lower() == product.lower()]
    out = summary(db, apps)
    rows = []
    for a in apps:
        rs = [r for r in db.query(Risk).filter_by(application_id=a.id) if r.status != "avoided"]
        worst = min((_lvl(r.residual) for r in rs if _lvl(r.residual) in LEVELS), key=lambda x: RANK[x], default="")
        rows.append({"id": a.id, "name": a.name, "product": a.product, "criticality": a.criticality, "residual": worst, "open_risks": len(rs),
                     "issues": next((u["issues"] for u in out["unknowns"] if u["id"] == a.id), [])})
    return {**out, "applications": rows}


@router.get("/dashboard/applications/{app_id}")
def application(app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)):
    a = db.get(Application, app_id)
    if not a:
        raise HTTPException(404)
    out = summary(db, [a])
    risks = [r for r in db.query(Risk).filter_by(application_id=a.id).order_by(Risk.id) if r.status != "avoided"]
    rems = defaultdict(list)
    for m in db.query(Remediation).filter(Remediation.risk_id.in_([r.id for r in risks] or [0])):
        rems[m.risk_id].append({"jira_key": m.jira_key, "status": m.status})
    worst = min((_lvl(r.residual) for r in risks if _lvl(r.residual) in LEVELS), key=lambda x: RANK[x], default="")
    conf = {"low": 0, "moderate": 1, "medium": 1, "high": 2}
    low = min((r.confidence for r in risks if r.confidence), key=lambda c: conf.get(_lvl(c), 1), default="")
    runtimes = sorted({(o.name, o.version, runtime_status(o.name, o.version)) for o in db.query(Observation).filter_by(application_id=a.id, ecosystem="Runtime")})
    return {**out,
            "application": {"id": a.id, "name": a.name, "product": a.product, "business_owner": a.business_owner, "engineering_owner": a.engineering_owner,
                            "cost_centre": a.cost_centre, "criticality": a.criticality, "exposure": a.exposure, "data_sensitivity": a.data_sensitivity,
                            "environments": [e.type for e in a.environments], "repositories": len(a.repositories)},
            "residual": worst, "confidence": low,
            "risk_list": sorted(({"id": r.id, "title": r.title, "residual": _lvl(r.residual), "status": r.status, "confidence": r.confidence,
                                  "findings": db.query(RiskFinding).filter_by(risk_id=r.id).count(),
                                  "remediation": rems.get(r.id, [])} for r in risks), key=lambda x: RANK.get(x["residual"], 4)),
            "runtimes": [{"name": n, "version": v, "lifecycle": s} for n, v, s in runtimes],
            "assessments": [{"id": x.id, "kind": x.kind, "target": x.target, "status": x.status, "runner": x.runner, "finished_at": x.finished_at or x.created_at}
                            for x in db.query(Assessment).filter_by(application_id=a.id).order_by(Assessment.id.desc()).limit(6)]}
