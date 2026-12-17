import re
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import cve, lifecycle, onboard, gitlab, routes_admin, routes_models, routes_dashboard, routes_flow, routes_graph, routes_risk
from .auth import ACCEPTERS, COOKIE, SECURITY, WRITERS, audit, check_pw, current_user, hash_pw, make_token, require
from .db import Base, SessionLocal, engine, get_db, migrate
from .models import Application, AuditEvent, Environment, Observation, Repository, User, now
from .eol import runtime_status
from .parsers import NON_PACKAGE
from .seed import seed
from . import autosync
from .sync import sync_inventory


@asynccontextmanager
async def lifespan(_):
    Base.metadata.create_all(engine)
    migrate()
    with SessionLocal() as db:
        seed(db)
        routes_models.move_entry_keys(db)
    yield


app = FastAPI(lifespan=lifespan, root_path="/api")
app.include_router(routes_risk.router)
app.include_router(routes_admin.router)
app.include_router(routes_models.router)
app.include_router(routes_flow.router)
app.include_router(routes_graph.router)
app.include_router(routes_dashboard.router)


# ---- auth ----
class Login(BaseModel):
    username: str
    password: str


@app.post("/login")
def login(body: Login, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter_by(username=body.username).one_or_none()
    if not user or not user.active or not check_pw(body.password, user.password_hash):
        raise HTTPException(401, "bad credentials")
    response.set_cookie(COOKIE, make_token(user), httponly=True, samesite="lax", max_age=8 * 3600)
    return {"username": user.username, "role": user.role}


@app.post("/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE)


@app.get("/me")
def me(user: User = Depends(current_user)):
    return {"username": user.username, "role": user.role, "can_write": user.role in WRITERS, "can_cve": user.role in SECURITY,
            "is_admin": user.role == "admin", "can_decide": user.role in ACCEPTERS}


class PasswordChange(BaseModel):
    current: str
    new: str


@app.post("/me/password")
def change_password(b: PasswordChange, db: Session = Depends(get_db), user: User = Depends(current_user)):
    if not check_pw(b.current, user.password_hash):
        raise HTTPException(403, "current password is wrong")
    if len(b.new) < 10:
        raise HTTPException(422, "password must be at least 10 characters")
    user.password_hash = hash_pw(b.new)
    audit(db, user, "user.password_change", f"user:{user.username}")
    db.commit()


# ---- applications ----
class EnvIn(BaseModel):
    type: str
    target: str = ""


class AppIn(BaseModel):
    name: str
    description: str = ""
    business_owner: str = ""
    engineering_owner: str = ""
    cost_centre: str = ""
    criticality: str = "medium"
    testing_policy: str = ""
    jira_project: str = ""
    product: str = ""
    exposure: str = "unknown"
    data_sensitivity: str = "unknown"
    pci_scope: bool = False
    environments: list[EnvIn] = []
    repositories: list[str] = []
    supporting_repos: list[dict] = []


def app_out(a: Application) -> dict:
    return {
        "id": a.id, "name": a.name, "description": a.description, "business_owner": a.business_owner,
        "engineering_owner": a.engineering_owner, "cost_centre": a.cost_centre, "criticality": a.criticality,
        "testing_policy": a.testing_policy, "jira_project": a.jira_project, "product": a.product,
        "exposure": a.exposure, "data_sensitivity": a.data_sensitivity, "pci_scope": a.pci_scope,
        "environments": [{"type": e.type, "target": e.target} for e in a.environments],
        "repositories": [r.gitlab_path for r in a.repositories],
        "supporting_repos": a.supporting_repos or [], "status": a.status,
        "build": {"state": a.build_state, "note": a.build_note, "run": a.build_run_id},
    }


def apply(a: Application, body: AppIn):
    for f in ("name", "description", "business_owner", "engineering_owner", "cost_centre", "criticality", "testing_policy", "jira_project", "product", "exposure", "data_sensitivity", "pci_scope"):
        setattr(a, f, getattr(body, f))
    a.environments = [Environment(type=e.type, target=e.target) for e in body.environments]
    a.repositories = [Repository(gitlab_path=r) for r in body.repositories if r.strip()]
    a.supporting_repos = [{"path": str(s.get("path", "")).strip().strip("/")[:256], "note": str(s.get("note", "")).strip()[:1500]} for s in body.supporting_repos[:5] if str(s.get("path", "")).strip()]  # ponytail: at most 5, like siblings


@app.get("/applications")
def list_apps(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [app_out(a) for a in db.query(Application).filter(Application.status == "active").order_by(func.lower(Application.product), func.lower(Application.name))]


@app.post("/applications", status_code=201)
def create_app(body: AppIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    if db.query(Application).filter_by(name=body.name).first():
        raise HTTPException(409, "application name already exists (a decommissioned application keeps its name until it is deleted in Admin)")
    a = Application()
    apply(a, body)
    db.add(a)
    db.flush()
    audit(db, user, "application.create", f"application:{a.id}", body.model_dump())
    db.commit()
    return app_out(a)


@app.put("/applications/{app_id}")
def update_app(app_id: int, body: AppIn, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    a = db.get(Application, app_id)
    if not a:
        raise HTTPException(404)
    before = app_out(a)
    apply(a, body)
    audit(db, user, "application.update", f"application:{a.id}", {"before": before, "after": body.model_dump()})
    db.commit()
    return app_out(a)


class DecommissionIn(BaseModel):
    reason: str


@app.post("/applications/{app_id}/decommission")
def decommission_app(app_id: int, b: DecommissionIn, db: Session = Depends(get_db), user: User = Depends(require(*ACCEPTERS))):
    """Soft delete (admin, CTO or CISO). The reason is required and goes to the audit log with the counts of what was stopped."""
    a = db.get(Application, app_id)
    if not a:
        raise HTTPException(404)
    if a.status != "active":
        raise HTTPException(409, "already decommissioned")
    if len(b.reason.strip()) < 5:
        raise HTTPException(422, "say why (a few words, or the ticket reference)")
    counts = lifecycle.decommission(db, a, user.username, b.reason)
    audit(db, user, "application.decommission", f"application:{a.id}", {"name": a.name, **counts})
    db.commit()
    return {"status": a.status, **counts}


class BuildIn(BaseModel):
    action: str  # start | continue | give_up


@app.post("/applications/{app_id}/build-cycle")
def build_cycle(app_id: int, b: BuildIn, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    """Post-onboarding build cycle (onboard.py): a person starts one, continues one that came close, or gives up on an application."""
    a = db.get(Application, app_id)
    if not a or a.status != "active":
        raise HTTPException(404)
    if b.action == "give_up":
        if a.build_state not in ("close", "failed", ""):
            raise HTTPException(409, f"nothing to give up on: the state is '{a.build_state or 'untried'}'")
        a.build_state = "given_up"
    elif b.action in ("start", "continue"):
        if a.build_state in ("building", "buildable"):
            raise HTTPException(409, f"already {a.build_state}")
        if not onboard.start(db, a, user.username):
            raise HTTPException(409, "no repository synced yet, or a sandbox run is already queued or running (one at a time)")
    else:
        raise HTTPException(422, "action must be start, continue or give_up")
    audit(db, user, f"application.build_{b.action}", f"application:{a.id}", {"name": a.name})
    db.commit()
    return app_out(a)


@app.post("/applications/{app_id}/reinstate")
def reinstate_app(app_id: int, db: Session = Depends(get_db), user: User = Depends(require(*ACCEPTERS))):
    a = db.get(Application, app_id)
    if not a:
        raise HTTPException(404)
    if a.status == "active":
        raise HTTPException(409, "not decommissioned")
    lifecycle.reinstate(a)
    audit(db, user, "application.reinstate", f"application:{a.id}", {"name": a.name})
    db.commit()
    return app_out(a)


@app.post("/applications/{app_id}/sync/gitlab")
def sync_gitlab(app_id: int, db: Session = Depends(get_db), user: User = Depends(require(*WRITERS))):
    a = db.get(Application, app_id)
    if not a:
        raise HTTPException(404)
    if a.status != "active":
        raise HTTPException(409, "this application is decommissioned")
    if not a.repositories:
        raise HTTPException(422, "application has no GitLab paths configured")
    steps = autosync.sync_steps(db, a, user)  # inventory, GitLab findings, OSV refresh: one button, three steps
    if not any(v["ok"] for v in steps.values()):
        raise HTTPException(502, "; ".join(f"{k}: {v['error']}" for k, v in steps.items()))
    return {**(steps["inventory"] if steps["inventory"]["ok"] else {}), "steps": steps}


# ---- composition inventory ----
@app.get("/inventory")
def inventory(q: str = "", product: str = "", application_id: int | None = None, ecosystem: str = "", db: Session = Depends(get_db), _: User = Depends(current_user)):
    stmt = select(Observation, Application.name).join(Application).where(Application.status == "active").order_by(Observation.name, Observation.version)
    if q.strip():
        stmt = stmt.where(Observation.name.ilike(f"%{q.strip()}%"))
    if product:
        stmt = stmt.where(func.lower(Application.product) == product.lower())
    if application_id:
        stmt = stmt.where(Observation.application_id == application_id)
    if ecosystem:  # "Runtime", "Container image", or a package ecosystem; "packages" is everything else
        stmt = stmt.where(Observation.ecosystem.in_(NON_PACKAGE) if ecosystem == "runtimes" else Observation.ecosystem.notin_(NON_PACKAGE) if ecosystem == "packages" else Observation.ecosystem == ecosystem)
    t = now()
    return [
        {"application": name, "repository": o.repository, "ecosystem": o.ecosystem, "name": o.name,
         "version": o.version, "manifest_path": o.manifest_path, "source": o.source, "commit_sha": o.commit_sha,
         "collected_at": o.collected_at, "age_days": (t - o.collected_at).days,
         "stale": t - o.collected_at > cve.STALE_AFTER,
         "lifecycle": runtime_status(o.name, o.version) if o.ecosystem == "Runtime" else ""}
        for o, name in db.execute(stmt.limit(500))
    ]


# ---- CVE impact ----
@app.post("/cve/{cve_id}/impact")
def cve_impact(cve_id: str, db: Session = Depends(get_db), user: User = Depends(require(*SECURITY))):
    cve_id = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise HTTPException(422, "expected a CVE id like CVE-2021-44228")
    try:
        adv = cve.fetch_advisory(cve_id)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except Exception as e:
        raise HTTPException(502, f"advisory source unavailable: {e}")

    t = now()
    obs = [
        {"application_id": o.application_id, "repository": o.repository, "ecosystem": o.ecosystem, "name": o.name,
         "version": o.version, "manifest_path": o.manifest_path, "source": o.source, "collected_at": o.collected_at,
         "commit_sha": o.commit_sha}
        for o in db.query(Observation)
    ]
    matched = cve.correlate(adv, obs, t)
    has_inventory = {r for (r,) in db.execute(select(Observation.application_id).distinct())}

    results = []
    for a in db.query(Application).filter(Application.status == "active").order_by(Application.name):
        m = matched.get(a.id)
        if not m:
            m = {"outcome": "unknown", "evidence": [],
                 "reason": "No observation of this component" if a.id in has_inventory else "No inventory collected for this application"}
        results.append({
            "application_id": a.id, "application": a.name, "criticality": a.criticality,
            "business_owner": a.business_owner, "engineering_owner": a.engineering_owner,
            "environments": [e.type for e in a.environments], "rule_version": cve.RULE_VERSION, **m,
        })
    order = {"confirmed_affected": 0, "potentially_affected": 1, "unknown": 2, "confirmed_not_affected": 3}
    results.sort(key=lambda r: (order[r["outcome"]], r["application"]))
    counts = {k: sum(r["outcome"] == k for r in results) for k in order}
    audit(db, user, "cve.impact", cve_id, counts)
    db.commit()
    return {"advisory": adv, "evaluated_at": t, "counts": counts, "results": results}


# ---- audit ----
@app.get("/audit")
def audit_log(limit: int = 100, db: Session = Depends(get_db), _: User = Depends(require(*SECURITY))):
    rows = db.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(min(limit, 500))
    return [{"at": r.at, "actor": r.actor, "action": r.action, "entity": r.entity, "detail": r.detail} for r in rows]
