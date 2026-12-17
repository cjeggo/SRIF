import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from . import config, gitlab, jira
from .auth import ROLES, audit, hash_pw, require
from .db import get_db
from .models import Application, Finding, ImageSubstitution, RegistryConnection, Repository, User, now

router = APIRouter(prefix="/admin")
admin = require("admin")
MIN_PASSWORD = 10


def _pw(p: str):
    if len(p) < MIN_PASSWORD:
        raise HTTPException(422, f"password must be at least {MIN_PASSWORD} characters")


def user_out(u: User) -> dict:
    return {"id": u.id, "username": u.username, "role": u.role, "active": u.active}


# ---- users ----
class UserIn(BaseModel):
    username: str
    role: str
    password: str


class UserPatch(BaseModel):
    role: str | None = None
    active: bool | None = None
    password: str | None = None


@router.get("/users")
def list_users(db: Session = Depends(get_db), _: User = Depends(admin)):
    return [user_out(u) for u in db.query(User).order_by(User.username)]


@router.post("/users", status_code=201)
def create_user(b: UserIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    if not re.fullmatch(r"[a-z0-9_.-]{3,32}", b.username):
        raise HTTPException(422, "username: 3-32 characters, lowercase letters, digits, . _ -")
    if b.role not in ROLES:
        raise HTTPException(422, f"role must be one of {', '.join(ROLES)}")
    _pw(b.password)
    if db.query(User).filter_by(username=b.username).first():
        raise HTTPException(409, "username already exists")
    u = User(username=b.username, role=b.role, password_hash=hash_pw(b.password), active=True)
    db.add(u)
    db.flush()
    audit(db, me, "user.create", f"user:{u.username}", {"role": u.role})
    db.commit()
    return user_out(u)


@router.put("/users/{user_id}")
def update_user(user_id: int, b: UserPatch, db: Session = Depends(get_db), me: User = Depends(admin)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404)
    losing_admin = u.role == "admin" and ((b.role and b.role != "admin") or b.active is False)
    if losing_admin and db.query(User).filter_by(role="admin", active=True).count() <= 1:
        raise HTTPException(409, "cannot remove or deactivate the last active admin")
    if u.id == me.id and b.active is False:
        raise HTTPException(409, "you cannot deactivate your own account")
    changes = {}
    if b.role is not None:
        if b.role not in ROLES:
            raise HTTPException(422, f"role must be one of {', '.join(ROLES)}")
        changes["role"] = [u.role, b.role]
        u.role = b.role
    if b.active is not None:
        changes["active"] = b.active
        u.active = b.active
    if b.password:
        _pw(b.password)
        u.password_hash = hash_pw(b.password)
        changes["password"] = "reset"
    audit(db, me, "user.update", f"user:{u.username}", changes)
    db.commit()
    return user_out(u)


# ---- settings ----
class SettingIn(BaseModel):
    value: str


@router.get("/settings")
def get_settings(db: Session = Depends(get_db), _: User = Depends(admin)):
    return {"settings": config.describe(db), "jira_mode": "jira" if jira.configured() else "stub"}


@router.put("/settings/{key}")
def set_setting(key: str, b: SettingIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    if key not in config.REGISTRY:
        raise HTTPException(404, "unknown setting")
    if not b.value.strip():
        raise HTTPException(422, "value is empty; use Clear to remove a setting")
    if err := config.validate(key, b.value.strip()):
        raise HTTPException(422, f"{config.REGISTRY[key]['label']} {err}")
    config.put(db, key, b.value.strip(), me.username)
    audit(db, me, "setting.set", key)  # never log the value
    db.commit()
    return {"ok": True}


@router.delete("/settings/{key}")
def clear_setting(key: str, db: Session = Depends(get_db), me: User = Depends(admin)):
    if key not in config.REGISTRY:
        raise HTTPException(404, "unknown setting")
    config.clear(db, key)
    audit(db, me, "setting.clear", key)
    db.commit()
    return {"ok": True}


@router.post("/settings/test/{group}")
def test_connection(group: str, db: Session = Depends(get_db), _: User = Depends(admin)):
    try:
        if group == "gitlab":
            repo = db.query(Repository).first()
            if not repo:
                return {"ok": False, "detail": "No application has a GitLab path yet, so there is nothing to test against."}
            with gitlab._client() as c:
                n = len(gitlab.resolve_projects(c, repo.gitlab_path))
            return {"ok": True, "detail": f"Reached GitLab; '{repo.gitlab_path}' resolves to {n} project(s)."}
        if group == "jira":
            if not jira.configured():
                return {"ok": False, "detail": "Jira URL and token are not both set. SRIF is using the local stub."}
            return {"ok": True, "detail": f"Authenticated to Jira as {jira.myself()}."}
        if group == "dynamic assessment":
            from .compute import Executor, ProviderError
            try:
                Executor().status("connection-test")
            except ProviderError as e:  # an authenticated request for an environment that does not exist answers 404
                if "(404)" in str(e):
                    return {"ok": True, "detail": "Reached the executor and the token was accepted."}
                raise
            return {"ok": False, "detail": "Unexpected answer from the executor."}
    except Exception as e:
        return {"ok": False, "detail": f"{type(e).__name__}: {e}"}
    raise HTTPException(404, "nothing to test for that group")


# ---- registries (Admin > Registries) ----
KINDS = ("gitlab", "nexus", "acr", "docker", "maven", "npm", "pypi", "other")
PURPOSES = ("images", "packages", "both")


class RegistryIn(BaseModel):
    name: str
    kind: str
    url: str
    product: str = ""
    purpose: str = "packages"
    username: str = ""
    token: str = ""  # empty on update = keep the stored one


def _get(db: Session, model, oid: int):
    row = db.get(model, oid)
    if not row:
        raise HTTPException(404)
    return row


def registry_out(r: RegistryConnection) -> dict:
    return {"id": r.id, "name": r.name, "kind": r.kind, "url": r.url, "product": r.product, "purpose": r.purpose, "username": r.username,
            "has_token": bool(r.token), "status": r.status, "status_detail": r.status_detail, "checked_at": r.checked_at,
            "updated_by": r.updated_by, "updated_at": r.updated_at}


def _check(r: RegistryConnection):
    """Ask the executor to reach the registry from the execution VM; store the outcome on the row."""
    from .compute import Executor, ProviderError
    token = config._fernet().decrypt(r.token.encode()).decode() if r.token else ""
    try:
        res = Executor().registry_check(r.url, r.username, token, r.purpose in ("images", "both"))
        r.status, r.status_detail = res["status"], res["detail"]
    except ProviderError as e:
        r.status, r.status_detail = "unchecked", f"could not ask the executor: {str(e)[:300]}"
    r.checked_at = now()


def _registry_fields(b: RegistryIn, db: Session) -> dict:
    from urllib.parse import urlparse
    u = urlparse(b.url.strip())
    errs = []
    if not 1 <= len(b.name.strip()) <= 60:
        errs.append("name: 1 to 60 characters")
    if b.kind not in KINDS:
        errs.append(f"kind must be one of {', '.join(KINDS)}")
    if u.scheme != "https" or not u.hostname or len(b.url) > 500:
        errs.append("url must be an https:// address (builds reach registries over HTTPS only)")
    if b.purpose not in PURPOSES:
        errs.append("purpose must be images, packages or both")
    products = {p for (p,) in db.query(Application.product).filter(Application.status == "active").distinct() if p}
    if b.product and b.product not in products:
        errs.append(f"product must be empty (shared) or one of: {', '.join(sorted(products))}")
    if len(b.username) > 200 or len(b.token) > 4000:
        errs.append("username or token too long")
    if errs:
        raise HTTPException(422, "; ".join(errs))
    return {"name": b.name.strip(), "kind": b.kind, "url": b.url.strip(), "product": b.product, "purpose": b.purpose, "username": b.username.strip()}


@router.get("/registries")
def list_registries(db: Session = Depends(get_db), _: User = Depends(admin)):
    return {"connections": [registry_out(r) for r in db.query(RegistryConnection).order_by(RegistryConnection.product, RegistryConnection.name)],
            "substitutions": [{"id": s.id, "source": s.source, "target": s.target, "note": s.note, "created_by": s.created_by, "created_at": s.created_at}
                              for s in db.query(ImageSubstitution).order_by(ImageSubstitution.source)],
            "products": sorted({p for (p,) in db.query(Application.product).filter(Application.status == "active").distinct() if p}), "kinds": KINDS}


@router.post("/registries", status_code=201)
def create_registry(b: RegistryIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    r = RegistryConnection(**_registry_fields(b, db), updated_by=me.username, updated_at=now())
    r.token = config._fernet().encrypt(b.token.encode()).decode() if b.token else ""
    db.add(r)
    db.flush()
    _check(r)
    audit(db, me, "registry.create", f"registry:{r.id}", {"name": r.name, "host": r.url.split("/")[2], "product": r.product, "token": bool(b.token)})
    db.commit()
    return registry_out(r)


@router.put("/registries/{rid}")
def update_registry(rid: int, b: RegistryIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    r = _get(db, RegistryConnection, rid)
    for k, v in _registry_fields(b, db).items():
        setattr(r, k, v)
    if b.token:
        r.token = config._fernet().encrypt(b.token.encode()).decode()
    r.updated_by, r.updated_at = me.username, now()
    _check(r)
    audit(db, me, "registry.update", f"registry:{r.id}", {"name": r.name, "token_replaced": bool(b.token)})
    db.commit()
    return registry_out(r)


@router.post("/registries/{rid}/check")
def check_registry(rid: int, db: Session = Depends(get_db), _: User = Depends(admin)):
    r = _get(db, RegistryConnection, rid)
    _check(r)
    db.commit()
    return registry_out(r)


@router.delete("/registries/{rid}")
def delete_registry(rid: int, db: Session = Depends(get_db), me: User = Depends(admin)):
    r = _get(db, RegistryConnection, rid)
    audit(db, me, "registry.delete", f"registry:{r.id}", {"name": r.name})
    db.delete(r)
    db.commit()
    return {"ok": True}


class SubstitutionIn(BaseModel):
    source: str
    target: str
    note: str = ""


@router.post("/substitutions", status_code=201)
def create_substitution(b: SubstitutionIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    from . import plan as planlib
    src, tgt = b.source.strip(), b.target.strip()
    if not planlib.IMAGE.match(src.lower()) or not planlib.IMAGE.match(tgt.lower()):
        raise HTTPException(422, "source and target must be image references, e.g. registry.example.com/my-org/java21jre and eclipse-temurin:21-jre")
    if not planlib.base_image_allowed(tgt, planlib.image_patterns(config.get("dsari.base_images"))[0]):
        raise HTTPException(422, f"{tgt} is not on the base-image allow-list, so it could not be used either")
    ref = planlib.image_ref(src)
    if db.query(ImageSubstitution).filter_by(source=ref).first():
        raise HTTPException(409, f"{ref} already has a substitution; delete it first")
    s = ImageSubstitution(source=ref, target=tgt, note=b.note.strip()[:1000], created_by=me.username, created_at=now())
    db.add(s)
    db.flush()
    audit(db, me, "substitution.create", f"substitution:{s.id}", {"source": ref, "target": tgt})
    db.commit()
    return {"id": s.id, "source": ref, "target": tgt}


@router.delete("/substitutions/{sid}")
def delete_substitution(sid: int, db: Session = Depends(get_db), me: User = Depends(admin)):
    s = _get(db, ImageSubstitution, sid)
    audit(db, me, "substitution.delete", f"substitution:{s.id}", {"source": s.source, "target": s.target})
    db.delete(s)
    db.commit()
    return {"ok": True}


@router.post("/evidence-backfill")
def evidence_backfill(db: Session = Depends(get_db), user: User = Depends(admin)):
    """One-off: queue automatic evidence for the findings onboarded before it existed (known-exploited ones only, deduplicated, active applications). Only queues: nothing
    starts until dsari.auto_evidence is on, and each request still waits for the settle time. Safe to repeat: findings that already have a request are skipped."""
    from . import evidence
    n = evidence.discover(db, None)
    audit(db, user, "evidence.backfill", "evidence", {"queued": n})
    db.commit()
    from .models import EvidenceRequest
    return {"queued": n, "waiting": db.query(EvidenceRequest).filter(EvidenceRequest.state == "queued").count()}


@router.get("/decommissioned-applications")
def decommissioned_applications(db: Session = Depends(get_db), _: User = Depends(admin)):
    """The applications that dropped out of every view, with who and why; reinstated from here. (Hard delete will sit here too, once evidence retention is decided.)"""
    rows = db.query(Application).filter(Application.status == "decommissioned").order_by(Application.decommissioned_at.desc())
    return [{"id": a.id, "name": a.name, "product": a.product, "decommissioned_at": a.decommissioned_at, "decommissioned_by": a.decommissioned_by, "reason": a.decommission_reason,
             "findings": db.query(Finding).filter_by(application_id=a.id).count(), "open_findings": db.query(Finding).filter_by(application_id=a.id, state="open").count()} for a in rows]
