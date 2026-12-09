import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from . import config, gitlab, jira
from .auth import ROLES, audit, hash_pw, require
from .db import get_db
from .models import Repository, User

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
