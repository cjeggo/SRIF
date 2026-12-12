"""Admin > Models: credentials (one key per provider account), the registry of AI models SRIF may call, which one does what, the call log (Decision 33)."""
import json
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from . import config, gateway
from .auth import audit, require
from .db import get_db
from .models import ModelCall, ModelCredential, ModelEntry, User, now

router = APIRouter(prefix="/admin")
admin = require("admin")
PROVIDERS = ("anthropic", "openrouter", "local")  # a credential's provider is the route of the models that may use it


# ---- credentials: the key is entered once per provider account ----
class CredentialIn(BaseModel):
    name: str
    provider: str
    api_key: str = ""  # empty on update = keep the stored one


def credential_out(c: ModelCredential, db: Session) -> dict:
    return {"id": c.id, "name": c.name, "provider": c.provider, "has_key": bool(c.api_key), "created_by": c.created_by, "created_at": c.created_at,
            "used_by": [e.name for e in db.query(ModelEntry).filter(ModelEntry.credential_id == c.id).order_by(ModelEntry.name)]}


def _cred(db: Session, cid: int) -> ModelCredential:
    c = db.get(ModelCredential, cid)
    if not c:
        raise HTTPException(404)
    return c


@router.post("/model-credentials", status_code=201)
def create_credential(b: CredentialIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    errs = []
    if not 1 <= len(b.name.strip()) <= 60:
        errs.append("name: 1 to 60 characters")
    if b.provider not in PROVIDERS:
        errs.append(f"provider must be one of {', '.join(PROVIDERS)}")
    if b.provider != "local" and not b.api_key.strip():
        errs.append("a key is required")
    if db.query(ModelCredential).filter_by(name=b.name.strip()).first():
        errs.append("that name is already used")
    if errs:
        raise HTTPException(422, "; ".join(errs))
    c = ModelCredential(name=b.name.strip(), provider=b.provider, api_key=config._fernet().encrypt(b.api_key.strip().encode()).decode() if b.api_key.strip() else "", created_by=me.username)
    db.add(c)
    db.flush()
    audit(db, me, "model.credential.create", f"model-credential:{c.id}", {"name": c.name, "provider": c.provider})
    db.commit()
    return credential_out(c, db)


@router.put("/model-credentials/{cid}")
def update_credential(cid: int, b: CredentialIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    c = _cred(db, cid)
    if not 1 <= len(b.name.strip()) <= 60 or db.query(ModelCredential).filter(ModelCredential.name == b.name.strip(), ModelCredential.id != cid).first():
        raise HTTPException(422, "name: 1 to 60 characters, and not already used")
    c.name = b.name.strip()  # the provider cannot change: models using it were approved for that provider
    if b.api_key.strip():
        c.api_key = config._fernet().encrypt(b.api_key.strip().encode()).decode()
    audit(db, me, "model.credential.update", f"model-credential:{c.id}", {"name": c.name, "key_replaced": bool(b.api_key.strip())})
    db.commit()
    return credential_out(c, db)


@router.delete("/model-credentials/{cid}")
def delete_credential(cid: int, db: Session = Depends(get_db), me: User = Depends(admin)):
    c = _cred(db, cid)
    users = [e.name for e in db.query(ModelEntry).filter(ModelEntry.credential_id == cid)]
    if users:
        raise HTTPException(409, f"in use by {', '.join(users)}: give those models another credential first")
    audit(db, me, "model.credential.delete", f"model-credential:{c.id}", {"name": c.name})
    db.delete(c)
    db.commit()


# ---- model entries ----
class ModelIn(BaseModel):
    name: str
    route: str
    model_id: str
    endpoint: str = ""
    credential_id: int | None = None
    hosts: list[dict] = []
    price_in: float = 0
    price_out: float = 0
    data_allowed: list[str] = []
    revoke: bool = False
    approve: bool = False  # the admin saving this records the approval (CTO and CISO sign-off recorded in the note)
    approval_note: str = ""


def out(e: ModelEntry) -> dict:
    return {"id": e.id, "name": e.name, "route": e.route, "model_id": e.model_id, "endpoint": e.endpoint, "credential_id": e.credential_id,
            "credential": e.credential.name if e.credential else "", "has_key": bool(e.credential and e.credential.api_key), "hosts": e.hosts or [],
            "price_in": e.price_in, "price_out": e.price_out, "status": gateway.status(e), "approved_by": e.approved_by, "approved_at": e.approved_at,
            "approval_note": e.approval_note, "data_allowed": e.data_allowed or [], "review_expires": e.review_expires,
            "strix_extra_body": json.dumps(gateway.extra_body(e), separators=(",", ":")) if e.route == "openrouter" else ""}


def uses() -> dict:
    try:
        return json.loads(config.get("models.uses") or "{}")
    except ValueError:
        return {}


def _get(db: Session, mid: int) -> ModelEntry:
    e = db.get(ModelEntry, mid)
    if not e:
        raise HTTPException(404)
    return e


def _fields(b: ModelIn, db: Session, keep: ModelEntry | None) -> dict:
    hosts = [{"slug": str(h.get("slug", "")).strip().lower(), "region": str(h.get("region", "")).upper()} for h in b.hosts]
    errs = gateway.validate(b.route, b.model_id, b.endpoint.strip(), hosts, b.data_allowed)
    if not 1 <= len(b.name.strip()) <= 60:
        errs.append("name: 1 to 60 characters")
    if db.query(ModelEntry).filter(ModelEntry.name == b.name.strip(), ModelEntry.id != (keep.id if keep else 0)).first():
        errs.append("that name is already used")
    cred = db.get(ModelCredential, b.credential_id) if b.credential_id else None
    if b.route != "local" and not cred:
        errs.append("pick a credential (add one above if there is none yet)")
    if cred and cred.provider != b.route:
        errs.append(f"credential '{cred.name}' is for {cred.provider}, not {b.route}")
    if b.approve and not (b.approval_note.strip() and b.data_allowed):
        errs.append("to approve, say who signed it off (note) and which data it may receive")
    if errs:
        raise HTTPException(422, "; ".join(errs))
    return {"name": b.name.strip(), "route": b.route, "model_id": b.model_id.strip(), "endpoint": b.endpoint.strip(), "hosts": hosts, "credential_id": b.credential_id,
            "price_in": max(b.price_in, 0), "price_out": max(b.price_out, 0), "data_allowed": b.data_allowed}


def _approve(e: ModelEntry, b: ModelIn, me: User):
    if b.revoke:
        e.approved_by, e.approved_at, e.review_expires = "", None, None
    elif b.approve:
        e.approved_by, e.approved_at, e.approval_note = me.username, now(), b.approval_note.strip()[:300]
        e.review_expires = date.today() + timedelta(days=365)
    elif e.approved_by and (b.route, b.model_id.strip(), b.credential_id if e.credential_id else None, sorted(map(str, b.hosts))) != (e.route, e.model_id, e.credential_id, sorted(map(str, e.hosts or []))):  # a first credential only completes the setup
        e.approved_by, e.approved_at, e.review_expires = "", None, None  # changing the model, its hosts or the account it uses voids the approval: it must be signed off again


@router.get("/models")
def list_models(db: Session = Depends(get_db), _: User = Depends(admin)):
    calls = db.query(ModelCall).order_by(ModelCall.id.desc()).limit(30).all()
    names = {e.id: e.name for e in db.query(ModelEntry)}
    return {"credentials": [credential_out(c, db) for c in db.query(ModelCredential).order_by(ModelCredential.name)],
            "entries": [out(e) for e in db.query(ModelEntry).order_by(ModelEntry.name)], "tasks": gateway.TASKS, "uses": uses(),
            "budget": {"usd": config.get("models.budget_usd"), "tokens": config.get("models.budget_tokens")},
            "calls": [{"at": c.at, "entry": names.get(c.entry_id, c.model), "purpose": c.purpose, "host": c.host, "tokens": c.tokens_in + c.tokens_out,
                       "cost_usd": c.cost_usd, "assessment_id": c.assessment_id, "outcome": c.outcome, "note": c.note} for c in calls]}


@router.post("/models", status_code=201)
def create_model(b: ModelIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    e = ModelEntry(**_fields(b, db, None), created_by=me.username)
    _approve(e, b, me)
    db.add(e)
    db.flush()
    audit(db, me, "model.create", f"model:{e.id}", {"name": e.name, "route": e.route, "model": e.model_id, "hosts": e.hosts, "credential": e.credential_id, "approved": bool(e.approved_by)})
    db.commit()
    return out(e)


@router.put("/models/{mid}")
def update_model(mid: int, b: ModelIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    e = _get(db, mid)
    was = {"route": e.route, "model": e.model_id, "hosts": e.hosts, "credential": e.credential_id, "approved": bool(e.approved_by)}
    fields = _fields(b, db, e)
    _approve(e, b, me)
    for k, v in fields.items():
        setattr(e, k, v)
    audit(db, me, "model.update", f"model:{e.id}", {"name": e.name, "before": was, "after": {"route": e.route, "model": e.model_id, "hosts": e.hosts, "credential": e.credential_id, "approved": bool(e.approved_by)}})
    db.commit()
    db.refresh(e)
    return out(e)


@router.delete("/models/{mid}")
def delete_model(mid: int, db: Session = Depends(get_db), me: User = Depends(admin)):
    e = _get(db, mid)
    if any(v == mid for v in uses().values()):
        raise HTTPException(409, "this model is in use for a task: pick another for it first")
    audit(db, me, "model.delete", f"model:{e.id}", {"name": e.name})
    db.delete(e)
    db.commit()


@router.post("/models/{mid}/test")
def test_model(mid: int, db: Session = Depends(get_db), me: User = Depends(admin)):
    e = _get(db, mid)
    try:
        r = gateway.complete(db, e, "", "Reply with the single word: ok", "test", None, 20)
    except gateway.GatewayError as x:
        audit(db, me, "model.test", f"model:{e.id}", {"ok": False})
        db.commit()
        return {"ok": False, "detail": str(x)[:300]}
    audit(db, me, "model.test", f"model:{e.id}", {"ok": r["outcome"] == "ok", "host": r["host"]})
    db.commit()
    return {"ok": r["outcome"] == "ok", "detail": f"answered by {r['host'] or e.route}; {r['tokens_in'] + r['tokens_out']} tokens; ${r['cost_usd']:.5f}" + (f". {r['note']}" if r["note"] else ""),
            "reply": r["text"][:60]}


class UsesIn(BaseModel):
    uses: dict[str, int | None]
    budget_usd: float | None = None
    budget_tokens: float | None = None


@router.put("/models-uses")
def set_uses(b: UsesIn, db: Session = Depends(get_db), me: User = Depends(admin)):
    chosen = {}
    for task, mid in b.uses.items():
        if task not in gateway.TASKS:
            raise HTTPException(422, f"unknown task {task}")
        if mid is None:
            continue
        e = db.get(ModelEntry, mid)
        if not e or gateway.status(e) != "approved":
            raise HTTPException(422, f"{gateway.TASKS[task]}: pick an approved model")
        chosen[task] = mid
    config.put(db, "models.uses", json.dumps(chosen), me.username)
    for key, v in (("models.budget_usd", b.budget_usd), ("models.budget_tokens", b.budget_tokens)):
        if v is not None:
            if v <= 0:
                raise HTTPException(422, "budgets must be greater than zero")
            config.put(db, key, str(v), me.username)
    audit(db, me, "model.uses", "models", {"uses": chosen})
    db.commit()
    return {"uses": chosen}


def move_entry_keys(db: Session):
    """One-off, idempotent: a key stored on a model entry (first version) becomes a credential of its own, which the entry then uses."""
    for e in db.query(ModelEntry).filter(ModelEntry.api_key != "", ModelEntry.credential_id.is_(None)):
        name = f"{e.name} key"
        if db.query(ModelCredential).filter_by(name=name).first():
            name = f"{name} ({e.id})"
        c = ModelCredential(name=name[:60], provider=e.route, api_key=e.api_key, created_by="migration")
        db.add(c)
        db.flush()
        e.credential_id, e.api_key = c.id, ""
    db.commit()
