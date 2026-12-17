"""Daily automatic sync, run by the worker when it has no assessment to do.

Every application with GitLab paths gets one sync a day: inventory, GitLab findings, OSV refresh (the fix-date and rating
lookups then start themselves). To go easy on GitLab the applications are NOT synced together: they get slots spread over a
window that starts at `sync.start_hour_utc`, at least MIN_GAP apart, and the worker does at most one application per
MIN_GAP. A VM that was off simply catches up one application at a time. A failure is retried after RETRY, not in a loop.
The audit events are the ones a manual sync writes (actor `system`), so the Findings "last sync" line needs nothing else.
"""
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import func

from . import config, enrich, fixdate, gitlab, gitlab_vulns
from . import findings as fnd
from .auth import audit
from .db import SessionLocal
from .models import Application, AuditEvent, now
from .sync import sync_inventory

MIN_GAP = timedelta(minutes=10)
RETRY = timedelta(hours=1)
SYSTEM = SimpleNamespace(username="system")
STARTED = time.time()
SETTLE = 120  # seconds after the worker starts: the API runs its schema migrations on boot, and a sync meanwhile deadlocks with them


def slot_offsets(ids: list[int], window: timedelta) -> dict[int, timedelta]:
    """Spread the applications over the window, one slot each, never closer than MIN_GAP."""
    gap = max(MIN_GAP, window / max(len(ids), 1))
    return {i: gap * n for n, i in enumerate(sorted(ids))}


def current_slot(offset: timedelta, start_hour: int, at: datetime) -> datetime:
    """The latest slot at or before `at`: today's if it has begun, otherwise yesterday's."""
    today = at.replace(hour=start_hour, minute=0, second=0, microsecond=0) + offset
    return today if today <= at else today - timedelta(days=1)


def pick(ids: list[int], last_ok: dict[int, datetime], last_fail: dict[int, datetime], last_any: datetime | None, at: datetime, start_hour: int, window: timedelta) -> int | None:
    """The one application to sync now, or None. Due = its latest slot has passed with no successful sync since."""
    if last_any and at - last_any < MIN_GAP:
        return None
    offs = slot_offsets(ids, window)
    due = []
    for i in ids:
        slot = current_slot(offs[i], start_hour, at)
        if (last_ok.get(i) or datetime.min.replace(tzinfo=timezone.utc)) < slot and not (last_fail.get(i) and at - last_fail[i] < RETRY):
            due.append((slot, i))
    return min(due)[1] if due else None  # the one most overdue


def _last(db, action: str) -> dict[int, datetime]:
    rows = db.query(AuditEvent.entity, func.max(AuditEvent.at)).filter(AuditEvent.action == action, AuditEvent.entity.like("application:%")).group_by(AuditEvent.entity)
    return {int(e.split(":")[1]): at for e, at in rows}


def sync_one(db, a: Application) -> dict:
    """The three steps in order. Each writes the same audit event as its button, so a partial run still shows what it did."""
    ent = f"application:{a.id}"
    inv = sync_inventory(db, a)
    audit(db, SYSTEM, "gitlab.sync", ent, inv)
    db.commit()
    imp = gitlab_vulns.import_app(db, a)
    audit(db, SYSTEM, "findings.import_gitlab", ent, imp)
    db.commit()
    ref = fnd.refresh(db, a)
    audit(db, SYSTEM, "findings.refresh", ent, ref)
    db.commit()
    fixdate.start()
    enrich.start()
    return {"observations": inv["observations"], "gitlab_findings": imp["fetched"], "osv_components": ref["components_checked"]}


def sync_steps(db, a: Application, actor) -> dict:
    """The manual button: the same three steps, each on its own, so one failing does not hide the others.
    Returns {step: {"ok": True, **summary} | {"ok": False, "error": text}}; each success writes the audit event its own button writes."""
    ent, out = f"application:{a.id}", {}
    for name, action, fn in (("inventory", "gitlab.sync", sync_inventory), ("gitlab_findings", "findings.import_gitlab", gitlab_vulns.import_app), ("refresh", "findings.refresh", fnd.refresh)):
        try:
            r = fn(db, a)
            audit(db, actor, action, ent, r)
            db.commit()
            out[name] = {"ok": True, **r}
        except Exception as e:
            db.rollback()
            out[name] = {"ok": False, "error": (str(e) or type(e).__name__)[:300]}
    if out["gitlab_findings"]["ok"] or out["refresh"]["ok"]:
        fixdate.start()
        enrich.start()
    return out


def tick():
    """Called by the worker when idle. Cheap when nothing is due."""
    if time.time() - STARTED < SETTLE or config.get("sync.enabled").lower() != "on" or not config.get("gitlab.token"):
        return
    start, window = int(float(config.get("sync.start_hour_utc"))), timedelta(hours=float(config.get("sync.window_hours")))
    with SessionLocal() as db:
        ids = [a.id for a in db.query(Application).filter(Application.repositories.any(), Application.status == "active")]
        ok, bad = _last(db, "sync.auto"), _last(db, "sync.auto_failed")
        last_any = max([*ok.values(), *bad.values()], default=None)
        i = pick(ids, ok, bad, last_any, now(), start, window)
        if i is None:
            return
        a = db.get(Application, i)
        try:
            summary = sync_one(db, a)
            audit(db, SYSTEM, "sync.auto", f"application:{a.id}", summary)
        except Exception as e:  # GitLab down, token revoked, rate limited: say so on the Findings line and retry in an hour
            db.rollback()
            audit(db, SYSTEM, "sync.auto_failed", f"application:{a.id}", {"error": (str(e) or type(e).__name__)[:300]})
        db.commit()
