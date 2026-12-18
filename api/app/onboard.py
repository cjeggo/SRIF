"""Post-onboarding build cycle: can SRIF build and start this application in a sandbox? Settled once, then replayed (Decision: user, 2026-12-17).
States (Application.build_state): '' untried | building | buildable | close | failed | given_up.
A cycle is one Sandbox DAST run in build-only mode (no Strix) with up to ATTEMPTS plan revisions. 'close' = it got as far as deploying but the checks never passed:
a person says continue (another cycle) or give up. 'failed' = it never got past building; it is retried only on request."""
import re
from datetime import date

from sqlalchemy import select

from . import config, evidence
from .models import Application, Assessment, Observation, now

ATTEMPTS = 10
ACTIVE = ("queued", "running")


def classify(a: Assessment) -> tuple[str, str]:
    """(state, note) of a finished cycle run, from what it did."""
    if a.status == "completed":
        m = re.findall(r"(\d+) of (\d+) probes passed", a.log or "")
        if m and m[-1][0] != m[-1][1]:  # it started, but a check failed: not replayable (retained_plan wants every probe passed), so a person decides (run 143: a client library was the entry repository)
            return "close", f"it built and started, but only {m[-1][0]} of {m[-1][1]} checks passed"
        return "buildable", "built and started; its checks passed"
    log = a.log or ""
    why = next((ln.split("Why:", 1)[1].strip() for ln in log.splitlines() if "Why:" in ln), "")[:300]
    if evidence.capacity_problem(log, []):
        return "", "the model provider refused or limited the run"
    if a.cancel_requested or a.status == "cancelled":
        return "", "cancelled"
    if "Stage: deploying" in log:  # the images built and the stack started: worth another go
        return "close", why or "it built and started, but the checks never passed"
    return "failed", why or "it never got past building"


def start(db, app: Application, who: str, target: str = "") -> Assessment | None:
    """Queue one cycle for the application. None when it has no repository yet or a sandbox run is already active."""
    repos = sorted(db.scalars(select(Observation.repository).where(Observation.application_id == app.id).distinct()))
    if not repos or db.query(Assessment).filter(Assessment.status.in_(ACTIVE)).first():
        return None
    done = {r: db.query(Assessment.id).filter(Assessment.kind.in_(("dynamic", "exploit")), Assessment.target == r, Assessment.status == "completed").scalar() or 0 for r in repos}
    prev = db.get(Assessment, app.build_run_id) if app.build_state in ("close", "failed") and app.build_run_id else None
    if target not in repos:  # asked for, else a continued cycle stays on its repository, else the one that last built, else the first
        target = prev.target if prev and prev.target in repos else sorted(repos, key=lambda r: -done[r])[0]
    a = Assessment(application_id=app.id, target=target, environment="repository", profile="standard", kind="sandbox-dast", initiator=who,
                   justification="Post-onboarding build cycle: can this application be built and started in a sandbox?",
                   config={"kind": "sandbox-dast", "target": target, "application": app.name, "testing_policy": app.testing_policy, "build_only": True,
                           "max_attempts": ATTEMPTS, "max_minutes": 150, "authorised_by": who, "authorised_on": str(date.today())})
    if prev and prev.target == target:  # continue: start from the last plan of the run that stopped, not from the analysis
        a.config = {**a.config, "resume_from": app.build_run_id}
    db.add(a)
    db.flush()
    app.build_state, app.build_run_id, app.build_note = "building", a.id, ""
    return a


def finish(db):
    """Record the outcome of cycles whose run has ended."""
    for app in db.query(Application).filter(Application.build_state == "building"):
        a = db.get(Assessment, app.build_run_id) if app.build_run_id else None
        if a and a.status in ACTIVE:
            continue
        app.build_state, app.build_note = classify(a) if a else ("", "the run is gone")
        app.build_checked_at = now()


def tick(db):
    """Idle worker: settle finished cycles; with dsari.build_cycle on, start one for the next untried application (one at a time)."""
    finish(db)
    if config.get("dsari.build_cycle").lower() != "on" or evidence.paused():
        return
    for app in db.query(Application).filter(Application.status == "active", Application.build_state == "").order_by(Application.id):
        if start(db, app, evidence.SYSTEM):
            return
        break  # nothing is free (a run is active) or this one has no repository: look again next tick
