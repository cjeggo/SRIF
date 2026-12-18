"""Post-onboarding build cycle: can SRIF build and start this application in a sandbox? Settled once, then replayed (Decision: user, 2026-12-17).
States (Application.build_state): '' untried | building | buildable | close | failed | given_up.
A cycle is one Sandbox DAST run in build-only mode (no Strix) with up to ATTEMPTS plan revisions. 'close' = it got as far as deploying but the checks never passed:
a person says continue (another cycle) or give up. 'failed' = it never got past building; it is retried only on request."""
import re
from datetime import date

from sqlalchemy import func, select

from . import config, evidence
from .models import Application, Assessment, EvidenceRequest, Observation, now

ATTEMPTS = 10
ACTIVE = ("queued", "running")


def credential_walls(text: str) -> set[str]:
    """The registries that answered 401 Unauthorised in a failed build step: it exists and wants a login SRIF does not hold (a 404 would mean it is not there). Keyed by host and
    the start of the path, so the same registry is the same key on every attempt."""
    out = set()
    for i, ln in enumerate(lines := text.splitlines()):
        if re.search(r"(?<!\d)401(?!\d)", ln) and re.search(r"(?i)status code|unauthori[sz]ed|E401|\b401\b.*(?:http|registry)|(?:http|registry).*\b401\b", ln):
            m = re.search(r"https?://([^\s/'\"]+)((?:/[^\s/'\"?]+){0,4})", ln) or (re.search(r"https?://([^\s/'\"]+)((?:/[^\s/'\"?]+){0,4})", lines[i - 1]) if i else None)
            if m:
                out.add(m.group(1) + re.sub(r"/(?:packages|-|v2|virtual_registries).*$", "", m.group(2)) if "/packages/" not in m.group(2) else m.group(1) + m.group(2).split("/packages")[0])
    return out


def hard_stops(text: str) -> dict[str, str]:
    """Things a revised plan cannot fix, found in a failed build attempt: key -> what a person must do. The key is the same on every attempt, so a stop that appears twice running ends the run."""
    out = {f"401 {k}": f"{k} answered 401 Unauthorised, so the registry is there but SRIF holds no login it accepts. Add a registry connection for it in Admin > Registries (a deploy token with the read_package_registry scope)" for k in credential_walls(text)}
    for m in re.finditer(r"(?i)(?:UnknownHostException|Could not resolve host|Name or service not known|Temporary failure in name resolution)\W+([\w-]+(?:\.[\w-]+)+)|[Cc]onnect to ([\w-]+(?:\.[\w-]+)+)(?::\d+)?[^\n]{0,80}(?:timed out|refused)", text):
        h = m.group(1) or m.group(2)
        out[f"unreachable {h}"] = f"{h} cannot be reached from the sandbox (no answer or no such host). It needs network access (a person's decision: the egress list is not changed automatically) or is an internal system the build depends on"
    if m := re.search(r"exceeded (\d+) minute limit", text):
        out["limit"] = f"a build step ran past the executor's {m.group(1)}-minute limit. Raise it in Admin > Settings > Dynamic assessment, or treat the application as too heavy to build here"
    return out


def failure_signature(text: str) -> str:
    """The error lines of an attempt with numbers and ids removed: the same signature three attempts running means the revisions are changing nothing that matters."""
    lines = sorted({re.sub(r"[0-9a-f]{7,}|\d+", "#", ln.strip())[:160] for ln in text.splitlines() if re.search(r"(?i)\berror\b|could not|cannot|not found|failed to", ln)})
    return "\n".join(lines) if len(lines) >= 2 else ""


def probes_ok(log: str) -> bool:
    """Did the sandbox checks pass? A check that got an HTTP 4xx answer counts: the application is up and answering, only the path the model guessed (a home page) is not there (HostedPage, runs 144 and 146).
    No checks recorded, a check that got no answer (status 0 or 5xx) and a failed process check do not count."""
    m = re.findall(r"(\d+) of (\d+) probes passed", log)
    if not m:
        return False
    fails = [ln for ln in log.splitlines() if re.match(r"\[[\d:]+\] FAIL ", ln)]
    return len(fails) >= int(m[-1][1]) - int(m[-1][0]) and all(re.search(r"-> 4\d\d\s*$", ln) for ln in fails)


def classify(a: Assessment) -> tuple[str, str]:
    """(state, note) of a finished cycle run, from what it did."""
    if a.status == "completed":
        if not probes_ok(a.log or ""):  # it started, but a check failed outright: a person decides
            m = re.findall(r"(\d+) of (\d+) probes passed", a.log or "")
            return "close", "it built and started, but " + (f"only {m[-1][0]} of {m[-1][1]} checks passed" if m else "its checks did not pass")
        return "buildable", "built and started; its checks passed"
    log = a.log or ""
    why = next((ln.split("Why:", 1)[1].strip() for ln in log.splitlines() if "Why:" in ln), "")[:300]
    if evidence.capacity_problem(log, [why]):  # the planner call itself refused (credits, quota, rate limit) is also the provider, not the application
        return "", "the model provider refused or limited the run"
    if a.cancel_requested or a.status == "cancelled":
        return "", "cancelled"
    if "Stage: deploying" in log:  # the images built and the stack started: worth another go
        return "close", why or "it built and started, but the checks never passed"
    return "failed", why or "it never got past building"


def start(db, app: Application, who: str, target: str = "") -> Assessment | None:
    """Queue one cycle for the application. None when it has no repository yet or a sandbox run is already active."""
    repos = sorted(db.scalars(select(Observation.repository).where(Observation.application_id == app.id).distinct()))
    if not repos or evidence.lanes(db)[1]:  # a read in progress does not stop a build cycle (own lane)
        return None
    done = {r: db.query(func.max(Assessment.id)).filter(Assessment.kind.in_(("dynamic", "exploit", "sandbox-dast")), Assessment.target == r, Assessment.status == "completed").scalar() or 0 for r in repos}  # the repository whose run last completed (a Strix run reached the application through it)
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
        if not app.build_state and "model provider" in app.build_note:
            evidence.pause(db)  # the same back-off as automatic evidence: no new cycle (or automatic run) until it ends
        app.build_checked_at = now()


def tick(db):
    """Idle worker: settle finished cycles; with dsari.build_cycle on, start one for the next untried application (one at a time)."""
    finish(db)
    if config.get("dsari.build_cycle").lower() != "on" or evidence.paused():
        return
    if db.query(EvidenceRequest.id).filter(EvidenceRequest.state == "queued").first():  # reading the source for findings (SAST) never waits on a build, and a build never holds it up: evidence first
        return
    for app in db.query(Application).filter(Application.status == "active", Application.build_state == "").order_by(Application.id):
        if start(db, app, evidence.SYSTEM):
            return
        break  # nothing is free (a run is active) or this one has no repository: look again next tick
