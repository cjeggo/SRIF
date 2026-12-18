"""Automatic evidence gathering (design: vault note "SRIF - Auto Evidence Queue and Compose Builder Design").

A NEW finding (first seen after the switch was turned on, not a duplicate, reachable from outside) gets an evidence request. One scheduler step at a time, only when the worker is idle:
settle what finished, find new findings, start the next request. Rungs in order: Targeted Intelligent SAST (reads the source), then a Sandbox DAST run of the application. Stops at strong evidence, or when
the only rung left is External DAST (a person must authorise that: it is never started here). A rung is tried once; only a person's request tries it again. The decisions are pure functions below.
"""
import re
import time
import traceback
from datetime import date, datetime, timedelta, timezone

from . import config, ladder
from .db import SessionLocal
from .models import Application, Assessment, EvidenceRequest, Finding, ModelCall, now

ACTIVE = ("queued", "running")
SYSTEM = "srif-auto"
NO_SANDBOX = "the read was not conclusive and this application has no working sandbox recipe: External DAST is suggested (a person must authorise a target), or run Sandbox DAST once by hand to enable sandbox attempts"
SUGGEST = "evidence is still weak after reading and the sandbox: External DAST is suggested (it needs a person to authorise a target; SRIF never starts it)"
# The model provider says no (credit, quota, too many requests, key): SRIF does not work around it and does not keep trying. It waits, 1 hour first, doubling each time (up to 24).
LOG_MARKS = ("The model provider refused Strix's request", "The model provider rate-limited Strix")  # the wording of exploit.strix_failure
INFRA = re.compile(r"executor (refused|lost|unreachable)|Executor unreachable|Worker restarted|Connection refused|No such container|could not reach its model provider", re.I)  # lost to the infrastructure, not to the finding
NOTE = re.compile(r"\b(401|402|403|429)\b|insufficient|payment required|credit|quota|rate.?limit|too many requests|key limit", re.I)  # an error from a model call
BACKOFF_FIRST_H, BACKOFF_MAX_H = 1, 24


def capacity_problem(log: str, notes: list[str]) -> bool:
    """True when a failed run failed because the model provider refused or limited it (not because of the application or the sandbox)."""
    return any(m in (log or "") for m in LOG_MARKS) or any(NOTE.search(n or "") for n in notes)


def paused() -> bool:
    until = config.get("dsari.auto_evidence_paused_until")
    try:
        return bool(until) and now() < datetime.fromisoformat(until)
    except ValueError:
        return False


def pause(db) -> float:
    """Start or lengthen the wait. Returns the hours."""
    prev = float(config.get("dsari.auto_evidence_backoff_hours") or 0)
    h = BACKOFF_FIRST_H if prev <= 0 else min(prev * 2, BACKOFF_MAX_H)
    config.put(db, "dsari.auto_evidence_backoff_hours", f"{h:g}", SYSTEM)
    config.put(db, "dsari.auto_evidence_paused_until", (now() + timedelta(hours=h)).isoformat(), SYSTEM)
    return h


def wanted(f: dict) -> bool:
    """Known-exploited findings, and (user, 2026-12-18) every critical and high one that source code can speak to: a container image's OS packages cannot be read from the repository.
    Medium and below, and a novel exposure with no finding, wait for MVP phase 4."""
    if f.get("kev"):
        return True
    sev = f.get("cvss_score")
    high = sev >= 7 if sev is not None else str(f.get("severity_label") or "").lower() in ("critical", "high")
    return bool(high and f.get("kind") != "container")


def next_step(source: str, runs: list[dict], tried: list[int], has_sandbox: bool) -> tuple[int | None, str]:
    """(rung to start, "") or (None, why it stops). Order: read the source (a batch, no build) -> only if that left the evidence weak, a sandbox run (one build per application) ->
    only if that is still weak, suggest External DAST. Strong evidence at any rung stops it. Every rung is tried once."""
    lad = ladder.build(source, runs)
    got, head = {r["rung"] for r in lad["rungs"]}, lad["headline"]
    if head and (head["strength"] == "strong" or lad["sufficient"]):
        return None, "strong evidence"
    if 1 not in got and 1 not in tried:
        return 1, ""
    if 2 not in got and 2 not in tried:
        return (2, "") if has_sandbox else (None, NO_SANDBOX)
    return None, SUGGEST


def order_key(r: EvidenceRequest, f: Finding):
    """A person's request first; then known exploited, then the higher score, then the oldest."""
    return (r.origin != "manual", not f.kev, -(f.cvss_score or 0), r.id)


TIERS = ["critical", "high", "medium", "low", "unrated"]
BATCH = 20  # what one sandbox run can try (the claim limit of a run)


def tier(f: Finding) -> int:
    from .routes_risk import bucket
    b = bucket(f)
    return TIERS.index(b) if b in TIERS else len(TIERS)


def settled(r: EvidenceRequest) -> bool:
    """An automatic request waits a little after it appears, so the findings of one sync (or one scan) go into the same run instead of one run each."""
    if r.origin == "manual":
        return True
    t = r.created_at if r.created_at.tzinfo else r.created_at.replace(tzinfo=timezone.utc)
    return now() - t >= timedelta(minutes=float(config.get("dsari.auto_evidence_settle_minutes") or 30))


def _runs(db, ids: list[int]) -> dict:
    from .routes_risk import _test_summary
    return _test_summary(db, ids)


def _has_sandbox(db, application_id: int) -> bool:
    return db.query(Assessment.id).filter_by(application_id=application_id, kind="sandbox-dast", status="completed").first() is not None


def request(db, f: Finding, origin: str) -> EvidenceRequest:
    """Ask for evidence on one finding. A person's request moves an automatic one to the front and is the only way to run a finished one again."""
    r = db.query(EvidenceRequest).filter_by(finding_id=f.id).first()
    if not r:
        r = EvidenceRequest(finding_id=f.id, application_id=f.application_id, origin=origin)
    elif origin == "manual":
        r.origin = "manual"
        if r.state == "stopped":
            r.state, r.tried, r.stop_reason, r.assessment_id = "queued", [], "", None
    r.updated_at = now()
    db.add(r)
    db.flush()
    return r


def settle(db):
    """Requests whose run has finished: stop them, or queue the next rung."""
    handled: set[int] = set()
    for r in db.query(EvidenceRequest).filter_by(state="running"):
        a = db.get(Assessment, r.assessment_id) if r.assessment_id else None
        if a and a.status in ACTIVE:
            continue
        f = db.get(Finding, r.finding_id)
        if a and a.status != "completed" and capacity_problem(a.log, [n for (n,) in db.query(ModelCall.note).filter_by(assessment_id=a.id, outcome="error")]):
            if a.id not in handled:  # the provider said no: wait, and try this rung again afterwards (it was not really tried)
                handled.add(a.id)
                pause(db)
            r.state, r.assessment_id, r.tried = "queued", None, (r.tried or [])[:-1]
            r.stop_reason = "waiting: the model provider refused or limited the last run (credit, quota or rate limit); automatic evidence retries after its pause"
        elif a and a.status == "failed" and INFRA.search(a.log or "") and not str(r.stop_reason).startswith("retried"):
            r.state, r.assessment_id, r.tried = "queued", None, (r.tried or [])[:-1]  # the run was lost to the executor or a restart, not to the finding: once more
            r.stop_reason = "retried once: the run was lost to an infrastructure problem"
        elif not a or a.status != "completed":
            r.state, r.stop_reason = "stopped", f"the run did not finish ({a.status if a else 'gone'}); a person can ask again"
        else:
            if config.get("dsari.auto_evidence_backoff_hours") not in ("", "0"):  # a run got through: the provider is fine again
                config.put(db, "dsari.auto_evidence_backoff_hours", "0", SYSTEM)
            rung, why = next_step(f.source, _runs(db, [f.id]).get(f.id, {}).get("runs", []), r.tried or [], _has_sandbox(db, r.application_id))
            r.state, r.stop_reason = ("queued", "") if rung else ("stopped", why)
        r.updated_at = now()


def discover(db, since: datetime | None = None, apps: list[int] | None = None) -> int:
    """Findings of the deduplicated list that deserve evidence and have no request yet: the ones first seen since `since`, or every open one when it is None (the one-off
    backfill of what was onboarded before automatic evidence). Returns how many were queued."""
    from .routes_risk import _also, _is_duplicate, _overlaps
    have = {fid for (fid,) in db.query(EvidenceRequest.finding_id)}
    idx = _overlaps(db)
    live = {i for (i,) in db.query(Application.id).filter(Application.status == "active")}
    n = 0
    for f in db.query(Finding).filter(Finding.state == "open", *([Finding.first_seen >= since] if since else [])):
        if f.application_id not in live or (apps and f.application_id not in apps):
            continue
        if f.id in have or _is_duplicate(f, _also(idx, f)) or not f.repository:
            continue
        if wanted(dict(kind=f.kind, kev=f.kev, cvss_score=f.cvss_score, severity_label=f.severity_label)):
            request(db, f, "auto")
            n += 1
    return n


READ_KINDS = ("code-review", "ai-sast")  # cheap, source only: their own lane, so a finding never waits for another's whole ladder


def lanes(db) -> tuple[int, int]:
    """(read runs, build runs) queued or running."""
    kinds = [k for (k,) in db.query(Assessment.kind).filter(Assessment.status.in_(ACTIVE))]
    reads = sum(1 for k in kinds if k in READ_KINDS)
    return reads, len(kinds) - reads


def dispatch(db, auto_ok: bool):
    """Start every request that has a free slot: reads (rung 1) go in parallel up to dsari.read_slots, one build (rung 2, the application) at a time. A build waits until the
    application's other findings have been read too, so one sandbox run covers all of them instead of a mix of 'gathering' and 'pending'."""
    reads, builds = lanes(db)
    read_slots, build_slots = int(config.get("dsari.read_slots") or 3), 1
    rows = [(r, db.get(Finding, r.finding_id)) for r in db.query(EvidenceRequest).filter_by(state="queued")]
    for r, f in sorted(rows, key=lambda x: order_key(*x)):
        if r.state != "queued":  # started in this pass, in another request's batch
            continue
        if r.origin == "auto" and (not auto_ok or not settled(r)):
            continue
        rung, why = next_step(f.source, _runs(db, [f.id]).get(f.id, {}).get("runs", []), r.tried or [], _has_sandbox(db, r.application_id))
        if rung is None:
            r.state, r.stop_reason, r.updated_at = "stopped", why, now()
            continue
        if rung == 1 and reads >= read_slots:
            continue
        if rung == 2:
            reading = any(x.application_id == r.application_id and x is not r and ((x.state == "running" and (x.tried or [])[-1:] == [1]) or (x.state == "queued" and (x.origin != "auto" or settled(x))
                          and next_step(fx.source, _runs(db, [fx.id]).get(fx.id, {}).get("runs", []), x.tried or [], True)[0] == 1)) for x, fx in rows + [(y, db.get(Finding, y.finding_id)) for y in db.query(EvidenceRequest).filter_by(state="running", application_id=r.application_id)])
            if builds >= build_slots or reading:
                continue
        ready = [(x, fx) for x, fx in rows if x.application_id == r.application_id and x.state == "queued" and settled(x) and (x is r or x.origin == "auto" or r.origin == "manual")
                 and (x is r or (next_step(fx.source, _runs(db, [fx.id]).get(fx.id, {}).get("runs", []), x.tried or [], True)[0] == rung and (rung == 2 or fx.repository == f.repository)))]
        batch = sorted(ready, key=lambda y: (tier(y[1]), *order_key(*y)))[:BATCH]  # one pull (rung 1: one repository) or one build (rung 2: the application) for everything ready, most severe first, up to what a run can try
        group = [x for x, _ in batch]
        tiers = ", ".join(sorted({TIERS[tier(fx)] for _, fx in batch}, key=TIERS.index))
        common = {"authorised_by": SYSTEM, "authorised_on": str(date.today()), "claim_ids": [fx.id for _, fx in batch]}
        if rung == 1:
            a = Assessment(application_id=f.application_id, target=f.repository, environment="repository", profile="code-review", kind="code-review", initiator=SYSTEM,
                           justification=f"Automatic evidence: reading {f.repository} for {len(group)} finding(s) ({tiers})", config={"application": f.application_id, **common})
        else:
            last = db.query(Assessment).filter_by(application_id=r.application_id, kind="sandbox-dast", status="completed").order_by(Assessment.id.desc()).first()
            a = Assessment(application_id=r.application_id, target=last.target, environment="repository", profile=last.profile, kind="sandbox-dast", initiator=SYSTEM,
                           justification=f"Automatic evidence for {len(group)} finding(s) of this application ({tiers})",
                           config={**{k: v for k, v in last.config.items() if k in ("kind", "target", "application", "testing_policy", "max_minutes")}, **common})
        db.add(a)
        db.flush()
        for x in group:
            x.state, x.assessment_id, x.tried, x.stop_reason, x.updated_at = "running", a.id, [*(x.tried or []), rung], x.stop_reason if str(x.stop_reason).startswith("retried") else "", now()
        db.commit()
        reads, builds = reads + (rung == 1), builds + (rung == 2)


def tick():
    """Called by the worker when idle. Cheap when nothing is waiting."""
    with SessionLocal() as db:
        settle(db)
        auto = config.get("dsari.auto_evidence").lower() == "on"
        if auto:
            since = config.get("dsari.auto_evidence_since")
            if not since:  # switched on now: only what appears from now on
                since = datetime.now(timezone.utc).isoformat()
                config.put(db, "dsari.auto_evidence_since", since, SYSTEM)
            discover(db, datetime.fromisoformat(since))
        db.commit()
        dispatch(db, auto and not paused())  # a person's requests still go; automatic ones wait out the pause
        db.commit()
        from . import onboard  # imports this module
        onboard.tick(db)
        db.commit()


def safe_tick():
    try:
        tick()
    except Exception:
        traceback.print_exc()
