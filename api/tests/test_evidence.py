from datetime import datetime, timedelta, timezone

import pytest

from app import evidence as ev


def run(rung_kind, outcome="likely_exploitable", conf="medium", standins=0):
    return {"id": 1, "kind": rung_kind, "outcome": outcome, "confidence": conf, "standins": standins}


def test_escalation_reads_first_builds_only_if_weak_and_only_suggests_external_dast():
    quoted = dict(run("code-review", "confirmed_exploitable", "high"), quoted=True)
    assert ev.next_step("semgrep", [], [], True) == (1, "") and ev.next_step("semgrep", [], [], False) == (1, "")  # always read first, build or no build
    assert ev.next_step("semgrep", [quoted], [1], True) == (None, "strong evidence")  # a quoted path is strong evidence (user, 2026-12-18): no build
    assert ev.next_step("semgrep", [dict(quoted, quoted=False)], [1], True) == (2, "")  # a read opinion without the quoted path is not enough to skip the build
    assert ev.next_step("semgrep", [run("code-review", "not_currently_exploitable")], [1], True) == (2, "")  # a read that found no path is weak: try the sandbox
    assert ev.next_step("semgrep", [], [1], True) == (2, "")  # a read that examined nothing: same
    assert ev.next_step("semgrep", [run("code-review")], [1], False) == (None, ev.NO_SANDBOX)  # cannot build: suggest External DAST
    assert ev.next_step("semgrep", [run("code-review"), run("sandbox-dast", "confirmed_exploitable", "high")], [1, 2], True) == (None, "strong evidence")
    assert ev.next_step("semgrep", [run("code-review"), run("sandbox-dast", "not_currently_exploitable", "high", standins=2)], [1, 2], True) == (None, ev.SUGGEST)  # weak after both: suggest, never run
    assert ev.next_step("semgrep", [], [1, 2], True) == (None, ev.SUGGEST)  # each rung once, no loop
    assert ev.next_step("strix-app", [], [], True)[0] is None  # Strix already proved it in a sandbox


def test_what_is_worth_testing_and_who_goes_first():
    assert ev.wanted({"kind": "dependency", "kev": True}) and ev.wanted({"kind": "code", "kev": True})  # a known exploit
    assert ev.wanted({"kind": "dependency", "cvss_score": 9.8}) and ev.wanted({"kind": "code", "severity_label": "High"})  # and every critical and high one source can speak to (2026-12-18)
    assert not ev.wanted({"kind": "code"}) and not ev.wanted({"kind": "dependency", "cvss_score": 6.9}) and not ev.wanted({"kind": "container", "cvss_score": 9.5})
    from types import SimpleNamespace as N
    q = [(N(id=1, origin="auto"), N(kev=True, cvss_score=9.0)), (N(id=2, origin="auto"), N(kev=False, cvss_score=9.8)), (N(id=3, origin="manual"), N(kev=False, cvss_score=3.0))]
    assert [r.id for r, f in sorted(q, key=lambda x: ev.order_key(*x))] == [3, 1, 2]  # a person's request, then known exploited, then the higher score


@pytest.fixture
def db(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db import Base
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    monkeypatch.setattr(ev, "_runs", lambda db, ids: {})
    with sessionmaker(eng)() as s:
        yield s


def mk(db):
    from app.models import Application, Finding
    ap = Application(name="A", product="p")
    db.add(ap)
    db.flush()
    f = Finding(application_id=ap.id, source="semgrep", kind="code", source_id="R1", ecosystem="code", component="c", version="", repository="g/r", title="t", cvss_score=8.0)
    db.add(f)
    db.flush()
    return ap, f


def test_a_new_finding_is_queued_once_and_an_old_one_is_not(db, monkeypatch):
    from app.models import EvidenceRequest, Finding
    ap, f = mk(db)
    f.kev = True
    monkeypatch.setattr("app.routes_risk._overlaps", lambda db: {})
    ev.discover(db, f.first_seen - timedelta(seconds=1))
    ev.discover(db, f.first_seen - timedelta(seconds=1))
    assert db.query(EvidenceRequest).count() == 1 and db.query(EvidenceRequest).one().origin == "auto"
    db.query(EvidenceRequest).delete()
    ev.discover(db, datetime.now(timezone.utc) + timedelta(days=1))  # everything already there before the switch was turned on
    assert db.query(EvidenceRequest).count() == 0


def test_dispatch_starts_one_run_at_a_time_a_person_goes_first_and_no_auto_rerun(db, monkeypatch):
    from app.models import Assessment, EvidenceRequest
    monkeypatch.setattr(ev.config, "get", lambda k: {"dsari.auto_evidence_daily_runs": "4", "dsari.auto_evidence_settle_minutes": "0"}.get(k, ""))
    ap, f = mk(db)
    r = ev.request(db, f, "auto")
    ev.dispatch(db, auto_ok=False)
    assert db.query(Assessment).count() == 0  # automatic evidence is off: an automatic request waits
    ev.request(db, f, "manual")  # a person asks: the same request is now theirs
    assert r.origin == "manual"
    ev.dispatch(db, auto_ok=False)
    a = db.query(Assessment).one()
    assert a.kind == "code-review" and a.finding_id is None and a.config["claim_ids"] == [f.id] and r.state == "running" and r.tried == [1] and r.assessment_id == a.id
    ev.dispatch(db, auto_ok=True)
    assert db.query(Assessment).count() == 1  # one run at a time
    a.status = "failed"
    ev.settle(db)
    assert r.state == "stopped" and "did not finish" in r.stop_reason
    ev.dispatch(db, auto_ok=True)
    assert db.query(Assessment).count() == 1  # a stopped request is not run again by itself
    ev.request(db, f, "auto")
    assert r.state == "stopped"  # nor by another automatic request
    ev.request(db, f, "manual")
    assert r.state == "queued" and r.tried == []  # only a person's request runs it again


def test_one_sandbox_run_for_every_waiting_finding_of_an_application_most_severe_first(db, monkeypatch):
    from app.models import Assessment, Finding
    monkeypatch.setattr(ev.config, "get", lambda k: {"dsari.auto_evidence_daily_runs": "10", "dsari.auto_evidence_settle_minutes": "0"}.get(k, ""))
    ap, crit = mk(db)
    crit.cvss_score = 9.8
    mid = Finding(application_id=ap.id, source="semgrep", kind="code", source_id="R2", ecosystem="code", component="c", version="", repository="g/r", title="m", cvss_score=5.0)
    db.add_all([mid, Assessment(application_id=ap.id, target="g/r", environment="repository", profile="scan", kind="sandbox-dast", status="completed", config={"kind": "sandbox-dast", "target": "g/r", "max_minutes": 150, "extra": "x"})])
    db.flush()
    rc, rm = ev.request(db, crit, "auto"), ev.request(db, mid, "auto")
    rc.tried = rm.tried = [1]  # both were read and the read was not conclusive
    runs = {}
    monkeypatch.setattr(ev, "_runs", lambda db, ids: {i: runs.get(i, {}) for i in ids})
    ev.dispatch(db, auto_ok=True)
    a = db.query(Assessment).filter_by(initiator=ev.SYSTEM).one()
    assert a.kind == "sandbox-dast" and a.target == "g/r" and a.config["max_minutes"] == 150 and "extra" not in a.config and a.config["authorised_by"] == ev.SYSTEM
    assert a.config["claim_ids"] == [crit.id, mid.id] and "critical" in a.justification and "medium" in a.justification  # one build, both findings, worst first
    assert rc.assessment_id == rm.assessment_id == a.id and rc.tried == rm.tried == [1, 2]
    a.status = "completed"
    runs[crit.id] = {"runs": [run("sandbox-dast", "confirmed_exploitable", "high")]}
    ev.settle(db)
    assert rc.state == "stopped" and rc.stop_reason == "strong evidence"  # proven: done
    assert rm.state == "stopped" and rm.stop_reason == ev.SUGGEST  # the run produced nothing for it: External DAST is suggested, not run


def test_an_automatic_request_waits_for_the_findings_of_the_same_sync(db, monkeypatch):
    from app.models import Assessment
    monkeypatch.setattr(ev.config, "get", lambda k: {"dsari.auto_evidence_settle_minutes": "30", "dsari.auto_evidence_daily_runs": "10"}.get(k, ""))
    ap, f = mk(db)
    r = ev.request(db, f, "auto")
    ev.dispatch(db, auto_ok=True)
    assert db.query(Assessment).count() == 0 and not ev.settled(r)  # just arrived: wait for the rest of the batch
    r.created_at = r.created_at - timedelta(minutes=31)
    ev.dispatch(db, auto_ok=True)
    assert db.query(Assessment).count() == 1


def test_a_read_is_one_run_per_repository_for_every_waiting_finding(db, monkeypatch):
    from app.models import Assessment, Finding
    monkeypatch.setattr(ev.config, "get", lambda k: {"dsari.auto_evidence_daily_runs": "10", "dsari.auto_evidence_settle_minutes": "0"}.get(k, ""))
    ap, f1 = mk(db)
    f2 = Finding(application_id=ap.id, source="semgrep", kind="code", source_id="R2", ecosystem="code", component="c", version="", repository="g/r", title="t2", cvss_score=5.0)
    other = Finding(application_id=ap.id, source="semgrep", kind="code", source_id="R3", ecosystem="code", component="c", version="", repository="g/other", title="t3", cvss_score=3.0)
    db.add_all([f2, other])
    db.flush()
    for f in (f1, f2, other):
        ev.request(db, f, "auto")
    ev.dispatch(db, auto_ok=True)
    runs = {x.target: x for x in db.query(Assessment)}
    assert set(runs) == {"g/r", "g/other"} and all(x.kind == "code-review" for x in runs.values())
    assert runs["g/r"].config["claim_ids"] == [f1.id, f2.id]  # one pull of g/r for both; the other repository reads at the same time in its own slot


def test_reads_fill_the_read_slots_and_a_build_waits_until_the_applications_other_findings_are_read(db, monkeypatch):
    from app.models import Assessment, Finding
    monkeypatch.setattr(ev.config, "get", lambda k: {"dsari.read_slots": "2", "dsari.auto_evidence_settle_minutes": "0"}.get(k, ""))
    ap, f1 = mk(db)
    fs = [f1] + [Finding(application_id=ap.id, source="semgrep", kind="code", source_id=f"R{i}", ecosystem="code", component="c", version="", repository=f"g/r{i}", title="t", cvss_score=9.0) for i in range(3)]
    db.add_all(fs[1:])
    db.add(Assessment(application_id=ap.id, target="g/r", environment="repository", profile="scan", kind="sandbox-dast", status="completed", config={"kind": "sandbox-dast", "target": "g/r"}))
    db.flush()
    for f in fs:
        ev.request(db, f, "manual")
    ev.dispatch(db, auto_ok=True)
    assert db.query(Assessment).filter_by(kind="code-review").count() == 2  # two read slots, the other two repositories wait
    a = db.query(Assessment).filter_by(kind="code-review").all()
    for x in a:
        x.status = "completed"
    ev.settle(db)
    assert db.query(Assessment).filter_by(kind="sandbox-dast", status="queued").count() == 0  # nothing builds while findings of this application still wait to be read


def test_backfill_queues_known_exploited_and_critical_or_high_findings_once(db, monkeypatch):
    from app.models import EvidenceRequest, Finding
    ap, f = mk(db)
    f.kev = True
    db.add(Finding(application_id=ap.id, source="semgrep", kind="code", source_id="R9", ecosystem="code", component="c", version="", repository="g/r", title="no known exploit", cvss_score=5.9))  # medium: waits for phase 4
    db.flush()
    monkeypatch.setattr("app.routes_risk._overlaps", lambda db: {})
    assert ev.discover(db) == 1 and ev.discover(db) == 0  # every open finding, not just new ones; and a second press queues nothing more
    assert [r.finding_id for r in db.query(EvidenceRequest)] == [f.id]


def test_capacity_problem_is_the_provider_saying_no_not_a_broken_run():
    assert ev.capacity_problem("... The model provider rate-limited Strix. Retry later ...", [])
    assert ev.capacity_problem("", ['{"error":{"code":402,"message":"Insufficient credits"}}']) and ev.capacity_problem("", ["429 Too Many Requests"])
    assert not ev.capacity_problem("Strix hit its 40 minute time limit", ["connection reset"]) and not ev.capacity_problem("", [])


def test_a_provider_refusal_pauses_with_exponential_back_off_and_is_retried_not_stopped(db, monkeypatch):
    from app.models import Assessment
    store = {}
    monkeypatch.setattr(ev.config, "get", lambda k: store.get(k, ""))
    monkeypatch.setattr(ev.config, "put", lambda db, k, v, who: store.__setitem__(k, v))
    ap, f = mk(db)
    r = ev.request(db, f, "auto")

    def run_and_settle(status, log=""):
        a = Assessment(application_id=ap.id, target="g/r", environment="repository", profile="scan", kind="code-review", status=status, log=log)
        db.add(a)
        db.flush()
        r.state, r.assessment_id, r.tried = "running", a.id, [1]
        ev.settle(db)

    assert not ev.paused()
    run_and_settle("failed", "The model provider refused Strix's request (key, credit or access).")
    assert r.state == "queued" and r.tried == [] and "retries after" in r.stop_reason  # the read was not really tried: it goes again later
    assert store["dsari.auto_evidence_backoff_hours"] == "1" and ev.paused()  # first wait: 1 hour
    run_and_settle("failed", "The model provider rate-limited Strix. Retry later")
    assert store["dsari.auto_evidence_backoff_hours"] == "2"  # then doubling
    run_and_settle("failed", "Strix hit its 40 minute time limit")
    assert r.state == "stopped" and store["dsari.auto_evidence_backoff_hours"] == "2"  # an ordinary failure is a stop, not a pause
    run_and_settle("completed")
    assert store["dsari.auto_evidence_backoff_hours"] == "0"  # a run got through: back to normal
    store["dsari.auto_evidence_paused_until"] = "2020-01-01T00:00:00+00:00"
    assert not ev.paused()  # the pause is over


def test_a_run_lost_to_the_executor_is_retried_once_not_stopped(db, monkeypatch):
    from app.models import Assessment
    monkeypatch.setattr(ev.config, "get", lambda k: {"dsari.auto_evidence_settle_minutes": "0"}.get(k, ""))
    ap, f = mk(db)
    r = ev.request(db, f, "manual")
    ev.dispatch(db, auto_ok=True)
    a = db.query(Assessment).one()
    a.status, a.log = "failed", "The executor refused or lost the Strix run: Executor unreachable: [Errno 111] Connection refused"
    ev.settle(db)
    assert r.state == "queued" and r.tried == [] and r.stop_reason.startswith("retried once")
    ev.dispatch(db, auto_ok=True)
    assert r.state == "running" and r.stop_reason.startswith("retried once")  # the marker survives, so a second loss stops it
    db.query(Assessment).filter_by(status="queued").one().status = "failed"
    db.query(Assessment).filter(Assessment.status == "failed", Assessment.id != a.id).one().log = "Executor unreachable: Connection refused"
    ev.settle(db)
    assert r.state == "stopped"
