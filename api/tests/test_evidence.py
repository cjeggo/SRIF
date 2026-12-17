from datetime import datetime, timedelta, timezone

import pytest

from app import evidence as ev


def run(rung_kind, outcome="likely_exploitable", conf="medium", standins=0):
    return {"id": 1, "kind": rung_kind, "outcome": outcome, "confidence": conf, "standins": standins}


def test_next_step_uses_the_sandbox_when_it_can_and_reads_only_as_the_fallback():
    assert ev.next_step("semgrep", [], [], True) == (2, "")  # a sandbox recipe works: one build covers it, no separate read
    assert ev.next_step("semgrep", [], [], False) == (1, "")  # no sandbox: read the source
    assert ev.next_step("semgrep", [run("code-review")], [1], False) == (None, ev.NO_SANDBOX)  # read, and a person is needed for the rest
    assert ev.next_step("semgrep", [run("sandbox-dast", "confirmed_exploitable", "high")], [2], True) == (None, "strong evidence")
    assert ev.next_step("semgrep", [run("sandbox-dast", "not_currently_exploitable", "high", standins=2)], [2], True)[1].startswith("ready for External DAST")  # a weak negative is not enough: only the live rung is left
    assert ev.next_step("semgrep", [], [2], True) == (None, ev.NOT_COVERED)  # tried, nothing came of it: no loop
    assert ev.next_step("strix-app", [], [], True)[0] is None  # a finding Strix already proved in a sandbox is strong evidence already


def test_what_is_worth_testing_and_who_goes_first():
    assert ev.wanted({"kind": "code"}) and ev.wanted({"kind": "dependency", "kev": True}) and ev.wanted({"kind": "dependency", "cvss_score": 7.5})
    assert not ev.wanted({"kind": "dependency", "cvss_score": 5.0}) and not ev.wanted({"kind": "container", "cvss_score": 3.0})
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
    assert a.kind == "code-review" and a.finding_id == f.id and r.state == "running" and r.tried == [1] and r.assessment_id == a.id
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
    runs = {}
    monkeypatch.setattr(ev, "_runs", lambda db, ids: {i: runs.get(i, {}) for i in ids})
    ev.dispatch(db, auto_ok=True)
    a = db.query(Assessment).filter_by(initiator=ev.SYSTEM).one()
    assert a.kind == "sandbox-dast" and a.target == "g/r" and a.config["max_minutes"] == 150 and "extra" not in a.config and a.config["authorised_by"] == ev.SYSTEM
    assert a.config["claim_ids"] == [crit.id, mid.id] and "critical" in a.justification and "medium" in a.justification  # one build, both findings, worst first
    assert rc.assessment_id == rm.assessment_id == a.id and rc.tried == rm.tried == [2]  # no separate read first
    a.status = "completed"
    runs[crit.id] = {"runs": [run("sandbox-dast", "confirmed_exploitable", "high")]}
    ev.settle(db)
    assert rc.state == "stopped" and rc.stop_reason == "strong evidence"  # proven: done
    assert rm.state == "stopped" and rm.stop_reason == ev.NOT_COVERED  # the run produced nothing for it: stopped with the reason, not run again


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
