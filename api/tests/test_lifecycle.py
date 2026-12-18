import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import lifecycle
from app.db import Base
from app.models import Application, Assessment, EvidenceRequest, Finding


@pytest.fixture
def db():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as s:
        yield s


def test_decommission_keeps_everything_stops_what_is_in_flight_and_can_be_undone(db):
    a = Application(name="Product-A", product="product-a")
    db.add(a)
    db.flush()
    f = Finding(application_id=a.id, source="semgrep", kind="code", source_id="R1", ecosystem="code", component="c", version="", repository="g/r", title="t")
    q = Assessment(application_id=a.id, target="g/r", environment="repository", profile="scan", kind="sast", status="queued")
    r = Assessment(application_id=a.id, target="g/r", environment="repository", profile="scan", kind="sast", status="running")
    db.add_all([f, q, r])
    db.flush()
    db.add(EvidenceRequest(finding_id=f.id, application_id=a.id, state="queued"))
    db.flush()
    c = lifecycle.decommission(db, a, "ciso", "Product-A switched off, CHG-123")
    assert a.status == "decommissioned" and a.decommissioned_by == "ciso" and c["open_findings"] == 1 and c["assessments_cancelled"] == 2 and c["evidence_requests_stopped"] == 1
    assert q.status == "cancelled" and r.cancel_requested and r.status == "running"  # a running one stops between steps, like any cancel
    assert db.query(Finding).filter_by(application_id=a.id).count() == 1 and f.state == "open"  # nothing was removed or changed
    assert db.query(EvidenceRequest).one().state == "stopped"
    lifecycle.reinstate(a)
    assert a.status == "active" and not a.decommissioned_at and not a.decommission_reason and f.state == "open"


def test_build_cycle_outcome_is_read_from_what_the_run_did(db):
    from app import onboard
    from app.models import Observation, now
    a = Application(name="MP", product="p")
    db.add(a)
    db.flush()
    assert onboard.start(db, a, "ciso") is None  # no repository yet
    db.add(Observation(application_id=a.id, repository="g/mp", ecosystem="e", name="n", version="1", manifest_path="m", source="gitlab", collected_at=now()))
    db.flush()
    run = onboard.start(db, a, "ciso")
    assert run.config["build_only"] and run.config["max_attempts"] == 10 and a.build_state == "building"
    assert onboard.start(db, a, "ciso") is None  # one at a time
    run.status, run.log = "failed", "Stage: building\nStage: deploying\nAttempt 10 failed"
    onboard.finish(db)
    assert a.build_state == "close"
    assert onboard.start(db, a, "ciso").config["resume_from"] == run.id  # continue = from the last plan of the run that stopped
    run2 = Assessment(application_id=a.id, target="g/mp", environment="repository", profile="s", kind="sandbox-dast", status="failed", log="Stage: building\nWhy: no Dockerfile")
    run3 = Assessment(application_id=a.id, target="g/mp", environment="repository", profile="s", kind="sandbox-dast", status="completed", log="Sandbox checks: 1 of 2 probes passed.")
    assert onboard.classify(run3)[0] == "close"  # started, but not every check passed
    ok404 = "[10:30:55] PASS actuator: GET /x -> 200\n[10:30:55] FAIL home answers: GET /hpp/ -> 404\n[10:30:55] Sandbox checks: 1 of 2 probes passed."
    assert onboard.probes_ok(ok404) and not onboard.probes_ok(ok404.replace("-> 404", "-> 0")) and not onboard.probes_ok(ok404.replace("-> 404", "-> 503"))
    run3.log = ok404
    assert onboard.classify(run3)[0] == "buildable"  # the server answered; only the guessed path is missing
    run4 = Assessment(application_id=a.id, target="g/mp", environment="repository", profile="s", kind="sandbox-dast", status="requires_intervention", log='Stage: building\nWhy: The model could not prepare a plan: GLM: {"error":{"message":"This request would exceed your available credits","code":402}}')
    assert onboard.classify(run4)[0] == ""  # a provider limit is not a failed build
    assert onboard.classify(run2) == ("failed", "no Dockerfile")
    run2.status, run2.log = "completed", "Sandbox checks: 2 of 2 probes passed."
    assert onboard.classify(run2)[0] == "buildable"


def test_a_build_cycle_never_starts_while_evidence_requests_wait_and_a_failed_build_does_not_stop_reading(db, monkeypatch):
    from app import config, onboard
    from app.models import EvidenceRequest, Observation, now
    a = Application(name="X", product="p", build_state="failed")  # the build failed: reading the source is unaffected (next_step needs no sandbox for rung 1)
    db.add(a)
    db.flush()
    db.add(Observation(application_id=a.id, repository="g/x", ecosystem="e", name="n", version="1", manifest_path="m", source="gitlab", collected_at=now()))
    b = Application(name="Y", product="p")
    db.add(b)
    db.flush()
    db.add(Observation(application_id=b.id, repository="g/y", ecosystem="e", name="n", version="1", manifest_path="m", source="gitlab", collected_at=now()))
    db.add(EvidenceRequest(finding_id=1, application_id=a.id, origin="auto", state="queued"))
    db.flush()
    monkeypatch.setattr(config, "get", lambda k, _g=config.get: "on" if k == "dsari.build_cycle" else _g(k))
    onboard.tick(db)
    assert b.build_state == ""  # nothing started: a read is waiting


def test_false_positive_is_marked_unrated_sorts_last_and_a_scan_never_reopens_it(db):
    from types import SimpleNamespace
    from app import routes_risk, scans
    a = Application(name="X", product="x")
    db.add(a)
    db.flush()
    f = Finding(application_id=a.id, source="semgrep", kind="code", source_id="R1", ecosystem="code", component="c", version="", repository="g/r", title="t", severity_label="High", location="a.py:1")
    g = Finding(application_id=a.id, source="semgrep", kind="code", source_id="R2", ecosystem="code", component="c", version="", repository="g/r", title="u", severity_label="Low", location="b.py:1")
    db.add_all([f, g])
    db.flush()
    routes_risk.mark_false_positive(f.id, routes_risk.FpIn(reason="test file"), db, SimpleNamespace(username="sam"))
    assert f.state == "false_positive" and f.severity_label == "" and f.detail["false_positive"]["by"] == "sam" and f.detail["false_positive"]["was_severity"] == "High"
    total, rows = routes_risk._find(db, 0, 50, False, None, "", "", "", "", "", False, "", "", "", "", "")
    assert [r["source_id"] for r in rows] == ["R2", "R1"]  # the false positive drops to the bottom
    scans.ingest(db, a.id, "semgrep", "g/r", "abc", [{"source_id": "R1", "kind": "code", "ecosystem": "code", "component": "c", "version": "", "title": "t", "severity_label": "High", "location": "a.py:1"}])
    assert f.state == "false_positive" and f.severity_label == ""
    routes_risk.clear_false_positive(f.id, db, SimpleNamespace(username="sam"))
    assert f.state == "open" and f.severity_label == "High"


def test_false_positive_on_a_finding_carries_to_its_sandbox_issue_and_back(db):
    from app import pentest_store
    from app.models import ProductFinding
    a = Application(name="Y", product="y")
    db.add(a)
    db.flush()
    f = Finding(application_id=a.id, source="strix-app", kind="exploit", source_id="SBDAST-1", ecosystem="exploit", component="/t", version="", repository="g/r", title="t", severity_label="Critical")
    db.add(f)
    db.flush()
    p = ProductFinding(product="y", source_id="SBDAST-1", title="t", severity_label="Critical", cvss_score=9.8, finding_id=f.id, origin="sandbox-dast")
    db.add(p)
    db.flush()
    pentest_store.fp_mark(db, f, "sam", "sandbox scaffolding")
    assert p.state == "false_positive" and p.severity_label == "" and p.cvss_score is None and p.detail["false_positive"]["by"] == "sam"
    pentest_store.fp_clear(db, p, "sam")  # cleared from the tab: the finding follows
    assert f.state == "open" and f.severity_label == "Critical" and p.state == "open" and p.cvss_score == 9.8


def test_credential_walls_names_the_registry_that_said_401():
    from app import onboard
    gradle = "Could not GET 'https://gitlab.com/api/v4/projects/77117738/packages/maven/io/aviso/common-build-1.0.3.pom'. Received status code 401 from server: Unauthorized"
    assert onboard.credential_walls(gradle) == {"gitlab.com/api/v4/projects/77117738"}
    assert onboard.credential_walls("Could not GET 'https://repo.example.com/x/y.pom'. Received status code 404") == set()
    assert onboard.credential_walls("exit 1 after 4010 ms") == set()


def test_hard_stops_and_repeated_failures():
    from app import onboard
    h = onboard.hard_stops("java.net.UnknownHostException: nexus-delivery-platform.example.com\nbuild step exceeded 20 minute limit")
    assert "unreachable nexus-delivery-platform.example.com" in h and "limit" in h
    assert onboard.hard_stops("BUILD FAILED: test x failed") == {}
    a = "ERROR: could not find mvn at 12\nCannot start app on port 8080"
    b = "ERROR: could not find mvn at 99\nCannot start app on port 9090"
    assert onboard.failure_signature(a) == onboard.failure_signature(b) != ""
    assert onboard.failure_signature("one error only") == ""
