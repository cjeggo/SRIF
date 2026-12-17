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
