"""Run: python -m tests.test_risk"""
from datetime import date, datetime, timedelta, timezone

from app.risk import assess

TODAY = date(2026, 11, 21)
NOW = datetime(2026, 11, 20, tzinfo=timezone.utc)
APP = {"criticality": "high", "exposure": "internet", "data_sensitivity": "medium"}


def f(cvss=9.8, kev=False, state="open", observed=NOW):
    return {"source_id": "CVE-X", "component": "lib", "cvss_score": cvss, "severity_label": "", "kev": kev, "state": state, "observed_at": observed}


def test_cvss_is_input_not_rating():
    low = assess({**APP, "criticality": "low", "data_sensitivity": "low", "exposure": "internal"}, [f(cvss=9.8)], [], TODAY)
    assert low["inherent"] == "High"  # critical CVSS, but internal/low-value app: 4 - 1
    crit = assess({**APP, "criticality": "critical"}, [f(cvss=5.0, kev=True)], [], TODAY)
    assert crit["inherent"] == "Critical"  # medium CVSS + KEV + internet + critical app, clamped


def test_asserted_control_not_credited_validated_is():
    asserted = {"type": "WAF", "status": "asserted", "owner": "a", "evidence": "x", "last_validated": TODAY}
    validated = {**asserted, "status": "validated"}
    assert assess(APP, [f()], [asserted], TODAY)["residual"] == assess(APP, [f()], [], TODAY)["inherent"]
    r = assess(APP, [f()], [validated], TODAY)
    assert r["residual"] != r["inherent"]
    stale = {**validated, "last_validated": TODAY - timedelta(days=400)}
    assert assess(APP, [f()], [stale], TODAY)["residual"] == r["inherent"]


def test_confidence_and_state():
    r = assess({**APP, "exposure": "unknown", "data_sensitivity": "unknown"}, [f(cvss=None)], [], TODAY)
    assert r["confidence"] == "Low" and r["review_required"]
    assert assess(APP, [f(state="no_longer_detected")], [], TODAY)["inherent"] == "Informational"


if __name__ == "__main__":
    test_cvss_is_input_not_rating(); test_asserted_control_not_credited_validated_is(); test_confidence_and_state()
    print("ok")


def test_exploit_evidence_moves_rating_only_through_the_narrow_rules():
    from datetime import date, datetime
    from app import risk as meth
    app = {"criticality": "medium", "exposure": "internal", "data_sensitivity": "medium"}
    def f(sid, proof, cvss=7.5):
        return {"proof": proof, "kind": "dependency", "source_id": sid, "component": "c", "cvss_score": cvss, "severity_label": "", "kev": False, "state": "open", "observed_at": datetime.now()}
    base = meth.assess(app, [f("A", None)], [], date.today())
    up = meth.assess(app, [f("A", "exploitable")], [], date.today())
    assert meth.LEVELS.index(up["inherent"]) == meth.LEVELS.index(base["inherent"]) + 1
    safe = meth.assess(app, [f("A", "safe")], [], date.today())
    assert meth.LEVELS.index(safe["residual"]) == meth.LEVELS.index(base["residual"]) - 1 and safe["inherent"] == base["inherent"]
    other = meth.assess(app, [f("A", None), f("B", "safe", cvss=3.0)], [], date.today())  # safe, but not the worst finding: nothing changes
    assert other["residual"] == base["residual"]


def test_a_proven_medium_rates_as_high_and_a_proven_finding_does_not_lift_an_unrelated_one():
    from datetime import date, datetime
    from app import risk as meth
    app = {"criticality": "medium", "exposure": "internal", "data_sensitivity": "medium"}
    def f(sid, proof, cvss):
        return {"proof": proof, "kind": "code", "source_id": sid, "component": "c", "cvss_score": cvss, "severity_label": "", "kev": False, "state": "open", "observed_at": datetime.now()}
    lv = lambda fs: meth.assess(app, fs, [], date.today())["inherent"]
    assert lv([f("M", None, 5.0)]) == "Medium" and lv([f("M", "exploitable", 5.0)]) == "High"  # the point: a proven medium is not ignored
    assert lv([f("H", None, 8.0), f("M", "exploitable", 5.0)]) == "High"  # v1 would have said Critical: the proof was on a medium
    assert lv([f("H", None, 8.0), f("H2", "exploitable", 8.0)]) == "Critical" and lv([f("C", "exploitable", 9.5)]) == "Critical"  # a proven high is critical; the top does not overflow
    res = meth.assess(app, [f("M", "exploitable", 5.0)], [], date.today())
    assert [s["step"] for s in res["steps"]][:2] == ["Technical severity", "Exploit evidence"] and "counts as High, not Medium" in res["steps"][1]["detail"]


def test_findings_list_puts_a_proven_medium_above_an_unproven_one_of_the_same_score(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import routes_risk as rr
    from app.db import Base
    from app.models import Application, Finding
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        ap = Application(name="A", product="p")
        db.add(ap)
        db.flush()
        db.add(Finding(id=1, application_id=ap.id, source="semgrep", kind="code", source_id="A-high", ecosystem="code", component="c", version="", repository="r", title="h", severity_label="HIGH", cvss_score=7.5))
        db.add(Finding(id=2, application_id=ap.id, source="strix-app", kind="exploit", source_id="B-medium-proven", ecosystem="exploit", component="c", version="", repository="r", title="m", severity_label="MEDIUM", cvss_score=5.0))
        db.add(Finding(id=3, application_id=ap.id, source="semgrep", kind="code", source_id="C-medium", ecosystem="code", component="c", version="", repository="r", title="m2", severity_label="MEDIUM", cvss_score=6.0))
        db.commit()
        monkeypatch.setattr(rr, "clocks", lambda db, fs: {f.id: None for f in fs}, raising=False)
        total, rows = rr._find(db, 0, 50)
        order = [r["source_id"] for r in rows]
        assert order.index("B-medium-proven") < order.index("C-medium") and order[0] in ("A-high", "B-medium-proven")  # proven Medium counts as High: above the unproven Medium, level with the High
