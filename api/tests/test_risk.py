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
