"""Run: python -m tests.test_cve  (from /srv, no framework needed)."""
from datetime import datetime, timedelta, timezone

from app.cve import correlate, fixed_in, version_affected

NOW = datetime(2026, 11, 21, tzinfo=timezone.utc)
ADV = {"affected": [{
    "ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core", "versions": [],
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}],
}]}


def obs(app, version, days_old=1, name="org.apache.logging.log4j:log4j-core"):
    return {"application_id": app, "ecosystem": "Maven", "name": name, "version": version,
            "collected_at": NOW - timedelta(days=days_old)}


def test_ranges():
    aff = ADV["affected"][0]
    assert version_affected("2.14.1", aff) is True
    assert version_affected("2.15.0", aff) is False  # fixed is exclusive
    assert version_affected("2.12.0", aff) is False
    assert version_affected("2.0-beta9-weird", aff) is None
    assert version_affected("2.14.1.RELEASE", aff) is True  # Maven release qualifier ignored
    assert fixed_in("2.14.1", aff) == "2.15.0" and fixed_in("2.17.0", aff) == ""
    spring = {"versions": [], "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.2.20.RELEASE"}]}]}
    assert fixed_in("3.2.0.RELEASE", spring) == "5.2.20.RELEASE"  # qualifier on both sides


def test_outcomes():
    res = correlate(ADV, [
        obs(1, "2.14.1"),               # fresh + in range
        obs(2, "2.14.1", days_old=90),  # stale + in range
        obs(3, "2.17.1"),               # fresh + fixed
        obs(4, "2.17.1", days_old=90),  # stale + fixed -> unknown, not "safe"
        obs(5, "weird-version"),        # uncomparable
    ], NOW)
    assert res[1]["outcome"] == "confirmed_affected"
    assert res[2]["outcome"] == "potentially_affected"
    assert res[3]["outcome"] == "confirmed_not_affected"
    assert res[4]["outcome"] == "unknown"
    assert res[5]["outcome"] == "potentially_affected"
    assert 6 not in res  # no observation -> caller reports unknown


def test_multiple_range_entries_give_one_evidence_row():
    adv = {"affected": [ADV["affected"][0], {**ADV["affected"][0], "ranges": [
        {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.3.0"}]}]}]}
    res = correlate(adv, [obs(1, "2.14.1")], NOW)
    assert len(res[1]["evidence"]) == 1 and res[1]["outcome"] == "confirmed_affected"


if __name__ == "__main__":
    test_ranges()
    test_outcomes()
    test_multiple_range_entries_give_one_evidence_row()
    print("ok")
