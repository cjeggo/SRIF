"""Run: python -m tests.test_remediation"""
from datetime import date
from types import SimpleNamespace as NS

from app import deadline, fixdate

TODAY = date(2026, 12, 14)
deadline.days_for = lambda pci, tier: 14  # ponytail: policy normally comes from the settings table


class Resp:
    def __init__(self, code, body=None):
        self.status_code, self._b, self.headers = code, body or {}, {}

    def json(self):
        return self._b

    def raise_for_status(self):
        assert self.status_code < 400


class Client:  # OSV: CVE-1 has an upstream fixing commit, everything else is unknown to it
    def get(self, url, **kw):
        if url.endswith("CVE-1"):
            return Resp(200, {"affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "abc123"}]}]}]})
        return Resp(404)


def fnd(**kw):
    base = dict(kind="container", ecosystem="container", component="curl", version="8.14-1+deb13u1", cve_id="CVE-1", state="open", fixed_version="",
                detail={"fix": "Unfortunately, there is no solution available yet."}, fix_released=None, fix_basis="", rem_state="", rem_by="")
    return NS(**{**base, **kw})


def test_fixed_upstream_but_not_in_distro_is_pending_and_has_no_clock():
    f = fnd()
    r = fixdate.investigate(Client(), f, deadline.fix_version(f), (None, ""))
    assert (r["state"], r["channel"]) == ("pending_vendor", "debian:13")
    f.rem_state = r["state"]
    assert deadline.clock(f, "critical", True, False, TODAY)["state"] == "pending_vendor"
    assert deadline.clock(f, "medium", True, False, TODAY)["state"] == "pending_vendor"


def test_nothing_known_is_no_fix_not_pending():
    f = fnd(cve_id="CVE-2")
    assert fixdate.investigate(Client(), f, "", (None, ""))["state"] == "no_fix"


def test_distro_fix_is_available_and_starts_the_clock():
    f = fnd(detail={"fix": "Upgrade to version 8.14-1+deb13u2 or above"}, fix_released=date(2026, 12, 1), fix_basis="Debian security advisory DSA-1")
    r = fixdate.investigate(Client(), f, deadline.fix_version(f), (f.fix_released, f.fix_basis))
    assert r["state"] == "fix_available"
    f.rem_state = r["state"]
    assert deadline.clock(f, "critical", True, False, TODAY)["state"] in ("later", "due_14", "due_7")


def test_history_only_records_changes_and_a_person_is_not_overwritten():
    from datetime import date as d
    from app.db import Base, SessionLocal, engine
    from app.models import Finding, RemediationEvent
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        f = Finding(application_id=1, source="t", source_id="x", vuln_ids=[], title="t", ecosystem="Maven", component="a:b", version="1", repository="r", manifest_paths=[],
                    commit_sha="", cvss_vector="", severity_label="", kev=False, fixed_version="", state="open", first_seen=fixdate.now(), last_seen=fixdate.now(), observed_at=fixdate.now())
        db.add(f)
        db.flush()
        n = lambda: db.query(RemediationEvent).filter_by(finding_id=f.id).count()
        fixdate.apply(db, f, "pending_vendor")
        fixdate.apply(db, f, "pending_vendor")  # a re-check that finds the same thing writes nothing
        assert n() == 1
        fixdate.apply(db, f, "fix_available", None, d(2026, 12, 1), "Maven Central publish date")
        assert n() == 2
        fixdate.apply(db, f, "no_fix", None, None, "Set by amy: vendor says none", None, "amy", "vendor says none")
        fixdate.apply(db, f, "fix_available", None, d(2026, 12, 2), "Maven Central publish date")  # SRIF's own answer is ignored now
        assert (f.rem_state, f.rem_by, n()) == ("no_fix", "amy", 3)


if __name__ == "__main__":
    for n, fn in list(globals().items()):
        if n.startswith("test_"):
            fn()
    print("ok")
