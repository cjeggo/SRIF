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
                detail={"fix": "Unfortunately, there is no solution available yet."}, fix_released=None, fix_basis="", rem_state="")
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


if __name__ == "__main__":
    for n, fn in list(globals().items()):
        if n.startswith("test_"):
            fn()
    print("ok")
