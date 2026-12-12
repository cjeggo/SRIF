from types import SimpleNamespace as NS

from app.enrich import apply, from_nvd, from_osv

V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_osv():
    assert from_osv(None) == ("", "")
    assert from_osv({"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/x"}, {"type": "CVSS_V3", "score": V3}]}) == (V3, "")
    assert from_osv({"database_specific": {"severity": "HIGH"}}) == ("", "HIGH")


def test_nvd():
    def body(**m):
        return {"vulnerabilities": [{"cve": {"metrics": m}}]}
    assert from_nvd({"vulnerabilities": []}) == ("", "")
    assert from_nvd(body(cvssMetricV31=[{"cvssData": {"vectorString": V3}}], cvssMetricV30=[{"cvssData": {"vectorString": "other"}}])) == (V3, "")
    assert from_nvd(body(cvssMetricV2=[{"baseSeverity": "MEDIUM", "cvssData": {}}])) == ("", "MEDIUM")
    assert from_nvd(body()) == ("", "")


def test_apply():
    f = NS(cvss_vector="", cvss_score=None, severity_label="")
    assert apply(f, V3, "") and f.cvss_score == 9.8 and f.cvss_vector == V3
    g = NS(cvss_vector="", cvss_score=None, severity_label="")
    assert apply(g, "", "medium") and g.severity_label == "MEDIUM" and g.cvss_score is None
    assert not apply(NS(cvss_vector="", cvss_score=None, severity_label=""), "CVSS:4.0/x", "")  # v4 only: unrated, never guessed


if __name__ == "__main__":
    test_osv(); test_nvd(); test_apply(); print("ok")
