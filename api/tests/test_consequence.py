from app.consequence import consequence

V = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def test_vector_cwe_kev():
    r = consequence(V, ["CWE-502"], {"due": "2022-05-02", "ransomware": "Known"})
    assert "over the network, with no login, and no user has to do anything" in r["text"] and "fully compromise" in r["text"]
    assert "run their own code on the server" in r["text"] and "CISA KEV" in r["text"] and "ransomware" in r["text"]
    assert r["basis"] == ["CVSS vector", "CWE-502", "CISA KEV"] and r["grounded"]


def test_partial_impact_and_scope():
    t = consequence("CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:N")["text"]
    assert "low-privilege" in t and "it needs a user to take an action first" in t and "hard to exploit" in t and "read some of its data" in t and "beyond the vulnerable component" in t


def test_no_data_is_stated_not_invented():
    r = consequence("", [], None, "code", "MEDIUM")
    assert not r["grounded"] and "no standard consequence" in r["text"] and "medium" in r["text"]
    assert "The source says: Bad regex" in consequence("", ["CWE-185: Incorrect Regular Expression"], None, "code", "", "Bad regex.")["text"]
    assert consequence("", ["CWE-94: Improper Control of Generation of Code"], None, "code")["grounded"]
    assert consequence("", [], None, "secret")["grounded"]


def test_app_context():
    from app.consequence import app_context
    assert app_context("X", "internet", "high", "critical") == "X is internet-facing, handles high-sensitivity data and is rated critical for business criticality."
    assert app_context("X", "unknown", "unknown", "high") == "X is rated high for business criticality. SRIF does not know whether it is internet-facing or what data it handles."


if __name__ == "__main__":
    test_app_context();
    test_vector_cwe_kev(); test_partial_impact_and_scope(); test_no_data_is_stated_not_invented(); print("ok")
