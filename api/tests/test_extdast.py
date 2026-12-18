import json

from app import extdast as x
from app.ladder import build, risk_state

F = [dict(id=1, kind="code", title="SQL injection in search", component="Search.java", location="Search.java:42", source_id="STRIX-CWE-89-a", cvss_score=None, kev=False),
     dict(id=2, kind="dependency", title="", component="jackson", location="", source_id="CVE-2020-1", cvss_score=9.8, kev=True),
     dict(id=3, kind="dependency", title="", component="lib", location="", source_id="CVE-2020-2", cvss_score=3.0, kev=False)]
ITEMS = [{"title": "Reflected XSS", "detail": {"endpoint": "/search?q=", "proof_of_concept": "GET /search?q=<script>alert(1)</script> returned 200 with the script unescaped"}}]
APPS = [dict(id=7, name="Shop Frontend", ids=["shop.example.com", "product-b/shop-frontend"]), dict(id=8, name="Admin", ids=["admin.example.com"])]


def test_claims_pick_reachable_worst_first_and_text_demands_statements():
    c = x.pick_claims(F)
    assert [k["finding_id"] for k in c] == [2, 1] and c[0]["n"] == 1  # KEV first; a low dependency is not asked
    assert "CLAIM <n>: EXPLOITED | ATTEMPTED-NOT-EXPLOITED" in x.claims_text(c) and x.claims_text([]) == ""


def test_claim_lines_come_from_the_report_not_the_model():
    said = x.parse_claim_lines(["blah\nCLAIM 1: ATTEMPTED-NOT-EXPLOITED - sent 40 payloads to /search, all escaped\n**CLAIM 2: NOT-ATTEMPTED** - no route"])
    assert said[1]["state"] == "attempted" and "40 payloads" in said[1]["said"] and said[2]["state"] == "not_attempted"


def rec(**kw):
    return {"claims": [{"n": 1, "verdict": "not_found", "item": None, "confidence": "high", "quote": ""}, {"n": 2, "verdict": "found", "item": 0, "confidence": "high", "quote": "script unescaped"}],
            "items": [{"index": 0, "claim": 2, "app": "Shop Frontend", "app_confidence": "high", "tie": "shop.example.com"}], **kw}


def test_negative_needs_the_runs_own_attempt_and_positive_needs_a_real_quote():
    claims = x.pick_claims(F)  # claim 1 = finding 2 (KEV), claim 2 = finding 1
    said = {1: {"state": "attempted", "said": "sent the known exploit payload for CVE-2020-1 to 12 endpoints and got 400 each time"}}
    v = x.verdicts(claims, said, ITEMS, rec())
    assert v[2]["verdict"] == "not_found" and v[2]["confidence"] == "high"
    assert v[1]["verdict"] == "found" and v[1]["outcome"] == "confirmed_exploitable"
    v = x.verdicts(claims, {}, ITEMS, rec())  # the run never said it tried: the model's "not found" is not evidence
    assert v[2]["verdict"] == "not_tested"
    bad = rec(); bad["claims"][1]["quote"] = "something the evidence never says"
    assert x.verdicts(claims, said, ITEMS, bad)[1]["verdict"] == "possible"  # no real quote: only possible


def test_verdicts_feed_ladder_rung_3_and_risk():
    claims = x.pick_claims(F)
    v = x.verdicts(claims, {}, ITEMS, rec())[1]
    L = build("strix-sast", [{"id": 9, "kind": "pentest", "outcome": v["outcome"], "confidence": v["confidence"]}])
    assert L["headline"]["rung"] == 3 and L["headline"]["name"] == "External DAST" and risk_state(L["headline"]) == "exploitable"
    neg = build("osv", [{"id": 10, "kind": "pentest", "outcome": "not_currently_exploitable", "confidence": "high"}])
    assert risk_state(neg["headline"]) == "safe"
    weak = build("osv", [{"id": 11, "kind": "pentest", "outcome": "not_currently_exploitable", "confidence": "medium"}])
    assert risk_state(weak["headline"]) is None  # a thin attempt never lowers a rating


def test_unmatched_items_and_links():
    claims = x.pick_claims(F)
    r, v = rec(), x.verdicts(claims, {}, ITEMS, rec())
    assert x.unmatched(ITEMS, claims, r, v) == []  # the one issue is the proof of claim 2
    r2 = rec(); r2["claims"][1]["verdict"] = "not_tested"
    v2 = x.verdicts(claims, {}, ITEMS, r2)
    assert x.unmatched(ITEMS, claims, r2, v2) == [0]
    it = [{"title": "Reflected XSS", "detail": {"endpoint": "https://shop.example.com/search", "proof_of_concept": "x"}}]
    assert x.link_for(0, it, APPS, r)["application_id"] == 7
    assert x.link_for(0, [{"title": "t", "detail": {"endpoint": "/search"}}], APPS, r) is None  # the tie is not in the issue
    low = rec(); low["items"][0]["app_confidence"] = "medium"
    assert x.link_for(0, it, APPS, low) is None
    wrong = rec(); wrong["items"][0]["tie"] = "admin.example.com"
    assert x.link_for(0, it, APPS, wrong) is None  # a tie must be in the issue text


def test_reconcile_reply_parsing_and_key():
    assert x.parse_reconcile("sure: " + json.dumps(rec()))["claims"][0]["n"] == 1 and x.parse_reconcile("not json") is None
    assert x.item_key("Reflected XSS", "/search") == x.item_key("reflected  xss", "/Search") and x.item_key("a", "b").startswith("EXTDAST-") and x.item_key("a", "b", "SBDAST").startswith("SBDAST-")


def test_store_link_unlink_roundtrip(monkeypatch):
    """The database side on sqlite: verdicts written, an unmatched issue becomes a product finding and is linked, a person can move or remove the link, and a person's choice survives a re-run."""
    from types import SimpleNamespace as NS
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import pentest_store as ps
    from app.db import Base
    from app.models import Application, Assessment, AssessmentFinding, Finding, ProductFinding
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    monkeypatch.setattr(ps, "rerate", lambda db, ids: None)
    with sessionmaker(eng)() as db:
        a1, a2 = Application(name="Shop Frontend"), Application(name="Admin")
        db.add_all([a1, a2])
        db.flush()
        for i in (1, 2):
            db.add(Finding(id=i, application_id=a1.id, source="osv", kind="dependency", source_id=f"CVE-{i}", ecosystem="Maven", component="c", version="1", repository="r"))
        asm = Assessment(target="https://shop.example.com", profile="quick", kind="strix", product="shop")
        db.add(asm)
        db.flush()
        claims = [{"n": 1, "finding_id": 1, "title": "t", "component": "c", "location": "", "ref": "CVE-1"}]
        apps = [dict(id=a1.id, name="Shop Frontend", ids=["shop.example.com"]), dict(id=a2.id, name="Admin", ids=["admin.example.com"])]
        items = [{"title": "Reflected XSS", "severity_label": "HIGH", "detail": {"endpoint": "https://shop.example.com/search", "proof_of_concept": "script unescaped here"}}]
        rec = {"claims": [{"n": 1, "verdict": "not_found", "item": None, "confidence": "high", "quote": ""}],
               "items": [{"index": 0, "claim": None, "app": "Shop Frontend", "app_confidence": "high", "tie": "shop.example.com"}]}
        r = ps.store(db, asm, "shop", claims, {1: {"state": "attempted", "said": "sent 30 payloads to 8 endpoints, all rejected"}}, items, rec, apps, "Kimi")
        assert r["not_found"] == 1 and r["new_product_findings"] == 1 and r["linked"] == 1
        assert db.query(AssessmentFinding).one().outcome == "not_currently_exploitable"
        pf = db.query(ProductFinding).one()
        assert pf.application_id == a1.id and pf.linked_by == "srif" and db.get(Finding, pf.finding_id).source == "strix-dast"
        ps.link(db, pf, a2.id, "alice", "moved by a person")  # re-link to something else: the old finding goes, a new one exists
        assert db.query(Finding).filter_by(source="strix-dast").count() == 1 and pf.application_id == a2.id and pf.linked_by == "alice"
        ps.store(db, asm, "shop", claims, {}, items, rec, apps, "Kimi")  # the model would link it to Shop again: a person's choice stays
        assert db.query(ProductFinding).one().application_id == a2.id
        ps.unlink(db, pf)
        assert db.query(Finding).filter_by(source="strix-dast").count() == 0 and pf.application_id is None and db.query(ProductFinding).count() == 1


def test_sandbox_issues_become_product_findings_linked_by_service(monkeypatch):
    """Sandbox DAST: an issue on a service owned by exactly one application becomes that application's finding (source strix-app); an unowned service stays product level; a person's link survives a re-run."""
    from types import SimpleNamespace as NS
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import pentest_store as ps
    from app.db import Base
    from app.models import Application, Assessment, Finding, Observation, ProductFinding
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    assert ps.service_of("http://decision-engine:8080/rules/1", {"app": {}, "decision-engine": {}}) == "decision-engine"
    assert ps.service_of("/rules/1", {"app": {}}) == "app" and ps.service_of("/rules/1", {"app": {}, "x": {}}) == ""
    with sessionmaker(eng)() as db:
        mp, de = Application(name="MP", product="product-b"), Application(name="DE", product="product-b")
        db.add_all([mp, de])
        db.flush()
        db.add(Observation(application_id=de.id, repository="my-org/de", component="c", version="1", source="osv", kind="dependency", source_id="CVE-1", manifest_paths=[], ecosystem="Maven")) if hasattr(Observation, "manifest_paths") else None
        db.commit()
        asm = Assessment(target="my-org/mp", profile="quick", kind="sandbox-dast", product="product-b", application_id=mp.id)
        db.add(asm)
        db.flush()
        items = [{"title": "Missing authentication", "severity_label": "HIGH", "detail": {"endpoint": "/rules/1", "target": "http://decision-engine:8080"}},
                 {"title": "Odd header", "severity_label": "LOW", "detail": {"endpoint": "http://mystery:9000/"}}]
        svc = {"app": {"repository": "my-org/mp", "application_id": mp.id}, "decision-engine": {"repository": "my-org/de", "application_id": de.id}, "mystery": {"repository": "my-org/x", "application_id": None}}
        r = ps.store_sandbox(db, asm, "product-b", items, svc)
        assert r == {"total": 2, "new": 2, "linked": 1}
        rows = {p.title: p for p in db.query(ProductFinding)}
        assert rows["Missing authentication"].source_id.startswith("SBDAST-") and rows["Missing authentication"].application_id == de.id and rows["Missing authentication"].origin == "sandbox-dast"
        f = db.get(Finding, rows["Missing authentication"].finding_id)
        assert f.source == "strix-app" and f.repository == "my-org/de" and rows["Odd header"].application_id is None
        ps.link(db, rows["Odd header"], mp.id, "alice", "by hand")
        assert ps.store_sandbox(db, asm, "product-b", items, svc)["new"] == 0 and db.query(ProductFinding).filter_by(title="Odd header").one().application_id == mp.id


def test_sandbox_issue_keeps_the_whole_strix_report_and_a_rerun_refreshes_the_finding(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import exploit, pentest_store as ps
    from app.db import Base
    from app.models import Application, Assessment, Finding
    md = ("# Open admin\n\n**ID:** vuln-1\n**Severity:** HIGH\n**Target:** http://app:8080\n**Endpoint:** /admin\n**Method:** GET\n**CWE:** CWE-306\n**CVSS:** 7.5\n**Confidence:** High\n\n"
          "## Description\n\nNo login.\n\n## Evidence\n\nGET /admin 200\n\n## Impact\n\nAnyone.\n\n## Counterevidence\n\nOnly tried one tenant.\n\n## Proof of Concept\n\ncurl /admin\n\n## Remediation\n\nAdd auth.\n")
    it = exploit.app_items({"vulnerabilities/vuln-0001.md": md})[0]
    d = it["detail"]
    assert d["method"] == "GET" and d["sections"]["Evidence"] == "GET /admin 200" and d["counterevidence"] == "Only tried one tenant." and d["fix"] == "Add auth." and d["target"] == "http://app:8080"
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        ap = Application(name="A", product="p")
        db.add(ap)
        db.flush()
        asm = Assessment(target="r", profile="quick", kind="sandbox-dast", product="p", application_id=ap.id)
        db.add(asm)
        db.flush()
        svc = {"app": {"repository": "r", "application_id": ap.id}}
        ps.store_sandbox(db, asm, "p", [it], svc)
        f = db.query(Finding).one()
        assert f.detail["sections"]["Evidence"] and f.detail["run_id"] == asm.id
        it["severity_label"], it["detail"] = "CRITICAL", {**d, "impact": "Everything."}
        ps.store_sandbox(db, asm, "p", [it], svc)
        assert db.query(Finding).count() == 1 and db.query(Finding).one().severity_label == "CRITICAL" and db.query(Finding).one().detail["impact"] == "Everything."


def test_sandbox_claims_become_rung_2_and_proof_issues_are_not_new_findings(monkeypatch):
    """A sandbox run tries existing findings: the verdict lands on the finding as rung 2 (a positive with proof is strong; a negative in a build with stand-ins stays weak),
    and the issue that proved a claim is not also reported as a new issue."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import pentest_store as ps
    from app.db import Base
    from app.models import Application, Assessment, Finding
    from app.routes_risk import _test_summary
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        ap = Application(name="A", product="p")
        db.add(ap)
        db.flush()
        for i in (1, 2):
            db.add(Finding(id=i, application_id=ap.id, source="semgrep", kind="code", source_id=f"R{i}", ecosystem="code", component="c", version="", repository="r", title=f"t{i}"))
        asm = Assessment(target="r", profile="quick", kind="sandbox-dast", product="p", application_id=ap.id, config={"standins": [{"a": 1}]})
        db.add(asm)
        db.flush()
        claims = [{"n": 1, "finding_id": 1, "title": "t1", "component": "c", "location": "", "ref": "R1"}, {"n": 2, "finding_id": 2, "title": "t2", "component": "c", "location": "", "ref": "R2"}]
        items = [{"title": "Reflected XSS", "detail": {"endpoint": "/s", "proof_of_concept": "script came back unescaped in the response body"}}, {"title": "Other", "detail": {"endpoint": "/o"}}]
        said = {1: {"state": "exploited", "said": "x"}, 2: {"state": "attempted", "said": "sent 40 payloads to /x and every one was rejected with a 400"}}
        rec = {"claims": [{"n": 1, "verdict": "found", "item": 0, "confidence": "high", "quote": "script came back unescaped"}, {"n": 2, "verdict": "not_found", "item": None, "confidence": "high", "quote": ""}], "items": []}
        monkeypatch.setattr(ps, "rerate", lambda db, ids: None)
        c, rest = ps.store_sandbox_claims(db, asm, claims, said, items, rec, "m")
        assert c["found"] == 1 and c["not_found"] == 1 and [i["title"] for i in rest] == ["Other"]  # the proof of claim 1 is not a new issue
        runs = _test_summary(db)
        assert runs[1]["runs"][0]["kind"] == "sandbox-dast" and runs[2]["runs"][0]["standins"] == 1
        l1, l2 = build("semgrep", runs[1]["runs"]), build("semgrep", runs[2]["runs"])
        assert l1["headline"]["rung"] == 2 and l1["headline"]["strength"] == "strong" and risk_state(l1["headline"]) == "exploitable"
        assert l2["headline"]["rung"] == 2 and l2["headline"]["strength"] == "weak" and risk_state(l2["headline"]) is None  # a negative against a stand-in build never calls a finding safe


def test_an_issue_on_a_supporting_service_is_labelled_a_stand_in_and_not_linked_by_code(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import pentest_store as ps
    from app.db import Base
    from app.models import Application, Assessment, ProductFinding
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        ap = Application(name="A", product="p")
        db.add(ap)
        db.flush()
        asm = Assessment(target="r", profile="quick", kind="sandbox-dast", product="p", application_id=ap.id)
        db.add(asm)
        db.flush()
        svc = {"app": {"repository": "r", "application_id": ap.id}, "keycloak": {"repository": "", "application_id": None, "standin": True}}
        ps.store_sandbox(db, asm, "p", [{"title": "Default admin", "severity_label": "CRITICAL", "detail": {"endpoint": "/token", "target": "http://keycloak:8080"}}], svc)
        pf = db.query(ProductFinding).one()
        assert pf.detail["service"] == "keycloak" and pf.detail["standin"] is True and pf.application_id is None


def test_claims_put_code_and_known_exploited_first_and_cap_plain_library_flaws():
    fs = [dict(id=i, kind="dependency", title=f"d{i}", component="lib", location="", source_id=f"CVE-{i}", cvss_score=9.8, kev=False) for i in range(1, 11)]
    fs += [dict(id=100, kind="code", title="sqli", component="c", location="a.js:1", source_id="R1", cvss_score=None, kev=False),
           dict(id=101, kind="dependency", title="exploited", component="lib", location="", source_id="CVE-X", cvss_score=5.0, kev=True)]
    ids = [c["finding_id"] for c in x.pick_claims(fs)]
    assert ids[:2] == [101, 100] and len(ids) == 2 + x.MAX_DEP_CLAIMS  # the code finding and the known exploited one lead; only 5 of the 10 serious libraries follow


def test_a_report_that_answers_claims_in_prose_counts_as_the_run_saying_what_it_tried():
    rep = ("**Claim 1 — Brotli decoder out-of-bounds write.** Not exploitable here. Brotli is not a dependency of anything this repository installs; no Python file imports it.\n"
           "**Claim 2 — Starlette Host header poisoning.** Not examined: the service is not in this repository.\n"
           "**Claim 3 — SQL injection.** Exploitable: the id parameter reaches the query unescaped (api/db.py:42).\n"
           "CLAIM 3: EXPLOITED - the id parameter is concatenated into the query\n")
    said = x.parse_claim_lines([rep])
    assert said[1]["state"] == "attempted" and "no Python file imports it" in said[1]["said"]  # a negative the run itself stated, so it can stand
    assert said[2]["state"] == "not_attempted" and said[3]["state"] == "exploited"  # an exact CLAIM line still wins over the prose


def test_adopt_prose_takes_only_a_quote_that_is_really_in_the_report():
    rep = "Both weaknesses in spring-webmvc were traced through the source and neither is reachable in this codebase because no XSLT view exists."
    good = {"claims": [{"n": 1, "verdict": "not_found", "quote": "neither is reachable in this codebase because no XSLT view exists."}, {"n": 2, "verdict": "not_found", "quote": "an invented sentence that the report never contains at all"}]}
    said = x.adopt_prose({}, good, rep)
    assert 1 in said and said[1]["state"] == "attempted" and 2 not in said
    assert x.adopt_prose({1: {"state": "exploited", "said": "x"}}, good, rep)[1]["state"] == "exploited"  # the run's own statement is never replaced


def test_unscored_critical_is_claimed():
    f = dict(id=1, kind="dependency", title="t", component="c", location="", source_id="CVE-1", cvss_score=None, kev=False, severity_label="critical")
    assert len(x.pick_claims([f])) == 1 and not x.pick_claims([{**f, "severity_label": "medium"}])
