from app.scope import statement

SHA = "2aa059f6ddac1111222233334444555566667777"
PLAN = {"services": [{"name": "db", "image": "postgres:16"}, {"name": "pulsar", "image": "apachepulsar/pulsar:3.2.4"}], "siblings": [{"name": "engine", "repository": "g/mp/engine"}]}
AN = {"needs": {"external": ["decision-engine HTTP API (not a repository of this application)"]}}


def test_statement_says_what_was_real_a_stand_in_and_absent():
    t = statement("g/mp/backend", SHA, PLAN, AN, {"g/mp/engine": "/w/sib0/src/engine-main-" + "a" * 40}, "Claude Sonnet 5.5", 3, 3, 5,
                  [{"passed": True}, {"passed": True}])
    assert "g/mp/backend at commit 2aa059f6ddac" in t and "No live system was touched" in t
    assert "engine (g/mp/engine at aaaaaaaaaaaa)" in t  # the sibling and the commit that was built
    assert "postgres:16" in t and "made-up credentials and no real data" in t
    assert "decision-engine HTTP API" in t and "was not exercised" in t
    assert "prepared by Claude Sonnet 5.5, attempt 3 of 3" in t and "5 assumptions" in t and "2 of 2 probes passed" in t
    assert "WAF" in t and "never proof of safety" in t


def test_statement_for_a_plain_run():
    t = statement("g/p", "", {"services": [], "siblings": []}, None, {}, "", 1, 1, 1, [])
    assert "commit unknown" in t and "no other repository of the application was built" in t and "stand-ins: none".capitalize() in t
    assert "worked out by SRIF without a model" in t and "1 assumption recorded" in t and "no missing system was identified" in t and "0 of 0 probes passed" in t


if __name__ == "__main__":
    test_statement_says_what_was_real_a_stand_in_and_absent(); test_statement_for_a_plain_run(); print("ok")
