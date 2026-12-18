import os
import tempfile

from app import worker
from app.executor import Env, StrixRun, build_spec, compose_file, egress_check, failed_service, prepare_build, useful_lines
from app.modelprep import build_messages, gather
from app.plan import validate

APP = {"build": {"dockerfile": "Dockerfile"}, "port": 8080, "depends_on": ["db", "engine"]}
SIB = {"name": "engine", "repository": "g/mp/engine", "build": {"dockerfile": "Dockerfile"}, "port": 8081, "health_path": "/health", "depends_on": ["db"], "env": {"A": "1"}}
PLAN = {"app": APP, "services": [{"name": "db", "image": "postgres:16"}], "siblings": [SIB]}
KNOWN = {"g/mp/engine", "g/mp/other"}


def test_sibling_validation():
    p, errs = validate(PLAN, repositories=KNOWN)
    assert errs == [] and p["siblings"][0]["name"] == "engine" and p["app"]["depends_on"] == ["db", "engine"]  # the app may depend on a sibling
    assert any("not a repository of this application" in e for e in validate({**PLAN, "siblings": [{**SIB, "repository": "g/other/x"}]}, repositories=KNOWN)[1])
    assert validate({**PLAN, "siblings": [{**SIB, "name": "db"}]}, repositories=KNOWN)[1]  # the name is already a service
    assert validate({**PLAN, "siblings": [{**SIB, "name": "app"}]}, repositories=KNOWN)[1]
    assert validate({**PLAN, "siblings": [{**SIB, "repository": "../etc"}]}, repositories=KNOWN)[1]
    assert validate({**PLAN, "siblings": [{**SIB, "image": "evil"}]}, repositories=KNOWN)[1]  # a sibling is built from source, never an arbitrary image
    four = [{**SIB, "name": f"s{i}"} for i in range(11)]
    assert any("at most 10" in e for e in validate({**PLAN, "app": {**APP, "depends_on": []}, "siblings": four}, repositories=KNOWN)[1])
    assert validate({**PLAN, "siblings": [{**SIB, "depends_on": ["nope"]}]}, repositories=KNOWN)[1]


def test_partial_plans_may_omit_build_and_port_but_complete_ones_may_not():
    bare = {**PLAN, "siblings": [{"name": "engine", "repository": "g/mp/engine"}]}
    assert validate(bare, repositories=KNOWN, partial=True)[1] == []
    assert validate(bare, repositories=KNOWN)[1]  # what the executor sees must be complete


def test_compose_builds_siblings_from_their_own_source_and_publishes_nothing():
    p, _ = validate(PLAN, repositories=KNOWN)
    c = compose_file(p, "e1", proxy_url="http://e1:s@172.17.0.1:3128")
    e = c["services"]["engine"]
    assert e["build"]["context"] == "./siblings/engine" and "no_cache" not in e["build"] and e["networks"] == ["sbx"] and "ports" not in e
    assert e["depends_on"] == {"db": {"condition": "service_started"}} or "db" in e["depends_on"]
    assert c["services"]["app"]["depends_on"]["engine"] == {"condition": "service_started"}
    assert c["networks"]["sbx"]["internal"] is True and e["build"]["args"]["HTTPS_PROXY"].startswith("http://e1:")


def test_executor_prepares_each_build_context():
    p, _ = validate(PLAN, repositories=KNOWN)
    env = Env(id="t1", label="", plan=p)
    from app import executor
    executor.WORKDIR = tempfile.mkdtemp()
    for ctx in ("src", os.path.join("siblings", "engine")):
        os.makedirs(os.path.join(env.dir, ctx))
        with open(os.path.join(env.dir, ctx, "Dockerfile"), "w") as fh:
            fh.write("FROM eclipse-temurin:21-jre\nCOPY . /a\n")
    assert build_spec(env, "engine")[1].endswith(os.path.join("siblings", "engine"))
    prepare_build(env)
    prepare_build(env, "engine")
    assert os.path.isfile(os.path.join(env.dir, "siblings", "engine", ".srif.Dockerfile")) and os.path.isfile(os.path.join(env.dir, "src", ".srif.Dockerfile"))
    assert "build-dockerfile.txt" in env.artifacts and "build-dockerfile-engine.txt" in env.artifacts


def test_worker_fills_a_sibling_from_its_repository_and_packs_it():
    work, src = tempfile.mkdtemp(), tempfile.mkdtemp()
    with open(os.path.join(src, "Dockerfile"), "w") as fh:
        fh.write("FROM eclipse-temurin:21-jre\nEXPOSE 9090\nCOPY . /a\n")
    worker.log = lambda *a, **k: None
    bare, errs = validate({**PLAN, "siblings": [{"name": "engine", "repository": "g/mp/engine"}]}, repositories=KNOWN, partial=True)
    assert errs == []
    cache = {"g/mp/engine": src}
    p, archives = worker.ensure_siblings(None, None, bare, work, "", "", ["docker.io/library/*"], {}, KNOWN, cache)
    assert p["siblings"][0]["build"] == {"dockerfile": "Dockerfile"} and p["siblings"][0]["port"] == 9090  # from its Dockerfile
    assert os.path.isfile(archives["engine"]) and archives["engine"].endswith("sibling-engine.tar.gz")
    assert worker.ensure_siblings(None, None, {"siblings": []}, work, "", "", [], {}, KNOWN, {}) == ({"siblings": []}, {})
    nodef = tempfile.mkdtemp()
    bare2, _ = validate({**PLAN, "siblings": [{"name": "engine", "repository": "g/mp/engine"}]}, repositories=KNOWN, partial=True)  # the first call filled `bare` in place
    try:
        worker.ensure_siblings(None, None, bare2, work, "", "", [], {}, KNOWN, {"g/mp/engine": nodef})
        assert False
    except worker.Stop as s:
        assert "no build definition" in str(s) and s.status == "requires_intervention"


def test_model_sees_the_siblings_key_files_but_only_those_asked_for():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "Dockerfile"), "w") as fh:
        fh.write("FROM x\nEXPOSE 8081\n")
    _, user = build_messages(gather(d), None, "", "", None, ["g/mp/engine", "g/mp/other"], {"g/mp/engine": gather(d)})
    assert "## Sibling repository g/mp/engine (key files)" in user and "Sibling repository g/mp/other" not in user and "g/mp/other" in user  # names listed, files only for the one needed


def test_a_failed_start_names_the_service_that_is_unhealthy_or_has_stopped():
    from app import executor
    env = Env(id="t2", label="", plan={})
    real = executor._run
    try:
        executor._run = lambda e, cmd, t, **k: (0, "db|running|healthy|0\npulsar|running|unhealthy|0\nprobe|running||0")
        assert failed_service(env) == ("pulsar", "unhealthy")
        executor._run = lambda e, cmd, t, **k: (0, "db|running|healthy|0\nengine|exited||137\napp|created||0")
        assert failed_service(env) == ("engine", "exited (code 137)")
        executor._run = lambda e, cmd, t, **k: (0, "db|running|healthy|0\nprobe|exited||1")
        assert failed_service(env) is None  # the probe container is not part of the plan
    finally:
        executor._run = real


def test_a_logged_stack_trace_is_reduced_to_its_message_and_root_cause():
    line = ('{"@version":"1","message":"Application run failed","logger_name":"org.springframework.boot.SpringApplication","level":"ERROR",'
            '"stack_trace":"java.lang.IllegalStateException: Error processing condition on X.y\\n\\tat a.b.C(C.java:1)\\nCaused by: org.springframework.util.PlaceholderResolutionException: Could not resolve placeholder \'OTEL_EXPORTER_OTLP_ENDPOINT\' in value \\"${OTEL_EXPORTER_OTLP_ENDPOINT}/v1/logs\\"\\n\\tat d.e.F(F.java:2)"}')
    got = useful_lines("app-1  | 2026-12-12T18:55:53Z " + line)
    assert len(got) == 1 and got[0].startswith("error: Application run failed | java.lang.IllegalStateException") and "root cause:" in got[0] and "OTEL_EXPORTER_OTLP_ENDPOINT" in got[0]
    assert "at a.b.C" not in got[0]


def test_span_noise_is_dropped_and_exceptions_are_kept():
    span = '{"@version":"1","message":"span","logger_name":"otel.span.export","span":{"name":"query","attributes":{"jdbc.query[0]":"select 1"}}}'
    boom = '{"@version":"1","logger_name":"otel.span.export","span":{"events":[{"name":"exception","attributes":{"exception.type":"org.postgresql.util.PSQLException","exception.message":"ERROR: schema \\"read_model\\" does not exist\\n  Position: 20","exception.stacktrace":"long"}}]}}'
    logs = f"app-1  | 2026-12-12T18:00:00Z {span}\napp-1  | 2026-12-12T18:00:01Z plain line\n{span}\n{boom}\n{boom}\nWARN no appenders"
    got = useful_lines(logs)
    assert any(l.startswith("exception: org.postgresql.util.PSQLException: ERROR: schema") and "read_model" in l for l in got)
    assert not any("select 1" in l for l in got) and "WARN no appenders" in got and sum(1 for l in got if l.startswith("exception:")) == 1  # the same exception is shown once
    assert useful_lines("") == []


def test_strix_run_has_its_own_proxy_identity_and_allow_list():
    r1, r2 = StrixRun(id="a", label="", llm_env={}, scan_mode="quick", max_budget=1), StrixRun(id="b", label="", llm_env={}, scan_mode="quick", max_budget=1)
    assert r1.proxy_secret and r1.proxy_secret != r2.proxy_secret  # each run gets its own, never shared or guessable from another
    assert r1.registries == [] and r1.egress == {}
    r1.registries = ["openrouter.ai"]
    why, addr = egress_check(r1, "openrouter.ai", 443)
    assert why == "" and addr
    assert egress_check(r1, "evil.example.com", 443)[0] == "not on the registry allow-list"
    assert egress_check(r1, "openrouter.ai", 80)[0] == "HTTPS (port 443) only"


if __name__ == "__main__":
    test_sibling_validation(); test_partial_plans_may_omit_build_and_port_but_complete_ones_may_not(); test_compose_builds_siblings_from_their_own_source_and_publishes_nothing()
    test_executor_prepares_each_build_context(); test_worker_fills_a_sibling_from_its_repository_and_packs_it(); test_model_sees_the_siblings_key_files_but_only_those_asked_for(); test_a_failed_start_names_the_service_that_is_unhealthy_or_has_stopped(); test_span_noise_is_dropped_and_exceptions_are_kept(); test_a_logged_stack_trace_is_reduced_to_its_message_and_root_cause(); test_strix_run_has_its_own_proxy_identity_and_allow_list(); print("ok")


def test_reviewer_refuses_known_wastes():
    from app.reviewer import review
    base = {"app": {"depends_on": ["db"]}, "services": [{"name": "db", "image": "postgres:16", "env": {}}], "siblings": [{"name": "eng", "depends_on": ["db"], "env": {}}], "setup": []}
    new = {**base, "services": [{"name": "db", "image": "postgres:16", "env": {"PGPORT": "5434"}}]}
    assert any("non-default port" in e for e in review(new, base, None, {}, {}, []))
    assert any("identical" in e for e in review(base, base, None, {}, {}, []))
    assert any("apk" in e for e in review(base, None, None, {"eng": "FROM alpine\nRUN apk upgrade --no-cache\n"}, {}, ["registry.npmjs.org"]))
    assert not review(base, None, None, {"eng": "FROM alpine\nRUN apk add curl\n"}, {}, ["dl-cdn.alpinelinux.org"])
    fixed = {**base, "setup": [{"service": "db", "command": ["psql"]}]}  # something about db changed; the diagnosis is about eng, which depends on db
    assert not review(fixed, base, {"service": "eng"}, {}, {}, [])
    other = {**base, "app": {"depends_on": ["db"], "env": {"X": "1"}}}  # only the app changed; the diagnosis is about eng
    assert any("nothing about eng" in e for e in review(other, base, {"service": "eng"}, {}, {}, []))


def test_lessons_are_kept_per_repository_and_reach_the_planner_text():
    from app import lessons
    from app.db import Base, SessionLocal, engine
    from app.models import SiblingLesson
    Base.metadata.create_all(engine, tables=[SiblingLesson.__table__])
    db = SessionLocal(); db.query(SiblingLesson).delete(); db.commit()
    plan = {"siblings": [{"name": "decision-engine", "repository": "g/dme", "depends_on": ["dme-db"]}]}
    assert lessons.repos_for(plan, "decision-engine", "g/mp") == ["g/dme"]
    assert lessons.repos_for(plan, "dme-db", "g/mp") == ["g/dme"]  # a supporting service belongs to the sibling that depends on it
    assert lessons.repos_for(plan, "other", "g/mp") == ["g/mp"]
    d = {"service": "dme-db", "cause": "schema dme does not exist", "fix": "create it first", "next_likely": ["password is 'password'"]}
    assert lessons.record(db, plan, d, "g/mp", 7) == 2
    assert lessons.record(db, plan, d, "g/mp", 8) == 0  # the same lesson is not stored twice
    t = lessons.text_for(db, ["g/mp", "g/dme"])
    assert "schema dme does not exist" in t and "g/dme" in t and "password is 'password'" in t and "g/mp" not in t.split("###")[0]
    assert lessons.text_for(db, ["g/none"]) == ""
    db.query(SiblingLesson).delete(); db.commit()


def test_a_gitlab_hiccup_on_a_source_download_is_retried_but_a_real_refusal_is_not(monkeypatch):
    from app import worker as w
    monkeypatch.setattr(w.time, "sleep", lambda s: None)
    monkeypatch.setattr(w, "log", lambda *a, **k: None)
    calls = []
    def flaky(db, a, work, base, token, target):
        calls.append(1)
        if len(calls) < 3:
            raise w.Stop('GitLab returned 503 for the repository archive: {"message":"503 Service Unavailable"}')
        return "src", "sha"
    monkeypatch.setattr(w, "fetch_once", flaky)
    assert w.fetch_repo(None, None, "/nonexistent", "b", "t") == ("src", "sha") and len(calls) == 3
    calls.clear()
    monkeypatch.setattr(w, "fetch_once", lambda *a: (calls.append(1), (_ for _ in ()).throw(w.Stop("GitLab returned 404 for the project.")))[1])
    try:
        w.fetch_repo(None, None, "/nonexistent", "b", "t"); assert False
    except w.Stop:
        assert len(calls) == 1


def test_a_sibling_that_cannot_be_used_goes_back_to_the_model_not_to_a_person(monkeypatch, tmp_path):
    from app import worker as w
    def gone(*a, **k):
        raise w.Stop("GitLab returned 404 for the repository archive: x", "requires_intervention")
    monkeypatch.setattr(w, "fetch_repo", gone)
    monkeypatch.setattr(w, "log", lambda *a, **k: None)
    try:
        w.ensure_siblings(None, None, {"siblings": [{"name": "web", "repository": "g/web"}]}, str(tmp_path), "b", "t", [], {}, set(), {}); assert False
    except w.SiblingProblem as e:
        assert "Sibling web (g/web) could not be fetched" in str(e) and "Drop it" in str(e) and w.retryable(e)
    assert not w.retryable(w.Stop("GitLab returned 404 for the project.", "requires_intervention"))


def test_a_sibling_download_that_keeps_timing_out_is_an_unusable_sibling_too(monkeypatch, tmp_path):
    import httpx
    from app import worker as w
    def slow(*a, **k):
        raise httpx.ReadTimeout("The read operation timed out")
    monkeypatch.setattr(w, "fetch_repo", slow)
    monkeypatch.setattr(w, "log", lambda *a, **k: None)
    try:
        w.ensure_siblings(None, None, {"siblings": [{"name": "web", "repository": "g/web"}]}, str(tmp_path), "b", "t", [], {}, set(), {}); assert False
    except w.SiblingProblem as e:
        assert "GitLab did not answer (ReadTimeout)" in str(e) and w.retryable(e)


def test_a_repository_fetched_a_moment_ago_is_not_downloaded_again(monkeypatch, tmp_path):
    import os, time
    from app import worker as w
    monkeypatch.setattr(w, "FETCH_CACHE", str(tmp_path / "cache"))
    monkeypatch.setattr(w.config, "get", lambda k: "120" if k == "dsari.fetch_cache_minutes" else "")
    class R:
        status_code = 200
        def json(self): return [{"id": "abc123"}]
    class C:
        def get(self, url, params=None): return R()
    p1, p2 = w.cache_path(C(), "g%2Fr", "main"), w.cache_path(C(), "g%2Fr", "main")
    assert p1 and p1 == p2 and p1.startswith(str(tmp_path / "cache"))  # the same commit has the same place
    src = tmp_path / "a.tar.gz"; src.write_bytes(b"x")
    w.keep_cached(str(src), p1)
    assert os.path.isfile(p1) and oct(os.stat(p1).st_mode)[-3:] == "600"
    w.prune_cache(time.time() + 3 * 3600)
    assert not os.path.isfile(p1)  # past the keep time: gone
    monkeypatch.setattr(w.config, "get", lambda k: "0")
    assert w.cache_path(C(), "g%2Fr", "main") == ""  # off: nothing is kept


def test_a_sandbox_dast_run_that_worked_is_the_plan_reused_with_its_sibling_dockerfiles():
    import json
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import worker
    from app.db import Base
    from app.models import Application, Assessment, EvidenceArtifact
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        ap = Application(name="MP", product="p")
        db.add(ap)
        db.flush()
        r = Assessment(application_id=ap.id, target="g/mp", environment="repository", profile="standard", kind="sandbox-dast", status="completed",
                       log="Sandbox checks: 2 of 2 probes passed.", config={"sibling_dockerfiles": {"de": "FROM x"}})
        db.add(r)
        db.flush()
        db.add(EvidenceArtifact(assessment_id=r.id, name="plan.json", content=json.dumps({"app": {}, "siblings": []}), sha256="x"))
        db.flush()
        hit = worker.retained_plan(db, "g/mp")
        assert hit and hit[1] == r.id and hit[4] == {"de": "FROM x"}


def test_a_continued_build_cycle_starts_from_the_last_plan_of_the_run_that_stopped():
    import json
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import worker
    from app.db import Base
    from app.models import Application, Assessment, EvidenceArtifact
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        ap = Application(name="MP", product="p")
        db.add(ap)
        db.flush()
        r = Assessment(application_id=ap.id, target="g/mp", environment="repository", profile="standard", kind="sandbox-dast", status="failed",
                       log="Sandbox checks: 0 of 2 probes passed.", config={"sibling_dockerfiles": {"de": "FROM y"}})
        db.add(r)
        db.flush()
        for n, v in (("plan.json", 1), ("attempt3/plan.json", 3), ("attempt2/plan.json", 2)):
            db.add(EvidenceArtifact(assessment_id=r.id, name=n, content=json.dumps({"v": v}), sha256="x"))
        db.flush()
        assert worker.retained_plan(db, "g/mp") is None  # nothing passed: normal runs still analyse
        hit = worker.retained_plan(db, "g/mp", r.id)
        assert hit[0] == {"v": 3} and hit[4] == {"de": "FROM y"}
        db.add(EvidenceArtifact(assessment_id=r.id, name="attempt2/model.Dockerfile", content="FROM z", sha256="x"))  # attempt 3 changed nothing, so it stored no Dockerfile
        db.flush()
        assert worker.retained_plan(db, "g/mp", r.id)[2] == {".srif/model.Dockerfile": "FROM z"}
