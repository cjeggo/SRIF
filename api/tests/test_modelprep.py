import json
import os
import tempfile

from app import modelprep
from app.modelprep import analyse_messages, build_messages, clean_analysis, gather, parse_json, parse_plan, redact
from app.plan import validate
from app.worker import Stop, retryable


def repo(files: dict) -> str:
    d = tempfile.mkdtemp()
    for name, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)
    return d


def test_redaction_keeps_placeholders_and_hides_values():
    text = "spring.datasource.password=hunter2\nspring.datasource.url=jdbc:postgresql://db/app\napi_key: abc123\ndb.password=${DB_PASSWORD}\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz0123\n"
    out, n = redact(text)
    assert "hunter2" not in out and "abc123" not in out and "abcdefghijklmnopqrstuv" not in out
    assert "jdbc:postgresql://db/app" in out and "${DB_PASSWORD}" in out and n == 3


def test_gather_sends_only_key_files_and_withholds_secrets():
    d = repo({"Dockerfile": "FROM eclipse-temurin:21\n", "pom.xml": "<project/>", ".env": "SECRET=1", "keys/server.pem": "-----BEGIN PRIVATE KEY-----", "src/main/resources/application.yml": "spring:\n  datasource:\n    password: topsecret\n",
              "src/main/java/App.java": "class App {}", "README.md": "hello", "node_modules/x/package.json": "{}", "config/credentials.json": "{}"})
    c = gather(d)
    sent = [f["path"] for f in c["files"]]
    assert "Dockerfile" in sent and "pom.xml" in sent and os.path.join("src", "main", "resources", "application.yml") in sent
    assert ".env" in c["skipped"] and os.path.join("keys", "server.pem") in c["skipped"] and os.path.join("config", "credentials.json") in c["skipped"]
    assert all("App.java" not in p and "node_modules" not in p for p in sent)
    everything = json.dumps(c)
    assert "topsecret" not in everything and "SECRET=1" not in everything and c["redactions"] == 1


def test_logging_configuration_is_sent_so_a_silent_exit_can_be_explained():
    d = repo({"Dockerfile": "FROM x\n", "src/main/resources/logback-spring.xml": "<configuration><springProfile name='local'><appender name='C'/></springProfile></configuration>"})
    assert any(f["path"].endswith("logback-spring.xml") for f in gather(d)["files"])
    system, _ = build_messages(gather(d), None, "", "")
    assert "app.http to false" in system and "logging configuration" in system
    from app.modelprep import analyse_messages
    assert "judged only by staying up" in analyse_messages(gather(d), [], None)[0]


def test_messages_carry_failure_and_previous_plan_but_not_secrets():
    d = repo({"Dockerfile": "FROM x\n", "application.properties": "db.password=hunter2\n"})
    system, user = build_messages(gather(d), {"app": {"port": 8080}}, "Executor step deploy failed: application exited (code 1)", "Connection refused: db:5432")
    assert "application exited" in user and "Connection refused" in user and '"port": 8080' in user and "hunter2" not in user
    assert "postgres" in system and "argument lists" in system or "argument list" in system


def test_parse_plan_and_controller_still_decides():
    reply = 'Here you go:\n```json\n{"app": {"build": {"dockerfile": "Dockerfile"}, "port": 8080, "depends_on": ["db"]}, "services": [{"name": "db", "image": "postgres:16", "env": {"POSTGRES_PASSWORD": "x"}}], "unknowns": ["password is made up"]}\n```'
    p, errs = validate(parse_plan(reply))
    assert errs == [] and p["services"][0]["name"] == "db" and p["app"]["depends_on"] == ["db"]
    bad, errs = validate(parse_plan('{"app": {"build": {"dockerfile": "Dockerfile"}, "port": 8080, "privileged": true}, "services": [{"name": "x", "image": "evil/image"}]}'))
    assert any("privileged" in e for e in errs) and any("evil/image" in e for e in errs)
    for junk in ("no json here", "{broken", "[1, 2]"):
        try:
            parse_plan(junk); assert False
        except ValueError:
            pass


def test_only_start_and_build_failures_are_retried():
    assert retryable(Stop("Executor step deploy failed: application exited (code 1)"))
    assert retryable(Stop("Executor step build failed: build failed (exit 17)"))
    assert not retryable(Stop("Executor step build failed: base image not on the allow-list", "requires_intervention"))
    assert not retryable(Stop("Stopped: exceeded the 60 minute limit.", "timed_out"))
    assert not retryable(Stop("Cancelled on request."))


def test_analysis_is_cleaned_and_siblings_must_exist():
    sib = ["g/mp/portal-ui", "g/mp/decision-engine"]
    raw = {"summary": "Backend for the portal", "language": "java", "build_tool": "gradle", "port": 8080,
           "needs": {"infrastructure": ["postgres", "pulsar"], "sibling_services": ["g/mp/decision-engine", "g/other/invented"], "external": ["keycloak at localhost:8180"]},
           "startable_alone": False, "confidence": "high", "reasons": ["calls the decision engine at start-up"], "extra": "dropped"}
    an = clean_analysis(raw, sib)
    assert an["needs"]["sibling_services"] == ["g/mp/decision-engine"]  # a name the model made up is not a sibling
    assert any("g/other/invented" in e for e in an["needs"]["external"]) and "extra" not in an
    assert an["startable_alone"] is False and an["confidence"] == "high"
    junk = clean_analysis({"startable_alone": "yes", "confidence": "certain", "needs": "none"}, sib)
    assert junk["startable_alone"] is False and junk["confidence"] == "low" and junk["needs"]["infrastructure"] == []  # only a real true counts; unknown confidence is low


def test_messages_include_siblings_analysis_and_label_the_starting_point():
    d = repo({"Dockerfile": "FROM x\n", "application.properties": "db.password=hunter2\n"})
    ctx = gather(d)
    sys1, user1 = analyse_messages(ctx, ["g/mp/portal-ui"], {"app": {"port": 8080}, "unknowns": ["x"]})
    assert "g/mp/portal-ui" in user1 and "hunter2" not in user1 and "startable_alone" in sys1 and "without a model" in user1
    _, first = build_messages(ctx, {"app": {"port": 8080}}, "", "", {"startable_alone": False}, ["g/mp/portal-ui"])
    assert "Starting point worked out without a model" in first and "g/mp/portal-ui" in first and "startable_alone" in first and "How it failed" not in first
    _, again = build_messages(ctx, {"app": {"port": 8080}}, "boom", "log tail")
    assert "## Previous plan" in again and "How it failed" in again and "log tail" in again
    assert parse_json('x {"a": 1} y') == {"a": 1}


if __name__ == "__main__":
    test_redaction_keeps_placeholders_and_hides_values(); test_gather_sends_only_key_files_and_withholds_secrets(); test_messages_carry_failure_and_previous_plan_but_not_secrets()
    test_parse_plan_and_controller_still_decides(); test_only_start_and_build_failures_are_retried(); test_logging_configuration_is_sent_so_a_silent_exit_can_be_explained(); test_analysis_is_cleaned_and_siblings_must_exist(); test_messages_include_siblings_analysis_and_label_the_starting_point(); print("ok")


def test_support_text_reaches_the_planner():
    ctx = {"tree": ["a"], "files": [], "support": "## Supporting repositories\nnote"}
    assert "## Supporting repositories" in "\n".join(modelprep._files_part(ctx))
    assert "Supporting" not in "\n".join(modelprep._files_part({"tree": ["a"], "files": []}))


def test_migrations_are_found_in_the_checkout(tmp_path):
    from app.modelprep import gather
    (tmp_path / "pom.xml").write_text("<project><dependency><artifactId>liquibase-core</artifactId></dependency></project>")
    (tmp_path / "src" / "main" / "resources" / "config" / "liquibase").mkdir(parents=True)
    f = gather(str(tmp_path))["facts"]
    assert len(f) == 1 and "Liquibase" in f[0] and "config/liquibase" in f[0] and "Keep it switched ON" in f[0]
    (tmp_path / "pom.xml").write_text("<project/>")
    assert gather(str(tmp_path))["facts"] == []


def test_a_refused_plan_goes_back_to_the_model(monkeypatch):
    from app import worker
    calls = []
    def fake(db, a, entry, src, prev, failure, logs, n, *args, **kw):
        calls.append(failure)
        if len(calls) < 3:
            raise worker.Stop("The model's plan was refused by the execution controller:\n- siblings[0].depends_on bad", "requires_intervention")
        return {"ok": True}
    monkeypatch.setattr(worker, "_revise", fake)
    monkeypatch.setattr(worker, "log", lambda *a, **k: None)
    assert worker.revise(None, None, None, "", None, "build failed", "", 2) == {"ok": True}
    assert "REFUSED by the execution controller" in calls[2] and "siblings[0].depends_on" in calls[2] and calls[0] == "build failed"
    calls.clear()
    monkeypatch.setattr(worker, "_revise", lambda *a, **k: (_ for _ in ()).throw(worker.Stop("other", "failed")))
    try:
        worker.revise(None, None, None, "", None, "", "", 1)
        assert False
    except worker.Stop as s:
        assert str(s) == "other"


def test_scout_findings_reach_the_planner():
    ctx = {"tree": ["a"], "files": [], "scout": "decision-engine listens 3005; needs schema dme first"}
    _, user = modelprep.build_messages(ctx, None, "", "", None, None, None, None, True)
    assert "decision-engine listens 3005" in user and "found by reading the repositories" in user
