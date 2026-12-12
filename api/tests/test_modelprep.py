import json
import os
import tempfile

from app.modelprep import build_messages, gather, parse_plan, redact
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


if __name__ == "__main__":
    test_redaction_keeps_placeholders_and_hides_values(); test_gather_sends_only_key_files_and_withholds_secrets(); test_messages_carry_failure_and_previous_plan_but_not_secrets()
    test_parse_plan_and_controller_still_decides(); test_only_start_and_build_failures_are_retried(); print("ok")
