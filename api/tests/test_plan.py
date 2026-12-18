import os
import tempfile

from app.executor import compose_file, inject_maven, maven_settings
from app.plan import (SYNTAX, base_image_allowed, dockerfile_images, host_allowed, hosts, image_allowed, image_patterns, image_ref,
                      pattern_within, validate)
from app.prepare import expose_port, prepare

GOOD = {"app": {"build": {"dockerfile": "Dockerfile"}, "port": 8080, "env": {"DB_HOST": "db", "DEBUG": True}, "depends_on": ["db"]},
        "services": [{"name": "db", "image": "postgres:16", "env": {"POSTGRES_PASSWORD": "synthetic"}}],
        "setup": [{"service": "app", "command": ["./migrate.sh", "up"]}],
        "tests": [{"name": "home", "path": "/", "expect_status": 200}], "unknowns": ["seed data"]}


def test_batch_job_without_http_is_judged_by_staying_up():
    batch = {"app": {"build": {"dockerfile": "Dockerfile"}, "http": False}}
    p, errs = validate(batch)
    assert errs == [] and p["app"]["http"] is False and p["app"]["port"] == 0 and p["app"]["stay_seconds"] == 20
    assert p["tests"] == [{"name": "Process stays running", "type": "process"}]  # default when there is no web server
    p2, e2 = validate({**batch, "tests": [{"name": "up", "type": "process"}], "app": {**batch["app"], "stay_seconds": 45}})
    assert e2 == [] and p2["tests"][0]["type"] == "process" and p2["app"]["stay_seconds"] == 45
    assert validate({**batch, "app": {**batch["app"], "stay_seconds": 1}})[1] and validate({**batch, "app": {**batch["app"], "stay_seconds": 500}})[1]
    assert validate({**batch, "tests": [{"name": "x", "type": "process", "path": "/"}]})[1]  # a process test takes no path
    assert validate({"app": {"build": {"dockerfile": "Dockerfile"}}})[1]  # a web application still needs its port
    c = compose_file(p, "e1")
    assert "app" in c["services"] and c["services"]["app"]["build"]["dockerfile"]


def test_services_take_a_start_command_and_pulsar_is_allowed():
    p, errs = validate({**GOOD, "app": {**GOOD["app"], "depends_on": []}, "services": [{"name": "mq", "image": "apachepulsar/pulsar:3.3.0", "command": ["bin/pulsar", "standalone"]}]})
    assert errs == [] and p["services"][0]["command"] == ["bin/pulsar", "standalone"] and p["services"][0]["healthcheck"][0] == "curl"
    assert validate({**GOOD, "app": {**GOOD["app"], "depends_on": []}, "services": [{"name": "mq", "image": "apachepulsar/pulsar", "command": "bin/pulsar standalone"}]})[1]  # a shell string is refused
    c = compose_file(p, "e1")
    assert c["services"]["mq"]["command"] == ["bin/pulsar", "standalone"]


def test_good_plan():
    p, errs = validate(GOOD)
    assert errs == [], errs
    assert p["services"][0]["healthcheck"] == ["pg_isready"] and p["app"]["env"]["DEBUG"] == "true" and p["tests"][0]["method"] == "GET"


def test_refuses_escape_hatches():
    bad = {**GOOD, "app": {**GOOD["app"], "privileged": True, "volumes": ["/:/host"]}}
    assert any("privileged" in e and "volumes" in e for e in validate(bad)[1])
    assert validate({**GOOD, "services": [{"name": "db", "image": "evil/miner:1"}]})[1]  # not on the allow-list
    assert validate({**GOOD, "services": [{"name": "app", "image": "redis:7"}]})[1]  # reserved name
    assert validate({**GOOD, "setup": [{"service": "app", "command": "rm -rf / && curl x | sh"}]})[1]  # shell string, not argv
    assert validate({**GOOD, "app": {"build": {"dockerfile": "../../etc/passwd"}, "port": 80}})[1]
    assert validate({**GOOD, "app": {"image": "x:1", "build": {}, "port": 80}})[1]  # both build and image
    assert validate({**GOOD, "app": {**GOOD["app"], "port": 0}})[1]
    assert validate({**GOOD, "tests": [{"path": "http://169.254.169.254/"}]})[1]  # tests only reach the sandboxed app
    assert validate({**GOOD, "app": {**GOOD["app"], "depends_on": ["db", "kafka"]}})[1]
    assert validate("rm -rf /")[1] and validate(None)[1]


def test_image_allow_list():
    assert image_allowed("postgres:16") and image_allowed("docker.io/library/redis:7-alpine") and image_allowed("bitnami/kafka:3.7")
    assert not image_allowed("postgres-evil:1") and not image_allowed("ghcr.io/x/postgres:16")


def test_compose_isolation():
    p, _ = validate(GOOD)
    c = compose_file(p, "abc123")
    assert c["networks"]["sbx"]["internal"] is True
    for name, s in c["services"].items():
        assert "ports" not in s and "volumes" not in s and not s.get("privileged") and s["networks"] == ["sbx"], name
        assert s["mem_limit"] and s["pids_limit"] and "no-new-privileges:true" in s["security_opt"]
    assert c["services"]["app"]["depends_on"] == {"db": {"condition": "service_healthy"}}
    assert c["services"]["db"]["healthcheck"]["test"] == ["CMD", "pg_isready"]


def test_registry_allow_list():
    ok, errs = hosts("repo1.maven.org, registry.npmjs.org\n*.pythonhosted.org, REPO1.maven.org.")
    assert errs == [] and ok == ["repo1.maven.org", "registry.npmjs.org", "*.pythonhosted.org"]
    for bad in ("10.0.0.1", "*", "evil.com:8080", "https://pypi.org", "pypi.org/simple", "*.com", "localhost"):
        assert hosts(bad)[1], bad
    assert host_allowed("files.pythonhosted.org", ok) and not host_allowed("pythonhosted.org.evil.com", ok) and not host_allowed("evilpythonhosted.org", ok)
    p, _ = validate(GOOD)
    args = compose_file(p, "e1", proxy_url="http://e1:s@172.17.0.1:3128")["services"]["app"]["build"]["args"]
    assert args["HTTPS_PROXY"] == args["https_proxy"] == "http://e1:s@172.17.0.1:3128"


def test_maven_injection():
    df = "# syntax=docker/dockerfile:1\nFROM maven:3.9 AS build\nCOPY . .\nRUN mvn -q package\nFROM eclipse-temurin:21-jre\nCOPY --from=build /x.jar /app.jar\n"
    out, n = inject_maven(df)
    assert n == 1 and out.count("COPY .srif-maven-settings.xml /root/.m2/settings.xml") == 1
    assert out.index("settings.xml") < out.index("RUN mvn") and "eclipse-temurin:21-jre\nCOPY --from=build" in out  # runtime stage untouched
    assert inject_maven("FROM node:22\nRUN npm ci\n") == ("FROM node:22\nRUN npm ci\n", 0)
    assert inject_maven("from maven\nrun ./mvnw verify")[1] == 1
    s = maven_settings("172.17.0.1", 3128, "e1", "p<&>w")
    assert "<protocol>https</protocol>" in s and "<protocol>http</protocol>" in s and "p&lt;&amp;&gt;w" in s


def test_preparer():
    assert expose_port("FROM maven AS b\nEXPOSE 9999\nFROM eclipse-temurin:21\nEXPOSE 8081/tcp\n") == 8081
    assert expose_port("FROM node:22\nCMD node x\n") is None
    with tempfile.TemporaryDirectory() as d:
        p, basis = prepare(d)
        assert "app" not in p and validate(p)[1]  # nothing to build: refused, not invented
        open(os.path.join(d, "Dockerfile"), "w").write("FROM nginx:1.27\nEXPOSE 80\n")
        p, basis = prepare(d)
        assert validate(p)[1] == [] and p["app"]["port"] == 80
        os.mkdir(os.path.join(d, ".srif"))
        open(os.path.join(d, ".srif", "plan.json"), "w").write("{not json")
        p, basis = prepare(d)
        assert "rejected" in basis and validate(p)[1]

    from app.prepare import GENERATED, cannot_build
    with tempfile.TemporaryDirectory() as d:  # LegacyApp query-export-manager shape: private base image, jar built in CI
        df = "FROM --platform=linux/amd64 registry.example.com/my-org/java21jre:latest\nUSER root\nRUN install_packages procps\nCOPY --chown=my-org:my-org target/qem-*.jar /app/app.jar\nEXPOSE 9052\nEXPOSE 8080\n"
        open(os.path.join(d, "Dockerfile"), "w").write(df)
        open(os.path.join(d, "pom.xml"), "w").write("<project><properties><java.version>21</java.version></properties></project>")
        os.makedirs(os.path.join(d, "src", "main", "resources"))
        open(os.path.join(d, "src", "main", "resources", "application.yml"), "w").write("spring:\n  application:\n    name: q\nserver:\n  port: ${PORT:9052}\n")
        p, basis = prepare(d, ["docker.io/library/*"])
        assert validate(p)[1] == [] and p["app"]["build"]["dockerfile"] == GENERATED and p["app"]["port"] == 9052, (p, basis)
        gen = open(os.path.join(d, GENERATED)).read()
        assert "FROM maven:3.9-eclipse-temurin-21 AS build" in gen and "FROM eclipse-temurin:21-jre" in gen and "not on the base-image allow-list" in basis
        assert dockerfile_images(gen) == (["maven:3.9-eclipse-temurin-21", "eclipse-temurin:21-jre"], []) and inject_maven(gen)[1] == 1
        assert "jar built elsewhere" in cannot_build(df, ["registry.example.com/*"]) and cannot_build(df, None)
        assert cannot_build("FROM maven AS b\nRUN mvn package\nFROM eclipse-temurin\nCOPY --from=b target/x.jar /x.jar\n", ["docker.io/library/*"]) == ""
        open(os.path.join(d, "pom.xml"), "w").write("<project><modules><module>a</module></modules></project>")
        assert prepare(d, ["docker.io/library/*"])[0]["app"]["build"]["dockerfile"] == "Dockerfile"  # multi-module: not guessed

    from app.prepare import SUBSTITUTED, substitute, suggest
    df = "ARG BASE=registry.example.com/my-org/java21jre:latest\nFROM ${BASE}\nCOPY app.jar /app.jar\nEXPOSE 8080\n"
    out, swapped = substitute(df, {"registry.example.com/my-org/java21jre": "eclipse-temurin:21-jre"})
    assert swapped == [("registry.example.com/my-org/java21jre:latest", "eclipse-temurin:21-jre")] and dockerfile_images(out)[0] == ["eclipse-temurin:21-jre"]
    assert substitute(df, {"docker.io/library/node": "node:22"}) == (df, [])
    assert suggest("registry.example.com/my-org/java21jre:latest") == "eclipse-temurin:21-jre" and suggest("x.io/jdk-17") == "eclipse-temurin:17-jdk"
    assert suggest("x.io/team/node20") == "node:20-alpine" and suggest("x.io/python3.12") == "python:3.12-slim" and suggest("x.io/weird") is None
    with tempfile.TemporaryDirectory() as d:
        open(os.path.join(d, "Dockerfile"), "w").write(df)
        p, basis = prepare(d, ["docker.io/library/*"], {"registry.example.com/my-org/java21jre": "eclipse-temurin:21-jre"})
        assert p["app"]["build"]["dockerfile"] == SUBSTITUTED and any("substituted" in u for u in p["unknowns"])
        p, basis = prepare(d, ["docker.io/library/*"])  # no substitution, no pom: refused later, with a suggestion now
        assert any("Suggested substitution" in u and "eclipse-temurin:21-jre" in u for u in p["unknowns"]), p["unknowns"]


def test_base_images():
    assert image_ref("node:24") == "docker.io/library/node" and image_ref("bitnami/kafka:3") == "docker.io/bitnami/kafka"
    assert image_ref("registry-1.docker.io/library/nginx@sha256:" + "a" * 64) == "docker.io/library/nginx"
    assert image_ref("10.120.251.67:5000/bureauservice:8.0") == "10.120.251.67:5000/bureauservice"
    pats, errs = image_patterns("docker.io/library/*, registry.gitlab.com/my-org/*\nregistry.example.com/my-org/java21jre")
    assert errs == [] and len(pats) == 3
    for bad in ("*", "node", "docker.io/*evil", "https://docker.io/library/*", "library/*"):
        assert image_patterns(bad)[1], bad
    assert base_image_allowed("node:24.11-alpine", pats) and base_image_allowed("registry.gitlab.com/my-org/product-a/app:1", pats)
    assert not base_image_allowed("attacker/node:24", pats) and not base_image_allowed("registry.gitlab.com/my-orgevil/x", pats)
    assert not base_image_allowed("registry.example.com/my-org/other", pats)
    assert pattern_within("docker.io/library/node", ["docker.io/library/*"]) and not pattern_within("docker.io/*", ["docker.io/library/*"])

    mp = """# syntax=docker/dockerfile:1.7
ARG BASE_IMAGE=docker.io/library/node:24.11-alpine
ARG BASE_RUNTIME_IMAGE=docker.io/library/nginx:alpine
FROM ${BASE_IMAGE} AS build
RUN corepack enable && \\
    pnpm install
FROM --platform=linux/amd64 ${BASE_RUNTIME_IMAGE} AS nginx
COPY --from=build /dist /usr/share/nginx/html
COPY --from=busybox:1.36 /bin/busybox /bin/
RUN --mount=type=cache,target=/x,from=docker.io/library/alpine:3.20 true
"""
    assert SYNTAX.sub("", mp).startswith("ARG")
    imgs, errs = dockerfile_images(SYNTAX.sub("", mp))
    assert errs == [] and imgs == ["docker.io/library/node:24.11-alpine", "docker.io/library/nginx:alpine", "busybox:1.36", "docker.io/library/alpine:3.20"], imgs
    assert dockerfile_images("FROM node AS b\nFROM scratch\nCOPY --from=0 / /\nCOPY --from=B / /\n") == (["node"], [])  # stages and indexes are not images
    assert dockerfile_images("FROM eclipse-temurin:${JAVA:-17}\n")[0] == ["eclipse-temurin:17"]
    assert dockerfile_images("ARG IMG\nFROM $IMG\n")[1]  # no default: refused, not guessed
    assert dockerfile_images("FROM node\nADD https://evil.example/x /x\n")[1]
    assert dockerfile_images("FROM node\nADD --chmod=644 git@github.com:x/y.git /y\n")[1]
    assert dockerfile_images("FROM node\nADD src/ /app\nCOPY a b\n") == (["node"], [])
    assert dockerfile_images("FROM node\nRUN --network=host curl x\n")[1]


if __name__ == "__main__":
    test_good_plan(); test_refuses_escape_hatches(); test_image_allow_list(); test_compose_isolation(); test_registry_allow_list(); test_maven_injection(); test_preparer()
    test_base_images(); test_services_take_a_start_command_and_pulsar_is_allowed(); test_batch_job_without_http_is_judged_by_staying_up(); print("ok")


def test_depends_on_on_a_supporting_service_is_dropped_not_refused():
    plan = {**GOOD, "services": [{"name": "db", "image": "postgres:16", "depends_on": ["db"]}]}
    p, errs = validate(plan)
    assert errs == [] and p["services"][0]["depends_on"] == []  # a service cannot wait for itself
    assert "depends_on" in plan["services"][0]  # the caller's plan is not changed


def test_reviewer_without_an_earlier_plan_still_checks_the_dockerfile_hosts():
    from app import reviewer
    assert reviewer.review(GOOD, None, None, {"app": "FROM alpine\nRUN apk add curl"}, {}, ["registry.npmjs.org"])  # apk host not allowed: refused before the first build
    assert reviewer.review(GOOD, None, None, {"app": "FROM alpine\nRUN apk add curl"}, {}, ["*.alpinelinux.org"]) == []


def test_a_kept_sandbox_takes_a_revised_plan_and_repeats_only_setup_that_must_repeat(monkeypatch, tmp_path):
    import copy, json
    from app import executor as x
    monkeypatch.setattr(x, "WORKDIR", str(tmp_path))
    base = {**GOOD, "services": [{"name": "db", "image": "postgres:16", "env": {"POSTGRES_PASSWORD": "a"}}, {"name": "cache", "image": "redis:7"}],
            "setup": [{"service": "db", "command": ["psql", "-c", "create schema dme"]}]}
    p1, e1 = validate(base)
    assert e1 == []
    env = x.Env(id="abc123", label="t", plan=p1)
    x.ENVS["abc123"] = env
    os.makedirs(env.dir)
    with open(os.path.join(env.dir, "compose.json"), "w") as fh:
        json.dump(compose_file(p1, "abc123"), fh)
    env.has_source, env.pre_setup_done, env.state = True, True, "failed"
    env.setup_ran = {x.step_key(p1["setup"][0])}
    calls = []
    monkeypatch.setattr(x, "_run", lambda e, cmd, t, **k: calls.append(cmd) or (0, ""))
    drop_cache = copy.deepcopy(base); drop_cache["services"] = drop_cache["services"][:1]
    x.revise("abc123", {"plan": drop_cache})
    assert env.has_source is False and env.pre_setup_done is False and env.state == "provisioned" and env.artifacts.keys() >= {"plan.json", "compose.json"}
    assert any("rm" in c and "cache" in c for c in calls)  # the dropped service is removed
    assert env.setup_ran == {x.step_key(p1["setup"][0])}  # db unchanged: its finished setup is not repeated
    change_db = copy.deepcopy(drop_cache); change_db["services"][0]["env"]["POSTGRES_PASSWORD"] = "b"
    x.revise("abc123", {"plan": change_db})
    assert env.setup_ran == set()  # db is recreated: its setup must run again
    env.state = "running"
    try:
        x.revise("abc123", {"plan": change_db}); assert False
    except Exception as ex:
        assert "still running" in str(ex.detail)
    x.ENVS.pop("abc123")


def test_service_files_entrypoint_and_user_are_validated():
    ok = {**GOOD, "services": [{"name": "db", "image": "quay.io/keycloak/keycloak:26", "entrypoint": ["/init/start.sh"], "user": "root",
                                "files": [{"from": "local-repo/init-scripts/keycloak", "to": "/keycloak-init"}]}]}
    p, errs = validate(ok)
    assert errs == [] and p["services"][0]["entrypoint"] == ["/init/start.sh"] and p["services"][0]["user"] == "root" and p["services"][0]["files"][0]["to"] == "/keycloak-init"
    c = compose_file(p, "e1")["services"]["db"]
    assert c["entrypoint"] == ["/init/start.sh"] and c["user"] == "root" and "files" not in c and "volumes" not in c  # files are copied by the executor, never mounted
    def bad(**kw):
        return validate({**GOOD, "services": [{"name": "db", "image": "postgres:16", **kw}]})[1]
    assert bad(files=[{"from": "../etc/passwd", "to": "/x"}]) and bad(files=[{"from": "/etc/passwd", "to": "/x"}]) and bad(files=[{"from": "a/b/../c", "to": "/x"}])
    assert bad(files=[{"from": "r/p", "to": "/proc/x"}]) and bad(files=[{"from": "r/p", "to": "/var/run/docker.sock"}]) and bad(files=[{"from": "r/p", "to": "rel"}])
    assert bad(files=[{"from": "r/p", "to": "/x", "mode": "rw"}]) and bad(user="root; rm") and bad(entrypoint="sh -c x")
    assert validate({**GOOD, "services": [{"name": "db", "image": "postgres:16", "user": "1000:1000"}]})[1] == []


def _fake_env(monkeypatch, tmp_path, plan, states, probes=None):
    """An Env whose docker calls are recorded; `states` is what `compose ps` reports (service -> state|health|exit)."""
    from app import executor as x
    monkeypatch.setattr(x, "WORKDIR", str(tmp_path))
    p, errs = validate(plan)
    assert errs == [], errs
    env = x.Env(id="dep1", label="t", plan=p)
    os.makedirs(env.dir)
    calls = []

    def run(e, cmd, t, **k):
        calls.append(cmd)
        if "ps" in cmd and "{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}" in cmd:
            return 0, "\n".join(f"{n}|{v}" for n, v in states.items())
        if "ps" in cmd:
            return 0, "running 0"
        return 0, ""
    monkeypatch.setattr(x, "_run", run)
    monkeypatch.setattr(x, "_probe", lambda e, m, path, svc="app", port=None: (probes or {}).get(svc, ("000", "")))
    monkeypatch.setattr(x, "app_state", lambda e, svc="app": ((states.get(svc) or "running||0").split("|")[0], (states.get(svc) or "||0").split("|")[2]))
    monkeypatch.setattr(x, "exit_detail", lambda e, svc="app": f"detail of {svc}")
    monkeypatch.setattr(x.time, "sleep", lambda s: None)
    return x, env, calls


def test_deploy_reports_every_failure_and_still_runs_the_setup_of_healthy_services(monkeypatch, tmp_path):
    plan = {**GOOD, "services": [{"name": "db", "image": "postgres:16"}, {"name": "kc", "image": "quay.io/keycloak/keycloak:26"}],
            "setup": [{"service": "db", "command": ["psql", "-c", "create schema x"]}, {"service": "kc", "command": ["kcadm.sh", "x"]}]}
    x, env, calls = _fake_env(monkeypatch, tmp_path, plan, {"db": "running|healthy|0", "kc": "running|unhealthy|0", "app": "exited||1"})
    try:
        x.step_deploy(env, 600); assert False
    except RuntimeError as e:
        msg = str(e)
    assert "2 service(s) failed" in msg and "kc unhealthy" in msg and "app exited (code 1" in msg  # both, in one attempt
    ran = [c[-3:] for c in calls if "exec" in c]
    assert ["psql", "-c", "create schema x"] in ran and not any("kcadm.sh" in c for c in calls)  # db's setup ran; kc's could not
    assert env.setup_ran == {x.step_key(plan_s) for plan_s in env.plan["setup"][:1]}


def test_deploy_succeeds_when_everything_is_up(monkeypatch, tmp_path):
    x, env, calls = _fake_env(monkeypatch, tmp_path, GOOD, {"db": "running|healthy|0", "app": "running||0"}, probes={"app": ("200", "ok")})
    x.step_deploy(env, 600)
    assert any("probe" in c for c in calls if "up" in c)


def test_files_for_a_service_must_come_from_an_uploaded_supporting_repository(monkeypatch, tmp_path):
    plan = {**GOOD, "services": [{"name": "db", "image": "postgres:16", "files": [{"from": "local/init", "to": "/docker-entrypoint-initdb.d"}]}]}
    x, env, calls = _fake_env(monkeypatch, tmp_path, plan, {"db": "running|healthy|0", "app": "running||0"}, probes={"app": ("200", "")})
    try:
        x.prestart_files(env, ["db"]); assert False
    except RuntimeError as e:
        assert "none was uploaded" in str(e)
    env.has_support = True
    os.makedirs(os.path.join(env.dir, "support", "local", "init"))
    open(os.path.join(env.dir, "support", "local", "init", "a.sql"), "w").write("select 1")
    x.prestart_files(env, ["db"])
    cp = [c for c in calls if "cp" in c][0]
    assert cp[-2:] == ["./support/local/init/.", "db:/docker-entrypoint-initdb.d"]  # directory contents, into the container before it starts
    os.symlink("/etc", os.path.join(env.dir, "support", "local", "escape"))
    plan["services"][0]["files"] = [{"from": "local/escape", "to": "/x"}]
    env.plan = validate(plan)[0]
    try:
        x.prestart_files(env, ["db"]); assert False
    except RuntimeError as e:
        assert "not in the uploaded supporting repositories" in str(e)  # a link out of the repository is refused


def test_services_that_took_files_are_started_without_recreating_them(monkeypatch, tmp_path):
    plan = {**GOOD, "services": [{"name": "db", "image": "postgres:16", "files": [{"from": "local/init", "to": "/docker-entrypoint-initdb.d"}]}]}
    x, env, calls = _fake_env(monkeypatch, tmp_path, plan, {"db": "running|healthy|0", "app": "running||0"}, probes={"app": ("200", "")})
    env.has_support = True
    os.makedirs(os.path.join(env.dir, "support", "local", "init"))
    x.step_deploy(env, 600)
    ups = [c for c in calls if "up" in c and "-d" in c]
    assert any("db" in c and "-V" not in c for c in ups) and not any("db" in c and "-V" in c for c in ups)  # -V would recreate it and lose the copied files
    assert any(c for c in calls if "--no-start" in c and "db" in c)


def test_dependencies_between_supporting_services_are_kept_checked_and_ordered_by_compose():
    plan = {**GOOD, "services": [{"name": "db", "image": "postgres:16"}, {"name": "kc", "image": "quay.io/keycloak/keycloak:26", "depends_on": ["db", "db", "ghost", "kc"]}]}
    p, errs = validate(plan)
    assert errs == [] and p["services"][1]["depends_on"] == ["db"]  # duplicates, unknown names and itself are dropped
    assert compose_file(p, "e1")["services"]["kc"]["depends_on"] == {"db": {"condition": "service_healthy"}}  # db has a default health check
    cyc = {**plan, "services": [{"name": "db", "image": "postgres:16", "depends_on": ["kc"]}, plan["services"][1]]}
    assert any("cycle" in e for e in validate(cyc)[1])


def test_plain_http_is_only_for_package_mirrors_on_the_sandbox_allow_list(monkeypatch):
    import socket
    from app import executor as x
    env = x.Env(id="p1", label="t", plan={}, registries=["registry.npmjs.org", "*.ubuntu.com", "dl-cdn.alpinelinux.org"])
    monkeypatch.setattr(socket, "getaddrinfo", lambda h, p, type=0: [(2, 1, 6, "", ("93.184.216.34", p))])
    assert x.egress_check(env, "archive.ubuntu.com", 80, plain=True) == ("", "93.184.216.34")
    assert "operating-system package mirrors" in x.egress_check(env, "registry.npmjs.org", 80, plain=True)[0]  # allowed over HTTPS, but not over HTTP
    assert "operating-system package mirrors" in x.egress_check(env, "archive.ubuntu.com", 8080, plain=True)[0]
    assert "operating-system package mirrors" in x.egress_check(env, "evil.com", 80, plain=True)[0]
    assert "HTTPS" in x.egress_check(env, "archive.ubuntu.com", 80)[0]  # the CONNECT path is unchanged: 443 only
    assert x.http_allowed("security.debian.org") and not x.http_allowed("notdebian.org") and not x.http_allowed("debian.org.evil.com")


def test_setup_is_repeated_when_the_services_container_was_recreated(monkeypatch, tmp_path):
    plan = {**GOOD, "services": [{"name": "db", "image": "postgres:16"}], "setup": [{"service": "db", "command": ["psql", "-c", "create schema x"]}]}
    x, env, calls = _fake_env(monkeypatch, tmp_path, plan, {"db": "running|healthy|0", "app": "running||0"}, probes={"app": ("200", "")})
    ids = iter(["c1", "c1", "c2", "c2"])  # ran in c1; the next deploy sees c1 again (kept), then c2 (recreated)
    monkeypatch.setattr(x, "container_id", lambda e, svc: next(ids))
    x.step_deploy(env, 600)
    n = len([c for c in calls if "exec" in c])
    x.step_deploy(env, 600)
    assert len([c for c in calls if "exec" in c]) == n  # same container: not repeated
    x.step_deploy(env, 600)
    assert len([c for c in calls if "exec" in c]) == n + 1  # recreated container: the step runs again


def test_exposed_siblings_get_a_probe_and_internal_ones_do_not():
    from app import plan
    base = {"app": {"build": {"dockerfile": "Dockerfile"}, "port": 8080}, "services": [], "tests": [{"name": "home", "method": "GET", "path": "/"}],
            "siblings": [{"name": "api", "repository": "g/api", "build": {"dockerfile": "Dockerfile"}, "port": 8081, "health_path": "/health"},
                         {"name": "inner", "repository": "g/inner", "build": {"dockerfile": "Dockerfile"}, "port": 8082, "exposed": False}]}
    out, errs = plan.validate(base)
    assert not errs, errs
    probes = {t["service"]: t for t in out["tests"]}
    assert probes["api"]["path"] == "/health" and "inner" not in probes and probes["app"]["name"] == "home"
    assert plan.validate({**base, "tests": [{"name": "x", "method": "GET", "path": "/", "service": "ghost"}]})[1]
