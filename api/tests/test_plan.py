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
    test_base_images(); print("ok")
