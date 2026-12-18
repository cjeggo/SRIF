"""SRIF executor: runs on the separate execution VM, never on the SRIF VM (MVP Phase 2, spec 3.1, 5.4, 5.5).

It is the only component with the Docker socket. Its HTTP contract is the compute provider interface:
  POST   /environments                 {"plan", "label", "registries", "base_images"} -> {"id"}   provision (plan validated here, authoritatively)
  PUT    /environments/{id}/source     raw .tar.gz body                            upload the repository
  POST   /environments/{id}/steps/{s}  s = build | deploy | setup | test | collect  start a step (runs in the background)
  GET    /environments/{id}                                                         status, current step, log tail, test results
  GET    /environments/{id}/artifacts                                               evidence: plan, compose file, logs, results
  DELETE /environments/{id}                                                         destroy (containers, network, built image, files)
A different provider (another VM type, a cloud service) implements the same contract; SRIF does not change.

Each environment is one Docker Compose project on an internal network with no outbound route. Resource limits, timeouts and
the image allow-list are policy from this process's environment, never from the plan. Environments are destroyed on request,
after EXEC_TTL_MINUTES, and all of them when the executor starts (its state is in memory by design).
"""
import base64
import hmac
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import socketserver
import subprocess
import tarfile
import threading
import time
import uuid
from dataclasses import dataclass, field

from fastapi import Depends, FastAPI, Header, HTTPException, Request

from . import pentest
from . import plan as planlib


def _env(k: str, d: str) -> str:
    return os.environ.get(k) or d


POLICY = {
    "cpus": float(_env("EXEC_CPUS", "2")), "memory": _env("EXEC_MEMORY", "2g"), "pids": int(_env("EXEC_PIDS", "512")),
    # Builds reach package registries only through the egress proxy below. The proxy is advisory on its own: the execution VM's
    # firewall (DOCKER-USER chain, see the VM Runbook) is what stops a build going round it.
    "build_network": _env("EXEC_BUILD_NETWORK", "default"),
    "proxy_host": _env("EXEC_PROXY_HOST", "172.17.0.1"), "proxy_port": int(_env("EXEC_PROXY_PORT", "3128")),
    "registry_ceiling": planlib.hosts(os.environ.get("EXEC_REGISTRY_CEILING", ""))[0],  # empty = no ceiling beyond SRIF's allow-list
    "base_image_ceiling": planlib.image_patterns(os.environ.get("EXEC_BASE_IMAGE_CEILING", ""))[0],  # same, for base images
    "probe_image": _env("EXEC_PROBE_IMAGE", "curlimages/curl:8.11.1"),
    "allowed_images": tuple(i.strip() for i in os.environ["EXEC_ALLOWED_IMAGES"].split(",")) if os.environ.get("EXEC_ALLOWED_IMAGES") else planlib.DEFAULT_ALLOWED_IMAGES,
    "max_envs": int(_env("EXEC_MAX_ENVS", "2")), "max_source_mb": int(_env("EXEC_MAX_SOURCE_MB", "500")), "ttl_minutes": int(_env("EXEC_TTL_MINUTES", "120")),
    "minutes": {"pull": int(_env("EXEC_PULL_MINUTES", "10")), "build": int(_env("EXEC_BUILD_MINUTES", "20")), "deploy": int(_env("EXEC_DEPLOY_MINUTES", "10")),
                "setup": int(_env("EXEC_STEP_MINUTES", "10")), "test": int(_env("EXEC_STEP_MINUTES", "10")), "collect": 2},
    # Strix (DSARI targeted exploitability, v1: source-only, no live deployment). Its own sandbox image is pulled through the
    # same base-image allow-list as everything else (Decision 30): it must be listed (e.g. ghcr.io/usestrix/*) before a run
    # can start. Pinned, never "latest". Strix's own container gets normal outbound network for its LLM calls: this is a
    # new, narrower exception to "a build reaches only the proxy" (Strix is not a build) and needs its own firewall decision
    # on the execution VM (see the VM Runbook); undecided as of 2026-12-13.
    "strix_image": _env("EXEC_STRIX_IMAGE", "ghcr.io/usestrix/strix-sandbox:1.4.2"),
    "strix_max_runs": int(_env("EXEC_STRIX_MAX_RUNS", "1")),
}
WORKDIR = _env("EXEC_WORKDIR", "/work")
# Strix runs as a sibling container started over the Docker socket, so its bind mounts are resolved by the HOST's Docker: this directory
# must be the same path on the host and inside the executor (compose mounts it at its own path). /work is inside the executor only.
STRIX_WORKDIR = _env("EXEC_STRIX_WORKDIR", os.path.join(WORKDIR, "strix"))
STEPS = ("build", "deploy", "setup", "test", "collect")
LOG_KEEP = 200_000


@dataclass
class Env:
    id: str
    label: str
    plan: dict
    created: float = field(default_factory=time.time)
    step: str = ""
    state: str = "provisioned"  # provisioned | running | ok | failed
    error: str = ""
    log: str = ""
    results: list = field(default_factory=list)
    artifacts: dict = field(default_factory=dict)
    destroyed: bool = False
    has_source: bool = False
    sibling_sources: set = field(default_factory=set)  # names of sibling services whose source has been uploaded
    has_support: bool = False  # supporting files (database scripts etc.) uploaded: copied read-only into each service that has a setup step
    pre_setup_done: bool = False  # setup steps aimed at supporting services already ran during deploy (before the siblings and app started)
    setup_ids: dict = field(default_factory=dict)  # step key -> id of the container the step ran in: a recreated container (compose does that when something it waits for changed) lost what the step did
    setup_ran: set = field(default_factory=set)  # setup steps (service + command) of a supporting service that succeeded; a kept sandbox does not repeat them while that service is unchanged
    product: str = ""  # whose build cache this sandbox may share: the same product only
    registries: list = field(default_factory=list)  # hosts the build may reach through the proxy
    proxy_secret: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    egress: dict = field(default_factory=dict)  # host -> {"allowed": n, "denied": n}, kept as evidence
    base_images: list = field(default_factory=list)  # allow-list for images the daemon pulls (FROM, COPY --from, app image)
    pulled: list = field(default_factory=list)  # images pulled for this sandbox, removed when it is destroyed
    credentials: list = field(default_factory=list)  # registry logins for this sandbox, in memory only: never in artifacts, logs or the image
    used: list = field(default_factory=list)  # which credential was used for what (names only), kept as evidence

    @property
    def dir(self) -> str:
        return os.path.join(WORKDIR, self.id)

    @property
    def project(self) -> str:
        return f"srif-{self.id}"

    def say(self, line: str):
        for c in self.credentials:  # a tool that echoes a credential must not leave it in the log
            line = line.replace(c["token"], "***")
        self.log = (self.log + f"[{time.strftime('%H:%M:%S')}] {line}\n")[-LOG_KEEP:]


ENVS: dict[str, Env] = {}
LOCK = threading.Lock()


@dataclass
class StrixRun:
    """One targeted exploitability test: Strix examining a source checkout. Separate from Env (the compose sandboxes):
    Strix manages its own Docker container, so there is no compose project or plan here."""
    id: str
    label: str
    llm_env: dict  # STRIX_LLM, LLM_API_KEY, LLM_API_BASE, LLM_EXTRA_BODY (from gateway.strix_env)
    scan_mode: str
    max_budget: float
    timeout_minutes: int = 20
    created: float = field(default_factory=time.time)
    state: str = "created"  # created | running | ok | failed
    error: str = ""
    log: str = ""
    has_source: bool = False
    exit_code: int | None = None
    report: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)  # Strix's written reports (vulnerabilities/*.md, *.csv, penetration_test_report.md), capped
    instruction: str = ""
    destroyed: bool = False
    registries: list = field(default_factory=list)  # hosts this run may reach through the proxy (its configured LLM provider, nothing else)
    env_id: str = ""  # DSARI: the running sandbox this run attacks (Strix's own attack sandbox joins that internal network only)
    target_url: str = ""  # DSARI: http://app:<port>, on that network
    blackbox: bool = False  # Full application test: Strix gets only the URLs in target_urls, no source
    target_urls: list = field(default_factory=list)  # http://<service>:<port> of everything that listens in the sandbox; a live pentest: https://<host>
    live_addrs: list = field(default_factory=list)  # the target's checked IPv4 addresses: the only place its attack container's firewall rule allows
    fw_ips: list = field(default_factory=list)  # attack-container addresses that currently have a rule for this run
    live_host: str = ""  # live pentest of an internet-reachable system: the one target host (also on this run's allow-list), no sandbox
    max_conns: int = 0  # live pentest: most tunnels the proxy opens to the target for this run; 0 = no cap
    proxy_secret: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    egress: dict = field(default_factory=dict)

    @property
    def dir(self) -> str:
        return os.path.join(STRIX_WORKDIR, self.id)

    def say(self, line: str):
        for v in self.llm_env.values():
            if isinstance(v, str) and len(v) > 12:
                line = line.replace(v, "***")
        self.log = (self.log + f"[{time.strftime('%H:%M:%S')}] {line}\n")[-LOG_KEEP:]


STRIX_RUNS: dict[str, StrixRun] = {}


def compose_file(p: dict, env_id: str, policy: dict = POLICY, proxy_url: str = "") -> dict:
    """Docker Compose definition for a validated plan. Pure, so the isolation settings are testable without Docker."""
    labels = {"srif.managed": "true", "srif.env": env_id}
    limits = {"cpus": policy["cpus"], "mem_limit": policy["memory"], "pids_limit": policy["pids"],
              "security_opt": ["no-new-privileges:true"], "labels": labels, "networks": ["sbx"]}
    services = {}
    for s in p["services"]:
        svc = {"image": s["image"], "environment": s["env"], **limits}
        if s.get("command"):
            svc["command"] = s["command"]  # an argument list, validated by the controller
        if s.get("entrypoint"):
            svc["entrypoint"] = s["entrypoint"]
        if s.get("depends_on"):  # between supporting services: the order the team's own compose file states (a database before the service that connects to it)
            svc["depends_on"] = {d: {"condition": "service_healthy" if next((x["healthcheck"] for x in p["services"] if x["name"] == d), []) else "service_started"} for d in s["depends_on"]}
        if s.get("user"):
            svc["user"] = s["user"]
        if s["healthcheck"]:
            svc["healthcheck"] = {"test": ["CMD", *s["healthcheck"]], "interval": "3s", "timeout": "5s", "retries": 60}
        services[s["name"]] = svc
    for sb in p.get("siblings", []):  # other repositories of the application, built from their own uploaded source
        sv = {"environment": sb["env"], **limits, "build": {"context": f"./siblings/{sb['name']}", "dockerfile": BUILD_DOCKERFILE, "network": policy["build_network"], "labels": labels},
              "depends_on": {d: {"condition": "service_healthy" if services[d].get("healthcheck") else "service_started"} for d in sb["depends_on"]}}
        if proxy_url:
            sv["build"]["args"] = {k: proxy_url for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
        services[sb["name"]] = sv
    a = p["app"]
    app = {"environment": a["env"], **limits,
           "depends_on": {d: {"condition": "service_healthy" if services[d].get("healthcheck") else "service_started"} for d in a["depends_on"]}}
    if "build" in a:
        # build cache: reused between builds of the same product only (see cache_scope); layers are keyed by content, so a changed file, Dockerfile line or base image digest rebuilds from that step
        app["build"] = {"context": "./src", "dockerfile": BUILD_DOCKERFILE, "network": policy["build_network"], "labels": labels}
        if proxy_url:  # Docker's predefined proxy build args: visible to RUN steps, never stored in the image history
            app["build"]["args"] = {k: proxy_url for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
    else:
        app["image"] = a["image"]
    services["app"] = app
    services["probe"] = {"image": policy["probe_image"], "entrypoint": ["sleep", "86400"], **limits}
    # internal: no route out of the sandbox network, and no ports are published on the host
    return {"name": f"srif-{env_id}", "services": services, "networks": {"sbx": {"internal": True, "labels": labels}}}


def _run(env: Env, cmd: list[str], timeout: int, keep: bool = True, stoppable: bool = True, extra_env: dict | None = None) -> tuple[int, str]:
    """Run a docker command, enforcing the time limit and (if stoppable) an environment destroy in progress."""
    p = subprocess.Popen(cmd, cwd=env.dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                         env={**os.environ, **extra_env} if extra_env else None)
    out: list[str] = []
    reader = threading.Thread(target=lambda: out.extend(p.stdout), daemon=True)
    reader.start()
    end = time.time() + timeout
    while p.poll() is None:
        if (stoppable and env.destroyed) or time.time() > end:
            p.kill()
            p.wait()
            reader.join(5)
            raise RuntimeError("stopped: environment destroyed" if env.destroyed else f"stopped: exceeded {timeout // 60} minute limit")
        time.sleep(0.5)
    reader.join(5)
    text = "".join(out)
    if keep and text.strip():
        env.say(text.strip()[-20_000:])
    return p.returncode, text


def _dc(env: Env, *args: str) -> list[str]:
    return ["docker", "compose", "-p", env.project, "-f", "compose.json", *args]


def _probe(env: Env, method: str, path: str, service: str = "app", port: int | None = None) -> tuple[str, str]:
    url = f"http://{service}:{port or env.plan['app']['port']}{path}"
    rc, out = _run(env, _dc(env, "exec", "-T", "probe", "curl", "-s", "-X", method, "--max-time", "15", "-w", "\n__SRIF_STATUS__%{http_code}", url), 30, keep=False)
    body, _, status = out.rpartition("\n__SRIF_STATUS__")
    return (status.strip() if status.strip().isdigit() else "000"), body[-2000:]


BUILD_DOCKERFILE = ".srif.Dockerfile"  # the repository's Dockerfile, plus SRIF's build settings where needed
MAVEN_SETTINGS = ".srif-maven-settings.xml"


def maven_settings(host: str, port: int, user: str, secret: str, mirror: tuple[str, str] | None = None, servers: list[tuple[str, str, str]] | None = None, props: dict | None = None) -> str:
    """Maven ignores HTTPS_PROXY, so builds get the egress proxy through settings.xml (one entry per repository scheme).
    mirror = (URL, token) of the GitLab Maven virtual registry: Maven Central is then fetched through GitLab's cache, with the token sent as a Deploy-Token header."""
    from xml.sax.saxutils import escape
    proxies = "".join(f"<proxy><id>srif-{p}</id><active>true</active><protocol>{p}</protocol><host>{escape(host)}</host><port>{port}</port>"
                      f"<username>{escape(user)}</username><password>{escape(secret)}</password></proxy>" for p in ("https", "http"))
    extra = ""
    login = "".join(f"<server><id>{escape(i)}</id><username>{escape(u)}</username><password>{escape(t)}</password></server>" for i, u, t in servers or [])
    if mirror:  # mirrorOf central: repositories the project declares itself (e.g. its GitLab package registry) are untouched
        extra = (f"<mirrors><mirror><id>srif-central</id><mirrorOf>central</mirrorOf><url>{escape(mirror[0])}</url></mirror></mirrors>"
                 f"<servers><server><id>srif-central</id><configuration><httpHeaders><property><name>Deploy-Token</name><value>{escape(mirror[1])}</value></property></httpHeaders></configuration></server>{login}</servers>")
    elif login:
        extra = f"<servers>{login}</servers>"
    if props:  # variables a POM expects from GitLab CI (see ci_vars): defined here so ${CI_API_V4_URL} in a repository URL resolves
        extra += ("<profiles><profile><id>srif-ci</id><properties>" + "".join(f"<{k}>{escape(v)}</{k}>" for k, v in props.items())
                  + "</properties></profile></profiles><activeProfiles><activeProfile>srif-ci</activeProfile></activeProfiles>")
    return f'<?xml version="1.0"?>\n<settings>{extra}<proxies>{proxies}</proxies></settings>\n'


def pom_repositories(src: str) -> list[tuple[str, str]]:
    """(id, url) of every <repository>/<pluginRepository> the repository's POMs declare. Maven sends a login only to a <server> whose id matches."""
    found = []
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "target")]
        if root[len(src):].count(os.sep) > 3:
            dirs[:] = []
        for f in files:
            if f == "pom.xml":
                try:
                    with open(os.path.join(root, f), errors="replace") as fh:
                        text = fh.read(400_000)
                except OSError:
                    continue
                for m in re.finditer(r"<(repository|pluginRepository)>(.*?)</\1>", text, re.S):
                    i, u = re.search(r"<id>\s*(.*?)\s*</id>", m.group(2), re.S), re.search(r"<url>\s*(.*?)\s*</url>", m.group(2), re.S)
                    if i and u and (i.group(1), u.group(1)) not in found:
                        found.append((i.group(1), u.group(1)))
    return found


def ci_vars(env: Env) -> dict:
    """GitLab CI variables a POM may put in its repository URL (HostedPage: ${CI_API_V4_URL}/groups/${CI_PROJECT_NAMESPACE_ID}/-/packages/maven), which only exist inside GitLab CI.
    Taken from the first GitLab group packages connection in scope: its API URL and group id."""
    for c in env.credentials:
        m = re.match(r"(https://[^/]+/api/v4)/groups/(\d+)/-/packages/maven", c.get("url", ""))
        if m and c["purpose"] in ("packages", "both"):
            return {"CI_API_V4_URL": m.group(1), "CI_PROJECT_NAMESPACE_ID": m.group(2)}
    return {}


def maven_logins(env: Env, src: str) -> list[tuple[str, str, str]]:
    """Packages connections matching a repository the POMs declare (same URL): [(repository id, username, token)]. Nothing else gets a login."""
    norm = lambda u: u.strip().rstrip("/").lower()
    creds = [c for c in env.credentials if c["purpose"] in ("packages", "both") and MIRROR_MARK not in c.get("url", "")]
    out = []
    vars_ = ci_vars(env)
    for rid, url in pom_repositories(src):
        for k, v in vars_.items():
            url = url.replace("${" + k + "}", v)
        c = next((c for c in creds if norm(c.get("url", "")) == norm(url)), None)
        if c and rid not in [o[0] for o in out]:
            out.append((rid, c.get("username") or "token", c["token"]))
            env.used.append({"credential": c["name"], "host": c["host"], "used_for": f"Maven build stages: login for the repository '{rid}' the project's POM declares"})
            env.say(f"Maven: {c['name']} used as the login for repository '{rid}' ({url}), build stages only.")
    return out


def inject_maven(dockerfile: str) -> tuple[str, int]:
    """Give every build stage that runs Maven SRIF's settings.xml (as root's user settings). COPY works in any image, no shell needed.
    Stages that do not run mvn or mvnw (e.g. the runtime stage) are left alone. Returns (Dockerfile, stages changed)."""
    out, stages = [], re.split(r"(?im)^(?=[ \t]*FROM[ \t])", dockerfile)
    n = 0
    for st in stages:
        if re.match(r"(?i)[ \t]*FROM[ \t]", st) and re.search(r"\bmvnw?\b", st):
            first, nl, rest = st.partition("\n")
            st = f"{first}\nCOPY {MAVEN_SETTINGS} /root/.m2/settings.xml\n{rest}" if nl else f"{first}\nCOPY {MAVEN_SETTINGS} /root/.m2/settings.xml\n"
            n += 1
        out.append(st)
    return "".join(out), n


GRADLE_PROPS = ".srif-gradle.properties"


def gradle_properties(host: str, port: int, user: str, secret: str, gitlab_token: str = "") -> str:
    """Gradle ignores HTTPS_PROXY too: the egress proxy goes in as JVM system properties (HTTPS only, as the proxy is CONNECT only)."""
    return "".join(f"systemProp.{p}.{k}={v}\n" for p in ("https", "http") for k, v in (("proxyHost", host), ("proxyPort", port), ("proxyUser", user), ("proxyPassword", secret))) + \
        "systemProp.http.nonProxyHosts=localhost|127.0.0.1\norg.gradle.daemon=false\n" + (f"gitlabToken={gitlab_token}\n" if gitlab_token else "")


def _in_last_stage(dockerfile: str, tool: str) -> bool:
    last = re.split(r"(?im)^(?=[ \t]*FROM[ \t])", dockerfile)[-1]
    return bool(re.search(rf"(?im)^[ \t]*RUN\b[^\n]*\b{tool}\b", last.partition("\n")[2]))


def gradle_in_last_stage(dockerfile: str) -> bool:
    """True when the stage that becomes the running image also runs Gradle: a credential placed there would be readable by the application."""
    return _in_last_stage(dockerfile, "gradlew?")


def maven_in_last_stage(dockerfile: str) -> bool:
    return _in_last_stage(dockerfile, "mvnw?")


MIRROR_MARK = "/virtual_registries/packages/maven/"


def mirror_credential(env: Env) -> dict | None:
    """The GitLab Maven virtual registry (a connection whose URL contains /virtual_registries/packages/maven/): public libraries are fetched through it, GitLab first."""
    return next((c for c in env.credentials if c["kind"] == "gitlab" and c["purpose"] in ("packages", "both") and MIRROR_MARK in c.get("url", "")), None)


def package_credential(env: Env) -> dict | None:
    """The GitLab package registry login for the project's own internal packages (not the virtual registry)."""
    return next((c for c in env.credentials if c["kind"] == "gitlab" and c["purpose"] in ("packages", "both") and MIRROR_MARK not in c.get("url", "")), None)


GRADLE_INIT = ".srif-gradle-init.gradle"


def gradle_init(url: str, token: str, packages: list[tuple[str, str]] = ()) -> str:
    """Init script: plugins and public libraries are resolved through the GitLab Maven virtual registry first (the plugin portal stays as the fallback for plugin markers
    Maven Central does not carry); any repository the project declares at Maven Central is pointed at the same registry. Other repositories, such as the project's own
    GitLab package registry, are left as the project wrote them."""
    q = lambda v: "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"
    pk = ", ".join(f"[{q(u)}, {q(t)}]" for u, t in packages)
    return f"""// Generated by SRIF for this sandbox. Not part of the repository.
def srifPackages = [{pk}]  // GitLab package registries SRIF holds a token for: [base url, token]
def srifUrl = {q(url)}
def srifToken = {q(token)}
def central = ['repo.maven.apache.org', 'repo1.maven.org', 'repo.maven.org']
def viaGitLab = {{ repo ->
    if (repo instanceof MavenArtifactRepository && repo.url.host in central) {{
        repo.url = uri(srifUrl)
        repo.credentials(HttpHeaderCredentials) {{ name = 'Deploy-Token'; value = srifToken }}
        repo.authentication {{ create('header', HttpHeaderAuthentication) }}
    }} else if (repo instanceof MavenArtifactRepository) {{
        def own = srifPackages.find {{ repo.url.toString().startsWith(it[0].replaceAll('/+$', '')) }}
        if (own) {{
            repo.credentials(HttpHeaderCredentials) {{ name = 'Deploy-Token'; value = own[1] }}
            repo.authentication {{ create('header', HttpHeaderAuthentication) }}
        }}
    }}
}}
beforeSettings {{ settings ->
    settings.pluginManagement.repositories {{
        maven {{
            name = 'srifGitLab'
            url = uri(srifUrl)
            credentials(HttpHeaderCredentials) {{ name = 'Deploy-Token'; value = srifToken }}
            authentication {{ create('header', HttpHeaderAuthentication) }}
        }}
        gradlePluginPortal()
    }}
}}
settingsEvaluated {{ settings -> settings.dependencyResolutionManagement.repositories.all(viaGitLab) }}
allprojects {{
    buildscript.repositories.all(viaGitLab)
    repositories.all(viaGitLab)
}}
"""


def inject_gradle(dockerfile: str, init: bool = False) -> tuple[str, int]:
    """Give every build stage that runs Gradle (the gradle command or the wrapper) SRIF's gradle.properties, in a Gradle home of its own that the stage's user must be able
    to write (root, as in SRIF's generated Dockerfiles). The FROM line does not count: only RUN commands do. Returns (Dockerfile, stages changed)."""
    out, n = [], 0
    for st in re.split(r"(?im)^(?=[ \t]*FROM[ \t])", dockerfile):
        first, nl, rest = st.partition("\n")
        if re.match(r"(?i)[ \t]*FROM[ \t]", first) and re.search(r"(?im)^[ \t]*RUN\b[^\n]*\bgradlew?\b", rest):
            st = f"{first}\nENV GRADLE_USER_HOME=/srif-gradle\nCOPY {GRADLE_PROPS} /srif-gradle/gradle.properties\n" + (f"COPY {GRADLE_INIT} /srif-gradle/init.d/srif.gradle\n" if init else "") + rest
            n += 1
        out.append(st)
    return "".join(out), n


def build_spec(env: Env, name: str) -> tuple[str, str]:
    """(Dockerfile path inside the source, source directory) for the application or one sibling service."""
    if name == "app":
        return env.plan["app"]["build"]["dockerfile"], os.path.join(env.dir, "src")
    sb = next(s for s in env.plan["siblings"] if s["name"] == name)
    return sb["build"]["dockerfile"], os.path.join(env.dir, "siblings", name)


def prepare_build(env: Env, name: str = "app"):
    """Write the Dockerfile SRIF builds from, adding build settings for package managers that ignore the proxy variables."""
    dockerfile, src = build_spec(env, name)
    with open(os.path.join(src, dockerfile), errors="replace") as fh:
        text = fh.read()
    text, k = planlib.SYNTAX.subn("", text)
    if k:  # the frontend image named there would be pulled by the daemon, outside the allow-list; the built-in frontend is used
        env.say("Removed the Dockerfile's '# syntax=' line: SRIF builds with Docker's built-in Dockerfile frontend.")
    text, n = inject_maven(text)
    if n:
        mc = mirror_credential(env)
        if mc and maven_in_last_stage(text):
            env.say(f"{mc['name']} withheld: Maven runs in the app's own stage. Maven Central used directly.")
            mc = None
        elif mc:
            env.used.append({"credential": mc["name"], "host": mc["host"], "used_for": "Maven build stages: Maven Central fetched through the GitLab Maven virtual registry"})
            env.say(f"Maven: public libraries come through the GitLab Maven virtual registry ({mc['name']}).")
        with open(os.path.join(src, MAVEN_SETTINGS), "w") as fh:
            fh.write(maven_settings(POLICY["proxy_host"], POLICY["proxy_port"], env.id, env.proxy_secret, (mc["url"], mc["token"]) if mc else None, maven_logins(env, src),
                                  ci_vars(env) if any("${CI_" in u for _, u in pom_repositories(src)) else None))
        os.chmod(os.path.join(src, MAVEN_SETTINGS), 0o600)
        ignore = os.path.join(src, ".dockerignore")
        if os.path.isfile(ignore):  # a repository that ignores everything by default must still send our settings file
            with open(ignore, "a") as fh:
                fh.write(f"\n!{MAVEN_SETTINGS}\n")
        env.say(f"Maven: proxy settings added to {n} build stage(s).")
    mirror = mirror_credential(env)
    if mirror and gradle_in_last_stage(text):
        env.say(f"{mirror['name']} withheld: Gradle runs in the app's own stage. Maven Central used directly.")
        mirror = None
    text, g = inject_gradle(text, init=bool(mirror))
    if g:
        if mirror:
            with open(os.path.join(src, GRADLE_INIT), "w") as fh:
                fh.write(gradle_init(mirror["url"], mirror["token"], [(c["url"], c["token"]) for c in env.credentials if c["kind"] == "gitlab" and c["purpose"] in ("packages", "both") and MIRROR_MARK not in c.get("url", "") and c.get("token")]))
            os.chmod(os.path.join(src, GRADLE_INIT), 0o600)
            env.used.append({"credential": mirror["name"], "host": mirror["host"], "used_for": "Gradle build stages: plugins and public libraries through the GitLab Maven virtual registry"})
            env.say(f"Gradle: plugins and public libraries come through the GitLab Maven virtual registry ({mirror['name']}) first.")
        cred = package_credential(env)
        if cred and gradle_in_last_stage(text):
            env.say(f"{cred['name']} withheld: Gradle runs in the app's own stage. Private packages will not resolve.")
            cred = None
        elif cred:
            env.used.append({"credential": cred["name"], "host": cred["host"], "used_for": "Gradle build stages (gitlabToken property)"})
            env.say(f"Registry credential {cred['name']} given to the Gradle build stage(s) only.")
        with open(os.path.join(src, GRADLE_PROPS), "w") as fh:
            fh.write(gradle_properties(POLICY["proxy_host"], POLICY["proxy_port"], env.id, env.proxy_secret, cred["token"] if cred else ""))
        os.chmod(os.path.join(src, GRADLE_PROPS), 0o600)
        ignore = os.path.join(src, ".dockerignore")
        if os.path.isfile(ignore):
            with open(ignore, "a") as fh:
                fh.write(f"\n!{GRADLE_PROPS}\n" + (f"!{GRADLE_INIT}\n" if mirror else ""))
        env.say(f"Gradle: proxy settings added to {g} build stage(s).")
    with open(os.path.join(src, BUILD_DOCKERFILE), "w") as fh:
        fh.write(text)
    env.artifacts["build-dockerfile.txt" if name == "app" else f"build-dockerfile-{name}.txt"] = text
    return text


def image_login(env: Env, image: str) -> dict | None:
    """DOCKER_CONFIG for pulling one image: a config of this sandbox's own that holds only the credential for that image's registry. None when there is none."""
    first = image.split("/")[0]
    host = first if ("." in first or ":" in first) and "/" in image else "docker.io"
    c = next((c for c in env.credentials if c["host"] == host and c["purpose"] in ("images", "both")), None)
    if not c:
        return None
    d = os.path.join(env.dir, ".docker-login")
    os.makedirs(d, mode=0o700, exist_ok=True)
    with open(os.path.join(d, "config.json"), "w") as fh:
        json.dump({"auths": {host: {"auth": base64.b64encode(f"{c['username']}:{c['token']}".encode()).decode()}}}, fh)
    os.chmod(os.path.join(d, "config.json"), 0o600)
    env.used.append({"credential": c["name"], "host": host, "used_for": f"pull of {image}"})
    return {"DOCKER_CONFIG": d}


DP_MARK = "/dependency_proxy/containers"


def proxy_credential(env: Env) -> dict | None:
    """The GitLab dependency proxy for container images (a connection whose URL is https://gitlab.com/<group>/dependency_proxy/containers), if one is in scope."""
    return next((c for c in env.credentials if c["purpose"] in ("images", "both") and DP_MARK in c.get("url", "")), None)


def proxy_ref(image: str, prefix: str) -> str | None:
    """Where the GitLab dependency proxy serves a Docker Hub image: prefix/name:tag (official images drop 'library/'). None for any other registry."""
    ref = planlib.image_ref(image)
    if not ref.startswith("docker.io/"):
        return None
    name = ref[len("docker.io/"):].removeprefix("library/")
    last = image.rsplit("/", 1)[-1]
    tail = "@" + image.split("@", 1)[1] if "@" in image else (":" + last.rsplit(":", 1)[1] if ":" in last else ":latest")
    return f"{prefix.rstrip('/')}/{name}{tail}"


def pull_one(env: Env, img: str, t: int) -> tuple[int, str]:
    """Pull one allowed image. Docker Hub images go through the GitLab dependency proxy first (it caches, so Docker Hub's pull limit is not spent per build)
    and are tagged back to their own name, so the Dockerfile builds unchanged. Only if the proxy fails does it fall back to Docker Hub, and the log says so."""
    px = proxy_credential(env)
    via = proxy_ref(img, px["url"].split("://", 1)[-1]) if px else None
    if via:
        login = image_login(env, via)
        try:
            rc, out = _run(env, ["docker", "pull", "-q", via], t, extra_env=login)
            if rc == 0:
                _run(env, ["docker", "tag", via, img], 60, keep=False)
                env.pulled.append(via) if via not in env.pulled else None
                env.used.append({"credential": px["name"], "host": px["host"], "used_for": f"pull of {img} through the GitLab dependency proxy"})
                return 0, out
            env.say(f"GitLab dependency proxy could not serve {img} (exit {rc}); falling back to Docker Hub directly.")
        finally:
            shutil.rmtree(os.path.join(env.dir, ".docker-login"), ignore_errors=True)
    login = image_login(env, img)
    try:
        return _run(env, ["docker", "pull", "-q", img], t, extra_env=login)
    finally:
        shutil.rmtree(os.path.join(env.dir, ".docker-login"), ignore_errors=True)  # the login lives only as long as the pull


def pull_images(env: Env, images: list[str], t: int):
    """Pull every image the build needs, after checking it against this sandbox's base-image allow-list, and keep their digests.
    The build then runs without pulling, so the daemon fetches nothing the allow-list has not passed."""
    refused = [i for i in images if not planlib.base_image_allowed(i, env.base_images)]
    if refused:
        raise RuntimeError(f"base image not on the allow-list (Admin > Settings > Dynamic assessment): {', '.join(refused)}")
    record = []
    for img in images:
        env.say(f"Pulling {img}.")
        rc, _ = pull_one(env, img, t)
        if rc:
            raise RuntimeError(f"could not pull {img} (exit {rc})")
        if img not in env.pulled:
            env.pulled.append(img)
        _, digests = _run(env, ["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", img], 60, keep=False)
        record.append({"image": img, "reference": planlib.image_ref(img), "digests": json.loads(digests or "[]")})
    env.artifacts["base-images.json"] = json.dumps({"allowed": env.base_images, "pulled": record}, indent=1)


def built_images() -> list[tuple[str, str]]:
    """(id, name) of images SRIF built, newest first. On this host the legacy builder is in use (no buildx): its cache is the layers of images that still exist, so these ARE the cache."""
    out = subprocess.run(["docker", "images", "--filter", "label=srif.managed=true", "--format", "{{.ID}}|{{.Repository}}:{{.Tag}}|{{.CreatedAt}}"], capture_output=True, text=True).stdout
    rows = sorted((l.split("|") for l in out.splitlines() if l.count("|") == 2), key=lambda r: r[2], reverse=True)
    return [(r[0], r[1]) for r in rows]


def trim_built_images(keep: int):
    for img_id, _ in built_images()[keep:]:
        subprocess.run(["docker", "rmi", img_id], capture_output=True)  # refused if a container still uses it: never forced


def cache_scope(env: Env):
    """The daemon's build cache is shared by builds of one product and by nothing else: when the product changes (or is not known), the cache is emptied first.
    ponytail: one cache for the whole host, flushed on a product switch, which is right while builds run one at a time (strix.max_concurrent 1); per-product builders if they ever overlap."""
    marker = os.path.join(WORKDIR, ".build-cache-product")
    try:
        last = open(marker).read()
    except OSError:
        last = None
    if last != env.product:
        trim_built_images(0)  # another product's built images (the legacy builder's cache) go; in-use ones are refused
        subprocess.run(["docker", "builder", "prune", "-af"], capture_output=True)  # and the BuildKit cache, if this host ever has it
        with open(marker, "w") as fh:
            fh.write(env.product)
        env.say(f"Build cache emptied: it last served {'product ' + last if last else 'an unknown product'}, this sandbox is for {'product ' + env.product if env.product else 'no product'}.")
    else:
        env.say(f"Build cache kept: this product's earlier builds are reused where nothing they depend on changed.")


def step_build(env: Env, t: int):
    a = env.plan["app"]
    images, buildable = [], []
    if "build" in a:
        imgs, errs = planlib.dockerfile_images(prepare_build(env))
        if errs:
            raise RuntimeError("Dockerfile refused: " + "; ".join(errs))
        images += imgs
        buildable.append("app")
    else:
        env.say("App uses a prebuilt image.")
        images.append(a["image"])
    for sb in env.plan.get("siblings", []):  # other repositories of the application, each built from its own source
        if sb["name"] not in env.sibling_sources:
            raise RuntimeError(f"the source of sibling service {sb['name']} was not uploaded")
        imgs, errs = planlib.dockerfile_images(prepare_build(env, sb["name"]))
        if errs:
            raise RuntimeError(f"Dockerfile of {sb['name']} refused: " + "; ".join(errs))
        images += imgs
        buildable.append(sb["name"])
    pull_images(env, list(dict.fromkeys(images)), POLICY["minutes"]["pull"] * 60)
    if buildable:
        cache_scope(env)
        rc, out = _run(env, _dc(env, "build", *buildable), t)  # no --pull: only the images pulled above are used
        if rc:
            why = [l.strip()[:240] for l in (out or "").splitlines() if re.search(r"error|failed|unauthorized|forbidden|not found|denied", l, re.I)][-4:]
            raise RuntimeError(f"build failed (exit {rc})" + (": " + " | ".join(why) if why else ""))


def app_state(env: Env, service: str = "app") -> tuple[str, str]:
    """(state, exit code) of the application container, or of one sibling service."""
    _, state = _run(env, _dc(env, "ps", "-a", "--format", "{{.State}} {{.ExitCode}}", service), 30, keep=False)
    w = state.split() + ["?", "?"]
    return w[0], w[1]


def failed_service(env: Env) -> tuple[str, str] | None:
    """The first service of the plan (other than the probe) that has stopped or is unhealthy, with what is wrong: 'exited (code N)' or 'unhealthy'."""
    _, ps = _run(env, _dc(env, "ps", "-a", "--format", "{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}"), 30, keep=False)
    for line in ps.splitlines():
        w = line.strip().split("|")
        if len(w) >= 4 and w[0] != "probe":
            if w[1] in ("exited", "dead"):
                return w[0], f"exited (code {w[3]})"
            if w[2] == "unhealthy":
                return w[0], "unhealthy"
    return None


def useful_lines(logs: str) -> list[str]:
    """Output lines worth showing. Many applications log OpenTelemetry spans as JSON on stdout: those are noise, except spans that carry an exception, which are reduced to its type and message."""
    out, seen = [], set()
    for l in logs.splitlines():
        l = l.split("|", 1)[-1].strip() if l[:1] != "{" and "|" in l[:40] else l.strip()
        if not l:
            continue
        if '"stack_trace"' in l:  # a structured log line with a stack trace: keep the message, the first line of the trace and the root cause, not the whole trace
            m = re.search(r'"message":"((?:[^"\\]|\\.)*)"', l)
            st = re.search(r'"stack_trace":"((?:[^"\\]|\\.)*)"', l)
            trace = st.group(1).replace("\\n", "\n").replace("\\t", " ") if st else ""
            causes = re.findall(r"Caused by: ([^\n]{0,400})", trace)
            first = trace.split("\n", 1)[0][:300]
            l = "error: " + (m.group(1)[:200] if m else "") + (f" | {first}" if first else "") + (f" | root cause: {causes[-1]}" if causes else "")
        elif "otel.span.export" in l:
            t, m = re.search(r'"exception\.type":"((?:[^"\\]|\\.)*)"', l), re.search(r'"exception\.message":"((?:[^"\\]|\\.)*)"', l)
            if not (t or m):
                continue
            l = "exception: " + (t.group(1) + ": " if t else "") + (m.group(1).replace("\\n", " ")[:400] if m else "")
        if l not in seen:
            seen.add(l)
            out.append(l)
    return out


def exit_detail(env: Env, service: str = "app") -> str:
    """Why the application stopped, as far as Docker knows: exit code, killed for memory, Docker's own error, and the last output of the application container alone
    (not the services around it). An application that wrote nothing is said to have written nothing: a silent exit is itself the finding."""
    _, cid = _run(env, _dc(env, "ps", "-aq", service), 30, keep=False)
    _, st = _run(env, ["docker", "inspect", "-f", "exit {{.State.ExitCode}}, out-of-memory killed {{.State.OOMKilled}}, docker error '{{.State.Error}}', started {{.State.StartedAt}}, finished {{.State.FinishedAt}}", cid.strip().split()[0]], 30, keep=False) if cid.strip() else (0, "no container found")
    _, logs = _run(env, _dc(env, "logs", "--no-color", "--tail", "300", service), 60, keep=False)
    lines = useful_lines(logs)
    what = "the application" if service == "app" else f"service {service}"
    text = f"State of {what}: {st.strip()}\nLast output of {what} ({len(lines)} lines):\n" + ("\n".join(l[:500] for l in lines[-40:]) if lines else f"(nothing: {what} wrote no output)")
    env.artifacts["app-exit.txt" if service == "app" else f"exit-{service}.txt"] = text
    return text


def service_states(env: Env) -> dict:
    """service -> (state, health, exit code) of every container of the sandbox except the probe."""
    _, ps = _run(env, _dc(env, "ps", "-a", "--format", "{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}"), 30, keep=False)
    out = {}
    for line in ps.splitlines():
        w = line.strip().split("|")
        if len(w) >= 4 and w[0] != "probe":
            out[w[0]] = (w[1], w[2], w[3])
    return out


def wait_all(env: Env, names: list, t: int) -> dict:
    """Wait until EVERY named service has settled (healthy, stopped, or unhealthy) and return {name: 'healthy' | 'exited (code N)' | 'unhealthy' | 'not healthy in time'}.
    It never stops at the first failure: one attempt must show everything that is wrong, because each attempt costs minutes."""
    end, res = time.time() + t, {}
    while True:
        states = service_states(env)
        for n in names:
            state, health, code = states.get(n, ("missing", "", ""))
            if state in ("exited", "dead", "missing"):
                res[n] = f"exited (code {code})" if state != "missing" else "was never created"
            elif health == "unhealthy":
                res[n] = "unhealthy"
            elif state == "running" and health in ("healthy", ""):
                res[n] = "healthy"
        if len(res) == len(names) or time.time() > end:
            return {n: res.get(n, "not healthy in time") for n in names}
        time.sleep(3)


def wait_ready(env: Env, items: list, t: int) -> dict:
    """items: [(name, http, port, path, stay_seconds)] of siblings and the application. Polls them together until each answers (HTTP below 500, or has stayed up for its
    time when it has no web server), has stopped, or time is up. Returns {name: 'ready' | the reason it is not}."""
    end, res, last, first = time.time() + t, {}, {}, {}
    while len(res) < len(items):
        for name, http, port, path, stay in items:
            if name in res:
                continue
            state, code = app_state(env, name)
            if state in ("exited", "dead"):
                res[name] = f"exited (code {code}) before answering"
            elif http:
                status, body = _probe(env, "GET", path, name, port)
                if status != "000" and int(status) < 500:
                    env.say(f"{name} ready: GET {path} answered {status}.")
                    res[name] = "ready"
                else:
                    last[name] = f"HTTP {status} {' '.join(body.split())[:400]}"
            else:
                first.setdefault(name, time.time())
                if time.time() - first[name] >= stay:
                    env.say(f"{name} still running after {stay}s (no HTTP: judged by staying up).")
                    res[name] = "ready"
        if time.time() > end:
            for name, http, port, path, stay in items:
                res.setdefault(name, f"never answered GET {path} without a server error; last answer: {last.get(name, 'none')}")
            break
        time.sleep(3)
    return res


def prestart_files(env: Env, services: list):
    """Create the services that take `files` (without starting them), copy the files in, so entrypoints and init scripts are there when the container starts.
    The source is only ever an uploaded supporting repository, inside this sandbox's own folder."""
    plan = {s["name"]: s for s in env.plan.get("services", [])}
    todo = [n for n in services if plan.get(n, {}).get("files")]
    if not todo:
        return
    if not env.has_support:
        raise RuntimeError(f"service {todo[0]} takes files from a supporting repository, but none was uploaded (set it on the application)")
    rc, out = _run(env, _dc(env, "up", "--no-start", "-V", "--no-build", *todo), 300)
    if rc:
        raise RuntimeError(f"could not create {', '.join(todo)} to copy files into them: {' '.join(out.split())[-300:]}")
    root = os.path.realpath(os.path.join(env.dir, "support"))
    for n in todo:
        for f in plan[n]["files"]:
            src = os.path.realpath(os.path.join(root, f["from"]))
            if not (src == root or src.startswith(root + os.sep)) or not os.path.exists(src):
                raise RuntimeError(f"files for {n}: '{f['from']}' is not in the uploaded supporting repositories")
            rel = "./" + os.path.relpath(src, env.dir) + ("/." if os.path.isdir(src) else "")
            rc, out = _run(env, _dc(env, "cp", rel, f"{n}:{f['to']}"), 120)
            if rc:
                raise RuntimeError(f"could not copy {f['from']} into {n}:{f['to']}: {' '.join(out.split())[-200:]}")
            env.say(f"Copied {f['from']} into {n}:{f['to']} before it starts.")


def step_key(st: dict) -> str:
    return json.dumps([st["service"], st["command"]])


def keep_setup(old_cf: dict, new_cf: dict, ran: set) -> set:
    """Which finished setup steps still hold after a revised plan: those of a supporting service (an image, not built here) whose whole definition is unchanged.
    Its container is then not recreated, so what the step did is still there, and repeating a step that is not idempotent (a realm import, topics) would fail the attempt."""
    old, new = old_cf.get("services", {}), new_cf.get("services", {})
    return {k for k in ran if (n := json.loads(k)[0]) in new and old.get(n) == new[n] and "build" not in new[n]}


def container_id(env: Env, svc: str) -> str:
    rc, out = _run(env, _dc(env, "ps", "-q", svc), 30)
    return (out.split() or [""])[-1] if rc == 0 else ""


def step_deploy(env: Env, t: int):
    """Start everything and report EVERYTHING that is wrong, not the first thing. Supporting services first (files copied in before they start; each one's setup runs as
    soon as it is healthy), then the siblings, then the application, each stage even if an earlier one had failures, so one attempt shows every independent fault."""
    end = time.time() + t
    left = lambda: max(30, int(end - time.time()))
    plan = env.plan
    support = [sv["name"] for sv in plan.get("services", [])]
    sibs = [x for x in plan.get("siblings", [])]
    failures: dict = {}
    pre = [st for st in plan["setup"] if st["service"] in support]
    prestart_files(env, support)
    start_notes: list = []
    with_files = [n for n in support if next(sv for sv in plan["services"] if sv["name"] == n).get("files")]
    # -V (fresh anonymous volumes) recreates a container, which would throw away the files just copied into it: the ones that take files were created fresh by prestart_files already
    for names, flags in ((["probe"] + [n for n in support if n not in with_files], ["-V"]), (with_files, [])):
        if names:
            rc, out = _run(env, _dc(env, "up", "-d", *flags, "--no-build", *names), left())
            if rc:  # e.g. a service whose dependency failed is not started; the others are, and wait_all reports each one: this must not end the attempt early
                env.say(f"compose could not start every supporting service: {' '.join(out.split())[-400:]}")
                start_notes.append(' '.join(out.split())[-300:])
    if support:
        states = wait_all(env, support, left())
        failures.update({n: r + (f" (compose: {start_notes[0]})" if r == "was never created" and start_notes else "") for n, r in states.items() if r != "healthy"})
        healthy = [n for n, r in states.items() if r == "healthy"]
        if env.has_support:  # the files the setup steps read: copied in, read-only for the service's user, never mounted from the host
            for svc in sorted({st["service"] for st in pre} & set(healthy)):
                rc, _ = _run(env, _dc(env, "cp", "./support/.", f"{svc}:/srif-support"), 300)
                if rc:
                    failures[svc] = "could not copy the supporting files into it"
        for st in pre:
            if st["service"] not in healthy or st["service"] in failures:
                continue  # its own failure is reported; a setup step cannot run in a service that is not up
            if step_key(st) in env.setup_ran and env.setup_ids.get(step_key(st)) == container_id(env, st["service"]):
                env.say(f"Setup in {st['service']} already done in this sandbox (service unchanged): {' '.join(st['command'])[:120]}")
                continue
            env.say(f"Setup in {st['service']} (before the application starts): {' '.join(st['command'])}")
            rc, _ = _run(env, _dc(env, "exec", "-T", st["service"], *st["command"]), left())
            if rc:
                failures[st["service"]] = f"setup step failed (exit {rc}): {' '.join(st['command'])[:200]}"
            else:
                env.setup_ran.add(step_key(st))
                env.setup_ids[step_key(st)] = container_id(env, st["service"])
        env.pre_setup_done = bool(pre)
    if sibs:
        names = [x["name"] for x in sibs]
        rc, out = _run(env, _dc(env, "up", "-d", "-V", "--no-build", *names), left())
        if rc:
            root = [n for n in failures if n in support]
            for n in names:  # a sibling that waited on a service which failed is a symptom: say so, so the fix goes to the service that is actually broken
                failures.setdefault(n, f"not started because a service it needs failed ({', '.join(root)})" if root else f"not started: {' '.join(out.split())[-300:]}")
        else:
            res = wait_ready(env, [(x["name"], x.get("http", True), x["port"], x["health_path"], x.get("stay_seconds", 20)) for x in sibs], left())
            failures.update({n: r for n, r in res.items() if r != "ready"})
    a = plan["app"]
    rc, out = _run(env, _dc(env, "up", "-d", "-V", "--no-build", "app"), left())
    if rc:
        failures["app"] = f"not started: {' '.join(out.split())[-300:]}"
    else:
        res = wait_ready(env, [("app", a.get("http", True), a.get("port"), a["health_path"], a.get("stay_seconds", 20))], left())
        if res["app"] != "ready":
            failures["app"] = res["app"]
    for n, why in failures.items():  # what each failed service left behind: stored as evidence and shown to the planner
        try:
            env.say(exit_detail(env, n)[-1500:])
        except RuntimeError:
            pass
    if failures:
        raise RuntimeError(f"{len(failures)} service(s) failed: " + "; ".join(f"{n} {why}" + f" (cause in {'app-exit.txt' if n == 'app' else 'exit-' + n + '.txt'})" for n, why in failures.items()))
    if a.get("http", True):
        env.say(f"Application ready: GET {a['health_path']} answered.")


def step_setup(env: Env, t: int):
    support = {sv["name"] for sv in env.plan.get("services", [])}
    for st in env.plan["setup"]:
        if env.pre_setup_done and st["service"] in support:
            continue  # already ran during deploy
        env.say(f"Setup in {st['service']}: {' '.join(st['command'])}")
        rc, _ = _run(env, _dc(env, "exec", "-T", st["service"], *st["command"]), t)
        if rc:
            raise RuntimeError(f"setup step failed (exit {rc})")


def step_test(env: Env, t: int):
    env.results = []
    for tc in env.plan["tests"]:
        if tc.get("type") == "process":
            state, code = app_state(env)
            ok = state == "running"
            env.results.append({"name": tc["name"], "type": "process", "method": "PROCESS", "path": "", "expect_status": None, "status": 0, "passed": ok, "body_excerpt": f"state {state}, exit code {code}"})
            env.say(f"Test '{tc['name']}': application is {state} {'PASS' if ok else 'FAIL'}")
            continue
        svc = tc.get("service", "app")
        status, body = _probe(env, tc["method"], tc["path"], svc, next((x.get("port") for x in env.plan.get("siblings", []) if x["name"] == svc), None))
        ok = status != "000" and (int(status) == tc["expect_status"] if tc["expect_status"] else int(status) < 500)
        if tc.get("body_contains") is not None:
            ok = ok and tc["body_contains"] in body
        env.results.append({**tc, "status": int(status), "passed": ok, "body_excerpt": body[:500]})
        env.say(f"Test '{tc['name']}': {tc['method']} {tc['path']} -> {status} {'PASS' if ok else 'FAIL'}")


def step_collect(env: Env, t: int):
    _, logs = _run(env, _dc(env, "logs", "--no-color", "--timestamps", "--tail", "3000"), 60, keep=False)
    _, ps = _run(env, _dc(env, "ps", "-a", "--format", "json"), 60, keep=False)
    env.artifacts.update({"container-logs.txt": logs[-1_000_000:], "containers.json": ps})
    env.say("Evidence collected.")


RUNNERS = {"build": step_build, "deploy": step_deploy, "setup": step_setup, "test": step_test, "collect": step_collect}


def _run_step(env: Env, s: str):
    env.say(f"Step {s} started.")
    try:
        RUNNERS[s](env, POLICY["minutes"][s] * 60)
        env.state = "ok"
        env.say(f"Step {s} finished.")
    except Exception as e:  # recorded, never raised: the control plane reads the state
        env.state, env.error = "failed", str(e)[:1000]
        env.say(f"Step {s} failed: {env.error}")


def destroy(env: Env):
    env.destroyed = True
    if os.path.isdir(env.dir):
        _run(env, _dc(env, "down", "-v", "--remove-orphans", "-t", "5"), 300, stoppable=False)  # the built images stay: the classic builder's cache IS the images' layers (see cache_scope, trim_built_images)
    shutil.rmtree(env.dir, ignore_errors=True)
    # Base images go too (a private image must not be usable by the next sandbox without its key), unless another sandbox uses them.
    in_use = {i for e in ENVS.values() if e is not env and not e.destroyed for i in e.pulled}
    for img in [i for i in env.pulled if i not in in_use]:
        subprocess.run(["docker", "image", "rm", img], capture_output=True)
    trim_built_images(8)  # the cache stays for the next build of this product; it is bounded, and emptied when the product changes


def reap_all():
    """Destroy every sandbox this host knows about. Run at start: a restarted executor has no state, so nothing it left can be trusted."""
    out = subprocess.run(["docker", "ps", "-a", "--filter", "label=srif.managed=true", "--format", '{{.Label "com.docker.compose.project"}}'],
                         capture_output=True, text=True).stdout
    for project in {p for p in out.split() if p.startswith("srif-")}:
        subprocess.run(["docker", "compose", "-p", project, "down", "-v", "--rmi", "local", "--remove-orphans", "-t", "5"], capture_output=True)
    subprocess.run(["docker", "network", "prune", "-f", "--filter", "label=srif.managed=true"], capture_output=True)
    fw_clear()  # a live pentest's firewall rules never outlive the executor that opened them
    # Strix's own container is not labelled srif.managed=true (it is Strix's own scheme): best effort by image, since that is
    # pinned and ours to pick. Known gap: a run using a different image tag is not caught by this.
    for cid in subprocess.run(["docker", "ps", "-aq", "--filter", f"ancestor={POLICY['strix_image']}"], capture_output=True, text=True).stdout.split():
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    for cid in subprocess.run(["docker", "ps", "-aq", "--filter", "name=srif-strix-"], capture_output=True, text=True).stdout.split():
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)  # Strix's own wrapper container, if the executor crashed mid-run
    shutil.rmtree(STRIX_WORKDIR, ignore_errors=True)  # a mount point: its contents go, the directory itself may stay
    os.makedirs(STRIX_WORKDIR, exist_ok=True)  # the build cache is kept across a restart: cache_scope empties it if the product differs or is unknown
    # pulled base images are tracked in memory only, so after a restart every image no container uses is removed (the executor's own is in use)
    # ...except the Strix runner image (built by hand, label srif.keep): its removal here made every later test fail with exit 125
    subprocess.run(["docker", "image", "prune", "-af", "--filter", "label!=srif.keep=true"], capture_output=True)


def reaper():
    while True:
        time.sleep(60)
        for env in [e for e in ENVS.values() if time.time() - e.created > POLICY["ttl_minutes"] * 60]:
            env.say("TTL reached; destroying.")
            destroy(env)
            ENVS.pop(env.id, None)


HTTP_HOSTS = ("alpinelinux.org", "debian.org", "ubuntu.com")  # the only hosts reachable over plain HTTP (apk, apt): operating-system package mirrors, which sign their indexes themselves


def http_allowed(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in HTTP_HOSTS)


def egress_check(env: Env, host: str, port: int, plain: bool = False) -> tuple[str, str]:
    """(why not, address to connect to). Names only; every address must be public, and the checked address is the one used.
    plain=True is the narrow exception for package managers: port 80, and only an operating-system package mirror that is also on this sandbox's allow-list."""
    if plain:
        if port != 80 or not http_allowed(host):
            return "plain HTTP is allowed only for operating-system package mirrors", ""
    elif port != 443:
        return "HTTPS (port 443) only", ""
    if not planlib.host_allowed(host, env.registries):
        return "not on the registry allow-list", ""
    try:
        addrs = [ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except OSError:
        return "does not resolve", ""
    if not addrs or not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs):
        return "resolves to a private address", ""  # an allowed name must not lead into the lab or corporate network
    return "", addrs[0]


def _record(env: Env, host: str, why: str):
    e = env.egress.setdefault(host, {"allowed": 0, "denied": 0})
    if not e["allowed" if not why else "denied"]:
        env.say(f"Egress {'allowed' if not why else 'denied'}: {host}" + (f" ({why})" if why else ""))
    e["allowed" if not why else "denied"] += 1


class Proxy(socketserver.BaseRequestHandler):
    """Allow-listing HTTPS proxy for builds AND for Strix's own LLM traffic (CONNECT only). Each sandbox or Strix run authenticates
    with its own credentials, so each sees only its own allow-list: a Strix run's is exactly its one configured model-provider host,
    nothing else, same mechanism as a build's package registries. No firewall rule was added for this: the execution VM's firewall
    already lets a Docker network reach only this proxy (see the VM Runbook, "Execution VM"), so routing Strix's egress through it
    needed no new hole, however narrow."""

    def reply(self, code: str, extra: str = ""):
        self.request.sendall(f"HTTP/1.1 {code}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n".encode())

    FORWARD = ("accept", "accept-encoding", "range", "if-modified-since", "if-none-match", "user-agent", "cache-control")

    def plain_http(self, env: Env, method: str, target: str, headers: list):
        """GET or HEAD of http://<package mirror>/<path>: forwarded once to the checked public address with a fixed small set of headers, no body, no keep-alive, answer relayed."""
        m = re.match(r"^http://([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?(/[\x21-\x7e]*)?$", target)
        if not m:
            _record(env, target[:100], "not a plain http URL")
            return self.reply("403 Forbidden")
        host, port, path = m.group(1).lower(), int(m.group(2) or 80), m.group(3) or "/"
        why, addr = egress_check(env, host, port, plain=True)
        if not why and not planlib.host_allowed(host, env.registries):
            why = "not on the registry allow-list"
        if not why:
            try:
                addrs = [ai[4][0] for ai in socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM)]
                addr = addrs[0]
                if not all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs):
                    why = "resolves to a private address"
            except (OSError, ValueError):
                why = "does not resolve"
        _record(env, f"{host} (plain HTTP)", why)
        if why:
            return self.reply("403 Forbidden")
        fwd = "".join(l + "\r\n" for l in headers if l.split(":", 1)[0].strip().lower() in self.FORWARD)
        try:
            up = socket.create_connection((addr, 80), timeout=30)
        except OSError:
            return self.reply("502 Bad Gateway")
        try:
            up.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{fwd}Connection: close\r\n\r\n".encode("latin-1", "replace"))
            up.settimeout(60)
            while not env.destroyed:
                data = up.recv(65536)
                if not data:
                    break
                self.request.sendall(data)
        except OSError:
            pass
        finally:
            up.close()

    def handle(self):
        self.request.settimeout(30)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.request.recv(4096)
            if not chunk or len(head) > 16384:
                return
            head += chunk
        lines = head.split(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
        method, target = (lines[0].split(" ") + ["", ""])[:2]
        auth = next((l.split(":", 1)[1].strip() for l in lines[1:] if l.lower().startswith("proxy-authorization:")), "")
        try:
            user, _, pw = base64.b64decode(auth.split(" ", 1)[1]).decode().partition(":") if auth.lower().startswith("basic ") else ("", "", "")
        except (ValueError, IndexError):
            user = pw = ""
        env = ENVS.get(user) or STRIX_RUNS.get(user)  # a build sandbox or a Strix run: same proxy, each sees only its own allow-list
        if not env or env.destroyed or not hmac.compare_digest(pw.encode(), env.proxy_secret.encode()):
            return self.reply("407 Proxy Authentication Required", 'Proxy-Authenticate: Basic realm="srif"\r\n')
        if method in ("GET", "HEAD") and target.startswith("http://") and user in ENVS:  # apk and apt speak plain HTTP: a build sandbox (never a Strix run) may fetch from package mirrors, nothing else
            return self.plain_http(env, method, target, lines[1:])
        host, _, port = target.rpartition(":")
        if method != "CONNECT" or not host or not port.isdigit():
            _record(env, target.split("/")[2] if "://" in target else target[:100], "HTTPS (CONNECT) only")
            return self.reply("403 Forbidden")
        why, addr = egress_check(env, host, int(port))
        if not why and getattr(env, "max_conns", 0) and host == env.live_host and env.egress.get(host, {}).get("allowed", 0) >= env.max_conns:
            why = f"connection cap of {env.max_conns} reached for this run"
        _record(env, host, why)
        if why:
            return self.reply("403 Forbidden")
        try:
            up = socket.create_connection((addr, int(port)), timeout=30)  # the checked address, so DNS cannot change it in between
        except OSError:
            return self.reply("502 Bad Gateway")
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        rest = head.split(b"\r\n\r\n", 1)[1]
        if rest:  # a client may send its TLS hello straight after the request
            up.sendall(rest)
        socks = [self.request, up]
        try:
            while not env.destroyed:
                ready, _, _ = select.select(socks, [], [], 60)
                if not ready:
                    break
                for s in ready:
                    data = s.recv(65536)
                    if not data:
                        return
                    (up if s is self.request else self.request).sendall(data)
        except OSError:
            pass
        finally:
            up.close()


TOKEN = os.environ.get("EXEC_TOKEN", "")
app = FastAPI(title="SRIF executor", docs_url=None, redoc_url=None, openapi_url=None)


@app.on_event("startup")
def startup():
    if len(TOKEN) < 32:
        raise RuntimeError("EXEC_TOKEN must be set to at least 32 characters")
    os.makedirs(WORKDIR, exist_ok=True)
    reap_all()
    srv = socketserver.ThreadingTCPServer(("0.0.0.0", POLICY["proxy_port"]), Proxy)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    threading.Thread(target=reaper, daemon=True).start()


def auth(authorization: str = Header("")):
    if not hmac.compare_digest(authorization.encode(), f"Bearer {TOKEN}".encode()):
        raise HTTPException(401)


def get(env_id: str) -> Env:
    env = ENVS.get(env_id)
    if not env:
        raise HTTPException(404, "no such environment (destroyed, expired, or the executor restarted)")
    return env


def status(env: Env) -> dict:
    return {"id": env.id, "label": env.label, "step": env.step, "state": env.state, "error": env.error, "log": env.log[-20_000:],
            "results": env.results, "age_seconds": int(time.time() - env.created)}


@app.post("/environments", status_code=201, dependencies=[Depends(auth)])
def create(body: dict):
    p, errs = planlib.validate(body.get("plan"), POLICY["allowed_images"])
    regs, rerrs = planlib.hosts(body.get("registries") or [])
    errs += [f"registries: {e}" for e in rerrs]
    bases, berrs = planlib.image_patterns(body.get("base_images") or [])
    errs += [f"base_images: {e}" for e in berrs]
    if POLICY["base_image_ceiling"]:
        errs += [f"base_images: {b} is above this executor's ceiling (EXEC_BASE_IMAGE_CEILING)" for b in bases if not planlib.pattern_within(b, POLICY["base_image_ceiling"])]
    if POLICY["registry_ceiling"]:
        errs += [f"registries: {h} is above this executor's ceiling (EXEC_REGISTRY_CEILING)" for h in regs if not planlib.host_allowed(h, POLICY["registry_ceiling"])]
    creds = []
    for c in (body.get("credentials") or [])[:10]:
        h, herrs = planlib.hosts([str(c.get("host", ""))])
        if herrs or not h or not c.get("token") or c.get("purpose") not in ("images", "packages", "both"):
            errs.append(f"credentials: {str(c.get('name', '?'))[:40]} is not usable (host, token and purpose are required)")
            continue
        creds.append({"name": str(c.get("name", ""))[:60], "kind": str(c.get("kind", ""))[:20], "host": h[0], "purpose": c["purpose"], "url": str(c.get("url", ""))[:500],
                      "username": str(c.get("username", ""))[:200], "token": str(c["token"])[:500]})
    if errs:
        raise HTTPException(422, {"errors": errs})
    with LOCK:
        if len(ENVS) >= POLICY["max_envs"]:
            raise HTTPException(429, f"executor is at its limit of {POLICY['max_envs']} environments")
        env = Env(id=uuid.uuid4().hex[:12], label=str(body.get("label", ""))[:80], plan=p, product=str(body.get("product", "")).strip().lower()[:64], registries=regs, base_images=bases, credentials=creds)
        ENVS[env.id] = env
    os.makedirs(env.dir)
    proxy = f"http://{env.id}:{env.proxy_secret}@{POLICY['proxy_host']}:{POLICY['proxy_port']}"
    cf = compose_file(p, env.id, proxy_url=proxy)
    with open(os.path.join(env.dir, "compose.json"), "w") as fh:
        json.dump(cf, fh, indent=1)
    env.artifacts.update({"plan.json": json.dumps(p, indent=1), "compose.json": json.dumps(cf, indent=1).replace(env.proxy_secret, "***")})
    env.say(f"Provisioned {env.project} ({POLICY['cpus']} CPU, {POLICY['memory']} memory per container, internal network).")
    env.say("Build may reach through the proxy: " + (", ".join(regs) or "nothing (no registries allowed)") + ". HTTPS only.")
    env.say("Base images allowed: " + (", ".join(bases) or "none") + ".")
    return status(env)


def _compose_names(plan: dict) -> set:
    return {"app", "probe"} | {x["name"] for x in plan.get("services", []) + plan.get("siblings", [])}


@app.post("/environments/{env_id}/revise", dependencies=[Depends(auth)])
def revise(env_id: str, body: dict):
    """A revised plan for the SAME sandbox (the attempts of one run share it): the new plan is validated by the same rules as a new sandbox, per-attempt state is reset
    and the sources must be uploaded again, but images, pulled base images and containers stay, so the next build and start redo only what changed. Containers whose
    configuration is unchanged are not recreated; changed ones are (with fresh anonymous volumes); services the plan dropped are removed."""
    env = get(env_id)
    p, errs = planlib.validate(body.get("plan"), POLICY["allowed_images"])
    if errs:
        raise HTTPException(422, {"errors": errs})
    with LOCK:
        if env.state == "running":
            raise HTTPException(409, f"step {env.step} is still running")
        dropped = sorted(_compose_names(env.plan) - _compose_names(p))
        try:
            with open(os.path.join(env.dir, "compose.json")) as fh:
                old_cf = json.load(fh)
        except (OSError, ValueError):
            old_cf = {}
        env.plan, env.step, env.state, env.error = p, "", "provisioned", ""
        env.has_source, env.sibling_sources, env.has_support, env.pre_setup_done = False, set(), False, False
        env.results, env.artifacts, env.created = [], {}, time.time()  # the reaper's clock restarts: a run is limited by its own time limit, not by the first attempt's age
    for d in ("src", "siblings", "support"):
        shutil.rmtree(os.path.join(env.dir, d), ignore_errors=True)
    if dropped:
        _run(env, _dc(env, "rm", "-sf", *dropped), 120, stoppable=False)  # with the compose file that still names them
    proxy = f"http://{env.id}:{env.proxy_secret}@{POLICY['proxy_host']}:{POLICY['proxy_port']}"
    cf = compose_file(p, env.id, proxy_url=proxy)
    env.setup_ran = keep_setup(old_cf, cf, env.setup_ran)
    with open(os.path.join(env.dir, "compose.json"), "w") as fh:
        json.dump(cf, fh, indent=1)
    env.artifacts.update({"plan.json": json.dumps(p, indent=1), "compose.json": json.dumps(cf, indent=1).replace(env.proxy_secret, "***")})
    env.say(f"Revised plan received; the sandbox is kept (images and unchanged services stay)." + (f" Removed: {', '.join(dropped)}." if dropped else ""))
    return status(env)


@app.put("/environments/{env_id}/source", dependencies=[Depends(auth)])
async def upload(env_id: str, request: Request):
    env = get(env_id)
    if env.has_source or env.state == "running":
        raise HTTPException(409, "source already uploaded")
    archive, size, cap = os.path.join(env.dir, "src.tar.gz"), 0, POLICY["max_source_mb"] << 20
    with open(archive, "wb") as fh:
        async for chunk in request.stream():
            size += len(chunk)
            if size > cap:
                raise HTTPException(413, f"source larger than {POLICY['max_source_mb']} MB")
            fh.write(chunk)
    src = os.path.join(env.dir, "src")
    os.mkdir(src)
    try:
        with tarfile.open(archive) as t:
            t.extractall(src, filter="data")  # refuses absolute paths, traversal, devices and links out of the tree
    except (tarfile.TarError, OSError) as e:
        raise HTTPException(422, f"bad archive: {e}")
    finally:
        os.remove(archive)
    env.has_source = True
    env.say(f"Source received ({size // 1024} KB).")
    return status(env)


@app.put("/environments/{env_id}/support", dependencies=[Depends(auth)])
async def upload_support(env_id: str, request: Request):
    """Supporting repositories (database scripts and the like): data for setup steps, never built or run. Copied into the supporting services at /srif-support."""
    env = get(env_id)
    if env.has_support or env.state == "running":
        raise HTTPException(409, "supporting files already uploaded")
    archive, size, cap = os.path.join(env.dir, "support.tar.gz"), 0, POLICY["max_source_mb"] << 20
    with open(archive, "wb") as fh:
        async for chunk in request.stream():
            size += len(chunk)
            if size > cap:
                raise HTTPException(413, f"supporting files larger than {POLICY['max_source_mb']} MB")
            fh.write(chunk)
    dest = os.path.join(env.dir, "support")
    os.mkdir(dest)
    try:
        with tarfile.open(archive) as t:
            t.extractall(dest, filter="data")  # refuses absolute paths, traversal, devices and links out of the tree
    except (tarfile.TarError, OSError) as e:
        raise HTTPException(422, f"bad archive: {e}")
    finally:
        os.remove(archive)
    env.has_support = True
    env.say(f"Supporting files received ({size // 1024} KB).")
    return status(env)


@app.put("/environments/{env_id}/source/{name}", dependencies=[Depends(auth)])
async def upload_sibling(env_id: str, name: str, request: Request):
    env = get(env_id)
    if name not in {s["name"] for s in env.plan.get("siblings", [])}:
        raise HTTPException(404, f"the plan has no sibling service named {name}")
    if name in env.sibling_sources or env.state == "running":
        raise HTTPException(409, "source already uploaded")
    folder = os.path.join(env.dir, "siblings")
    os.makedirs(folder, exist_ok=True)
    archive, size, cap = os.path.join(folder, f"{name}.tar.gz"), 0, POLICY["max_source_mb"] << 20
    with open(archive, "wb") as fh:
        async for chunk in request.stream():
            size += len(chunk)
            if size > cap:
                raise HTTPException(413, f"source larger than {POLICY['max_source_mb']} MB")
            fh.write(chunk)
    dest = os.path.join(folder, name)
    os.mkdir(dest)
    try:
        with tarfile.open(archive) as t:
            t.extractall(dest, filter="data")
    except (tarfile.TarError, OSError) as e:
        raise HTTPException(422, f"bad archive: {e}")
    finally:
        os.remove(archive)
    env.sibling_sources.add(name)
    env.say(f"Source of sibling {name} received ({size // 1024} KB).")
    return status(env)


@app.post("/environments/{env_id}/steps/{step}", status_code=202, dependencies=[Depends(auth)])
def start_step(env_id: str, step: str):
    env = get(env_id)
    if step not in STEPS:
        raise HTTPException(404, f"step must be one of {', '.join(STEPS)}")
    with LOCK:
        if env.state == "running":
            raise HTTPException(409, f"step {env.step} is still running")
        if not env.has_source and "build" in env.plan["app"]:
            raise HTTPException(409, "upload the source first")
        if {s["name"] for s in env.plan.get("siblings", [])} - env.sibling_sources:
            raise HTTPException(409, "upload the source of every sibling service first")
        env.step, env.state, env.error = step, "running", ""
    threading.Thread(target=_run_step, args=(env, step), daemon=True).start()
    return status(env)


@app.get("/environments/{env_id}", dependencies=[Depends(auth)])
def read(env_id: str):
    return status(get(env_id))


@app.get("/environments/{env_id}/artifacts", dependencies=[Depends(auth)])
def artifacts(env_id: str):
    env = get(env_id)
    return {**env.artifacts, "executor-log.txt": env.log, "test-results.json": json.dumps(env.results, indent=1),
            "egress.json": json.dumps({"allowed_registries": env.registries, "requests": env.egress}, indent=1),
            "credentials-used.json": json.dumps({"in_scope": [{"credential": c["name"], "host": c["host"], "purpose": c["purpose"]} for c in env.credentials], "used": env.used}, indent=1)}


@app.delete("/environments/{env_id}", dependencies=[Depends(auth)])
def delete(env_id: str):
    env = get(env_id)
    destroy(env)
    ENVS.pop(env.id, None)
    return {"destroyed": env.id}


@app.post("/reach-check", dependencies=[Depends(auth)])
def reach_check(body: dict):
    """Is a live pentest target reachable over the internet from this VM? Same public-HTTPS-only rule the proxy applies; says why not."""
    return pentest.reach(str(body.get("url", "")))


# ---- Strix: targeted exploitability test (DSARI Phase 3, v1: source checkout only, no live deployment) ----
def get_strix(run_id: str) -> StrixRun:
    r = STRIX_RUNS.get(run_id)
    if not r:
        raise HTTPException(404, "no such Strix run (destroyed, expired, or the executor restarted)")
    return r


def strix_status(r: StrixRun) -> dict:
    return {"id": r.id, "label": r.label, "state": r.state, "error": r.error, "log": r.log[-20_000:], "exit_code": r.exit_code, "age_seconds": int(time.time() - r.created)}


@app.post("/strix-runs", status_code=201, dependencies=[Depends(auth)])
def strix_create(body: dict):
    image = POLICY["strix_image"]
    bases, errs = planlib.image_patterns(body.get("base_images") or [])
    if errs:
        raise HTTPException(422, {"errors": errs})
    if not planlib.base_image_allowed(image, bases):
        raise HTTPException(422, f"{image} is not on the base-image allow-list (Admin > Settings > Dynamic assessment > Allowed base images): add it, e.g. ghcr.io/usestrix/*")
    llm_env = {k: str(v) for k, v in (body.get("llm_env") or {}).items() if k in ("STRIX_LLM", "LLM_API_KEY", "LLM_API_BASE", "LLM_EXTRA_BODY")}
    if not llm_env.get("STRIX_LLM"):
        raise HTTPException(422, "llm_env.STRIX_LLM is required")
    scan_mode = body.get("scan_mode", "quick")
    if scan_mode not in ("quick", "standard", "deep"):
        raise HTTPException(422, "scan_mode must be quick, standard or deep")
    max_budget = float(body.get("max_budget") or 3)
    if max_budget <= 0:
        raise HTTPException(422, "max_budget must be greater than zero")
    timeout_minutes = int(body.get("timeout_minutes") or 20)
    if timeout_minutes <= 0:
        raise HTTPException(422, "timeout_minutes must be greater than zero")
    regs, rerrs = planlib.hosts(body.get("registries") or [])
    if rerrs:
        raise HTTPException(422, {"errors": rerrs})
    if POLICY["registry_ceiling"] and any(not planlib.host_allowed(h, POLICY["registry_ceiling"]) for h in regs):
        raise HTTPException(422, "registries: above this executor's ceiling (EXEC_REGISTRY_CEILING)")
    env_id, target_url = str(body.get("environment_id") or ""), str(body.get("target_url") or "")
    if env_id:
        get(env_id)  # 404 if the sandbox is gone
        if not re.fullmatch(r"http://app:\d{1,5}(/\S*)?", target_url):
            raise HTTPException(422, "target_url must be http://app:<port>[/path]: the application's service name on its sandbox network")
    blackbox, urls = bool(body.get("blackbox")), [str(u) for u in (body.get("target_urls") or [])][:12]
    live_host, max_conns, live_addrs = "", 0, []
    if body.get("live_target"):  # live pentest: an internet-reachable HTTPS system, no sandbox; the host joins THIS run's allow-list and nothing else does
        if env_id:
            raise HTTPException(422, "a live pentest has no sandbox")
        chk = pentest.reach(str(body["live_target"]))
        if not chk["ok"]:
            raise HTTPException(422, chk["reason"])
        live_host, blackbox, urls, max_conns, live_addrs = chk["host"], True, [f"https://{chk['host']}"], int(body.get("max_conns") or 20_000), chk["addrs"]
        regs = [*regs, live_host]
    if blackbox and not live_host and (not env_id or not urls or not all(re.fullmatch(r"http://[a-z0-9][a-z0-9_.-]*:\d{1,5}", u) for u in urls)):
        raise HTTPException(422, "a black-box run needs environment_id and target_urls like http://<service>:<port>")
    with LOCK:
        live_now = any(r.live_host and not r.destroyed and r.state == "running" for r in STRIX_RUNS.values())
        if live_now or (live_host and any(not r.destroyed and r.state == "running" for r in STRIX_RUNS.values())):  # a live pentest's firewall rule is given to every Strix container that appears (_fw_watch): it runs alone
            raise HTTPException(429, "a live pentest runs alone: no other Strix run may be active with it")
        if sum(1 for r in STRIX_RUNS.values() if not r.destroyed and r.state == "running") >= POLICY["strix_max_runs"]:
            raise HTTPException(429, f"executor is at its limit of {POLICY['strix_max_runs']} concurrent Strix run(s)")
        run = StrixRun(id=uuid.uuid4().hex[:12], label=str(body.get("label", ""))[:80], llm_env=llm_env, scan_mode=scan_mode, max_budget=max_budget,
                       timeout_minutes=timeout_minutes, registries=regs, env_id=env_id, target_url=target_url, blackbox=blackbox, target_urls=urls, live_host=live_host, max_conns=max_conns, live_addrs=live_addrs)
        STRIX_RUNS[run.id] = run
    os.makedirs(run.dir)
    run.say(f"Strix run provisioned ({image}, scan mode {scan_mode}, max budget ${max_budget:.2f}).")
    run.say("May reach through the proxy (HTTPS only, its model provider" + (" and the live target" if live_host else " and nothing else") + "): " + (", ".join(regs) or "nothing (no host allowed)") + ".")
    return strix_status(run)


@app.put("/strix-runs/{run_id}/source", dependencies=[Depends(auth)])
async def strix_upload(run_id: str, request: Request):
    run = get_strix(run_id)
    if run.has_source or run.state == "running":
        raise HTTPException(409, "source already uploaded")
    archive, size, cap = os.path.join(run.dir, "src.tar.gz"), 0, POLICY["max_source_mb"] << 20
    with open(archive, "wb") as fh:
        async for chunk in request.stream():
            size += len(chunk)
            if size > cap:
                raise HTTPException(413, f"source larger than {POLICY['max_source_mb']} MB")
            fh.write(chunk)
    src = os.path.join(run.dir, "src")
    os.mkdir(src)
    try:
        with tarfile.open(archive) as t:
            t.extractall(src, filter="data")
    except (tarfile.TarError, OSError) as e:
        raise HTTPException(422, f"bad archive: {e}")
    finally:
        os.remove(archive)
    run.has_source = True
    run.say(f"Source received ({size // 1024} KB).")
    return strix_status(run)


# ---- live pentest firewall rule (user decision 2026-12-15): Strix's attack container dials its target directly, and the VM firewall drops that ----
# For a live run, while it runs, its attack container (and only that container) may reach exactly the target's checked addresses on 443. Rules sit at the top of
# DOCKER-USER, carry the run id in a comment, and are removed when the run ends, is destroyed, or the executor starts (a crash leaves none behind).
FW_TAG = "srif-pentest-"


def _fw_rule(run_id: str, ip: str, addr: str) -> list[str]:
    return ["DOCKER-USER", "-s", ip, "-d", addr, "-p", "tcp", "--dport", "443", "-m", "comment", "--comment", FW_TAG + run_id, "-j", "ACCEPT"]


def fw_open(run: StrixRun, ip: str):
    for addr in run.live_addrs:
        r = subprocess.run(["iptables", "-I", "DOCKER-USER", "1", *_fw_rule(run.id, ip, addr)[1:]], capture_output=True, text=True)
        if r.returncode:
            run.say(f"could not open the firewall for {ip} -> {addr}:443: {r.stderr.strip()[-200:]}")
            return
    run.fw_ips.append(ip)
    run.say(f"Firewall: attack container {ip} may reach {', '.join(run.live_addrs)} on 443 for this run only.")


def fw_clear(tag: str = FW_TAG):
    """Delete every rule whose comment starts with tag (a run id appended = that run's only)."""
    out = subprocess.run(["iptables", "-S", "DOCKER-USER"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = shlex.split(line)
        if parts[:1] == ["-A"] and "--comment" in parts and parts[parts.index("--comment") + 1].startswith(tag):
            subprocess.run(["iptables", "-D", *parts[1:]], capture_output=True)


def _fw_watch(run: StrixRun):
    """While the live run is going, give each attack container that appears its rule. One live run at a time (strix_max_runs), so any such container is this run's."""
    while run.state == "running" and not run.destroyed:
        for cid in subprocess.run(["docker", "ps", "-q", "--filter", f"ancestor={POLICY['strix_image']}"], capture_output=True, text=True).stdout.split():
            ip = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid], capture_output=True, text=True).stdout.split()
            if ip and ip[0] not in run.fw_ips:
                fw_open(run, ip[0])
        time.sleep(1)


STRIX_RUNNER_IMAGE = _env("EXEC_STRIX_RUNNER_IMAGE", "srif-strix:1.8.0")  # built once on this VM from api/Dockerfile.strix; see the VM Runbook


def _drop_pentest_net(run: StrixRun):
    if run.live_host:
        subprocess.run(["docker", "network", "rm", f"srif-pt-{run.id}"], capture_output=True)


def _run_strix_subprocess(run: StrixRun, instr_path: str, t: int):
    """Run Strix as its own container (not a bare subprocess): its dependencies never touch the executor's own image, and it
    still reaches the same Docker socket the executor has, to manage its own further sandbox container."""
    container = f"srif-strix-{run.id}"
    outdir = os.path.join(run.dir, "run")
    os.makedirs(outdir, exist_ok=True)
    proxy = f"http://{run.id}:{run.proxy_secret}@{POLICY['proxy_host']}:{POLICY['proxy_port']}"
    src = os.path.join(run.dir, "src")  # mounted at its own host path: Strix passes its target path on to the HOST's Docker for its own sandbox
    live = bool(run.env_id)
    # live (DSARI): the wrapper sits on the sandbox's internal network (to reach the app by name) and, added below, the default bridge (only to
    # reach the build proxy, its one route out); STRIX_DOCKER_SANDBOX_NETWORK puts Strix's own attack sandbox on the internal network ONLY.
    net = f"{get(run.env_id).project}_sbx" if live else ""
    cmd = ["docker", "create" if live else "run", *([] if live else ["--rm"]), *(["--network", net] if live else []), "--name", container, "-v", "/var/run/docker.sock:/var/run/docker.sock",
           *([] if run.blackbox else ["-v", f"{src}:{src}"]), "-v", f"{instr_path}:/workspace/instruction.txt:ro",
           "-v", f"{outdir}:/workspace/run", "-w", "/workspace/run"]
    for k, v in run.llm_env.items():
        cmd += ["-e", f"{k}={v}"]
    if run.registries:  # its one configured model-provider host, through the same build proxy; nothing to set when there is nothing to allow
        for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            cmd += ["-e", f"{var}={proxy}"]
    if live:
        cmd += ["-e", f"STRIX_DOCKER_SANDBOX_NETWORK={net}"]
    elif run.live_host:  # live pentest: the attack container gets its own throwaway network, so Docker's own resolver can look the target's name up (the default bridge has none)
        net = f"srif-pt-{run.id}"
        subprocess.run(["docker", "network", "create", "--label", "srif.managed=true", net], capture_output=True)
        cmd += ["-e", f"STRIX_DOCKER_SANDBOX_NETWORK={net}"]
    cmd += ["-e", f"STRIX_IMAGE={POLICY['strix_image']}", "-e", "STRIX_TELEMETRY=0",
            STRIX_RUNNER_IMAGE, "-n", *([] if run.blackbox else ["--target", src]), *[x for u in (run.target_urls if run.blackbox else [run.target_url] if live else []) for x in ("--target", u)], "--instruction-file", "/workspace/instruction.txt",
            "--scan-mode", run.scan_mode, "--max-budget", str(run.max_budget), "--max-turns", "150"]
    if live:
        for step in (cmd, ["docker", "network", "connect", "bridge", container]):
            r = subprocess.run(step, capture_output=True, text=True)
            if r.returncode:
                subprocess.run(["docker", "rm", "-f", container], capture_output=True)
                run.say(f"could not set up Strix's container on the sandbox network: {(r.stderr or r.stdout).strip()[-400:]}")
                return 125
        cmd = ["docker", "start", "-a", container]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    out: list[str] = []
    reader = threading.Thread(target=lambda: out.extend(p.stdout), daemon=True)
    reader.start()
    end = time.time() + t
    while p.poll() is None:
        if run.destroyed or time.time() > end:
            subprocess.run(["docker", "kill", container], capture_output=True)
            p.wait()
            reader.join(5)
            run.say("stopped: " + ("environment destroyed" if run.destroyed else f"exceeded the {t // 60} minute limit"))
            if live:
                subprocess.run(["docker", "rm", "-f", container], capture_output=True)
            subprocess.run(["sh", "-c", f"docker rm -f $(docker ps -aq --filter ancestor={POLICY['strix_image']}) 2>/dev/null"], capture_output=True)  # its attack container too: the network cannot go while it is on it
            _drop_pentest_net(run)
            return 1
        time.sleep(1)
    reader.join(5)
    text = "".join(out)
    if text.strip():
        run.say(text.strip()[-20_000:])
    if live:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    _drop_pentest_net(run)
    return p.returncode


def _run_strix(run: StrixRun):
    run.say("Step strix started.")
    try:
        instr = os.path.join(run.dir, "instruction.txt")
        with open(instr, "w") as fh:
            fh.write(run.instruction)
        if run.live_host:
            threading.Thread(target=_fw_watch, args=(run,), daemon=True).start()
        try:
            rc = _run_strix_subprocess(run, instr, run.timeout_minutes * 60)
        finally:
            fw_clear(FW_TAG + run.id)
        run.exit_code = rc
        found = None
        for name in ("run.json",):
            for rootd, _, files in os.walk(os.path.join(run.dir, "run", "strix_runs")):
                if name in files:
                    found = os.path.join(rootd, name)
        if found:
            with open(found, errors="replace") as fh:
                run.report = json.load(fh)
            base, total = os.path.dirname(found), 0
            for rootd, _, files in os.walk(base):
                for fn in sorted(files):
                    if fn.endswith((".md", ".csv")) and total < 200_000 and len(run.files) < 60:
                        with open(os.path.join(rootd, fn), errors="replace") as fh:
                            txt = fh.read(25_000)
                        run.files[os.path.relpath(os.path.join(rootd, fn), base)] = txt
                        total += len(txt)
        run.state = "ok" if rc == 0 or (rc == 2 and run.report) else "failed"
        if run.state == "failed" and not run.error:
            run.error = f"strix exited {rc}" + ("" if run.report else " with no run.json produced")
        run.say(f"Step strix finished (exit {rc}).")
    except Exception as e:
        run.state, run.error = "failed", str(e)[:1000]
        run.say(f"Step strix failed: {run.error}")


@app.post("/strix-runs/{run_id}/start", status_code=202, dependencies=[Depends(auth)])
def strix_start(run_id: str, body: dict):
    run = get_strix(run_id)
    if not run.has_source and not run.blackbox:
        raise HTTPException(409, "upload the source first")
    with LOCK:
        if run.state == "running":
            raise HTTPException(409, "already running")
        run.state = "running"
    run.instruction = str(body.get("instruction", ""))[:20_000]
    threading.Thread(target=_run_strix, args=(run,), daemon=True).start()
    return strix_status(run)


@app.get("/strix-runs/{run_id}", dependencies=[Depends(auth)])
def strix_read(run_id: str):
    return strix_status(get_strix(run_id))


@app.get("/strix-runs/{run_id}/report", dependencies=[Depends(auth)])
def strix_get_report(run_id: str):
    run = get_strix(run_id)
    return {"report": run.report, "files": run.files, "log": run.log, "egress": {"allowed_registries": run.registries, "requests": run.egress}}


@app.delete("/strix-runs/{run_id}", dependencies=[Depends(auth)])
def strix_delete(run_id: str):
    run = get_strix(run_id)
    run.destroyed = True
    fw_clear(FW_TAG + run.id)
    shutil.rmtree(run.dir, ignore_errors=True)
    STRIX_RUNS.pop(run.id, None)
    # Strix manages its own container; it cleans up after itself on a normal exit. Best effort for a killed run: remove any
    # container still using Strix's own pinned image. The filter needs the full reference with its tag: the bare repository name matches nothing
    # (found 2026-12-15: a killed run's sandbox kept running after the run was deleted). Known gap: a run that used a different image tag.
    if not any(r.state == "running" and not r.destroyed for r in STRIX_RUNS.values()):  # the sweep is by image, so it would also remove the sandbox of a run still going (parallel reads, 2026-12-18)
        out = subprocess.run(["docker", "ps", "-aq", "--filter", f"ancestor={POLICY['strix_image']}"], capture_output=True, text=True).stdout
        for cid in out.split():
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    return {"destroyed": run.id}


def registry_check(url: str, username: str, token: str, images: bool) -> tuple[str, str]:
    """(status, detail) for a registry, as seen from this VM: the network path that builds and pulls actually use.
    Statuses: connected, auth_failed, credentials_required, blocked, not_reachable, private_address, error."""
    import httpx
    from urllib.parse import urlparse
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        return "error", "an https:// URL is required"
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(u.hostname, u.port or 443, type=socket.SOCK_STREAM)}
    except OSError:
        return "not_reachable", "does not resolve from the execution VM"
    private = [a for a in addrs if not ipaddress.ip_address(a.split("%")[0]).is_global]
    auth = (username or "token", token) if token else None
    try:
        with httpx.Client(timeout=12, follow_redirects=False) as c:
            if MIRROR_MARK in url:  # a virtual registry has no base page: ask it for one well-known file
                r = c.get(url.rstrip("/") + "/junit/junit/4.13.2/junit-4.13.2.pom", headers={"Deploy-Token": token} if token else {}, timeout=40, follow_redirects=True)
                return ("connected", "serves public libraries (junit found)") if r.status_code == 200 else \
                    ("auth_failed" if token else "credentials_required", f"refused ({r.status_code})") if r.status_code in (401, 403, 404) else ("error", f"answered {r.status_code}")
            if DP_MARK in url:  # the container dependency proxy has its own token service
                r = c.get(f"https://{u.netloc}/jwt/auth", params={"service": "dependency_proxy", "scope": f"repository:{u.path.split(DP_MARK)[0].strip('/')}{DP_MARK}/alpine:pull"}, auth=auth)
                return ("connected", "dependency proxy accepted the token") if r.status_code == 200 else \
                    ("auth_failed" if token else "credentials_required", f"dependency proxy refused ({r.status_code})")
            if images:  # Docker registry API: /v2/ answers 401 with where to get a token
                r = c.get(f"https://{u.netloc}/v2/")
                if r.status_code == 401 and "bearer" in r.headers.get("www-authenticate", "").lower():
                    params = dict(re.findall(r'(\w+)="([^"]*)"', r.headers["www-authenticate"]))
                    r = c.get(params.pop("realm", ""), params=params, auth=auth)
            else:
                r = c.get(url, auth=auth)
    except httpx.HTTPError as e:
        return "not_reachable", f"no answer ({type(e).__name__}); firewall?"
    text = r.text[:300]
    if private:
        return "private_address", f"private address {', '.join(sorted(private))}; the build proxy refuses it"
    if "not allowed access" in text or "firewall" in text.lower():
        return "blocked", f"refused by the registry's firewall ({r.status_code})"
    if r.status_code in (401, 403):
        return ("auth_failed", f"credentials refused ({r.status_code})") if auth else ("credentials_required", f"needs credentials ({r.status_code})")
    if r.status_code == 404:  # GitLab and others answer 404, not 401, for private content without credentials
        if not auth:
            return "credentials_required", "404: private, or wrong path"
        return "connected", "credentials accepted (base URL answers 404)"
    if r.status_code < 400:
        return "connected", f"{'authenticated' if auth else 'anonymous access works'} ({r.status_code})"
    return "error", f"answered {r.status_code}"


@app.post("/registry-check", dependencies=[Depends(auth)])
def check_registry(body: dict):
    st, detail = registry_check(str(body.get("url", ""))[:500], str(body.get("username", ""))[:200], str(body.get("token", ""))[:4000], bool(body.get("images")))
    return {"status": st, "detail": detail}


@app.get("/health")
def health():
    return {"ok": True, "environments": len(ENVS)}
