"""Execution plan for a dynamic assessment, and the controller policy that validates it (MVP Phase 2, spec 5.3 and 5.4).

A plan is data, never commands to a shell. It is produced by a preparer (deterministic today, a model later) and is
validated twice: in SRIF before it is sent, and in the executor, which is authoritative. Anything not in the schema is
rejected, so a plan cannot ask for privileged mode, volumes, host ports, host networking or extra capabilities.
Resource limits and timeouts are policy, set by the executor, and never read from the plan.

Plan shape:
  {"app": {"build": {"dockerfile": "Dockerfile"} | "image": "...", "port": 8080, "env": {...}, "health_path": "/", "depends_on": ["db"],
           "http": true | false (false for a batch job or worker with no web server: port and health_path are ignored), "stay_seconds": 20,
           "exposed": true | false (reachable from outside in production; default true. An internal-only service is false: it runs but is not attacked or probed on its own)},
   "services": [{"name": "db", "image": "postgres:16", "env": {...}, "command": ["postgres", "-c", "fsync=off"], "healthcheck": ["pg_isready", "-U", "app"], "depends_on": ["other-service"],
                 "entrypoint": ["/bin/sh", "/init/start.sh"], "user": "root" | "1000" | "app:app",
                 "files": [{"from": "support-repo/init-scripts/postgres", "to": "/docker-entrypoint-initdb.d"}]}],
              (files: copied into the service BEFORE it starts, from a supporting repository the application names; read from there only, never from the host)
   "siblings": [{"name": "decision-engine", "repository": "group/decision-engine", "build": {"dockerfile": "Dockerfile"}, "port": 8081, "env": {...}, "health_path": "/", "depends_on": ["db"]}]
              (other repositories of the same application, built from source and run beside the app; at most 10),
   "setup": [{"service": "app", "command": ["./migrate.sh"]}],
   "tests": [{"name": "home page", "method": "GET", "path": "/", "expect_status": 200}, {"name": "stays running", "type": "process"}],
   "unknowns": ["what the preparer could not establish"]}
"""
import re

NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}(:[A-Za-z0-9._-]{1,64})?(@sha256:[a-f0-9]{64})?$")
REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)+$")
DOCKERFILE = re.compile(r"^(?!/)(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$")
PATH = re.compile(r"^/[\x21-\x7e]{0,500}$")  # printable, no spaces
METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
RESERVED = {"app", "probe"}
USER = re.compile(r"^([a-z_][a-z0-9_-]{0,31}|[0-9]{1,6})(:([a-z_][a-z0-9_-]{0,31}|[0-9]{1,6}))?$")
FILE_FROM = re.compile(r"^(?!/)(?!.*(^|/)\.\.(/|$))[A-Za-z0-9._ -]+(/[A-Za-z0-9._ -]+)*$")  # supporting repository name, then a path inside it
FILE_TO = re.compile(r"^/(?!.*(^|/)\.\.(/|$))[A-Za-z0-9._/-]{1,200}$")
FILE_TO_DENIED = ("/proc", "/sys", "/dev", "/var/run/docker.sock", "/run/docker.sock")

# Supporting-service images the controller will pull. Prefix match on the repository part (before the tag).
DEFAULT_ALLOWED_IMAGES = ("postgres", "mysql", "mariadb", "mongo", "redis", "rabbitmq", "memcached", "bitnami/kafka", "apache/kafka", "apachepulsar/pulsar",
                          "mcr.microsoft.com/mssql/server", "minio/minio", "quay.io/keycloak/keycloak")
DEFAULT_HEALTH = {"postgres": ["pg_isready"], "mysql": ["mysqladmin", "ping", "-h", "localhost"], "mariadb": ["healthcheck.sh", "--connect"],
                  "redis": ["redis-cli", "ping"], "mongo": ["mongosh", "--quiet", "--eval", "db.runCommand({ping:1})"],
                  "rabbitmq": ["rabbitmq-diagnostics", "-q", "ping"], "pulsar": ["curl", "-sf", "http://localhost:8080/admin/v2/brokers/health"]}
LIMITS = {"siblings": 10, "services": 10, "files": 20, "setup": 30, "tests": 30, "env": 50, "argv": 30, "arg_len": 1000, "env_len": 2000, "unknowns": 30}


def _repo(image: str) -> str:
    """Image reference without tag or digest (a registry port such as host:5000/x is kept)."""
    head, _, last = image.split("@")[0].rpartition("/")
    return (head + "/" if head else "") + last.split(":")[0]


def image_allowed(image: str, allowed=DEFAULT_ALLOWED_IMAGES) -> bool:
    r = _repo(image)
    return any(r == a or r == f"library/{a}" or r == f"docker.io/{a}" or r == f"docker.io/library/{a}" for a in allowed)


def default_health(image: str) -> list[str]:
    return DEFAULT_HEALTH.get(_repo(image).split("/")[-1], [])


def _keys(d, allowed: set, where: str, errs: list) -> bool:
    if not isinstance(d, dict):
        errs.append(f"{where} must be an object")
        return False
    extra = set(d) - allowed
    if extra:
        errs.append(f"{where}: fields not allowed: {', '.join(sorted(extra))}")
    return True


def _files(v, where: str, errs: list) -> list[dict]:
    """Files copied into a service before it starts: {"from": "<supporting repository>/<path>", "to": "/absolute/path"}. The source can only be an uploaded supporting
    repository (the executor checks it exists), never a host path; the target cannot be a device, process or Docker socket path."""
    if not v:
        return []
    if not isinstance(v, list) or len(v) > LIMITS["files"]:
        errs.append(f"{where} must be a list of at most {LIMITS['files']}")
        return []
    out = []
    for i, f in enumerate(v):
        if not _keys(f, {"from", "to"}, f"{where}[{i}]", errs):
            continue
        src, dst = f.get("from"), f.get("to")
        if not (isinstance(src, str) and FILE_FROM.match(src)):
            errs.append(f"{where}[{i}].from must be '<supporting repository>/<path inside it>' with no '..' and no leading '/'")
        elif not (isinstance(dst, str) and FILE_TO.match(dst) and not any(dst == d or dst.startswith(d + "/") for d in FILE_TO_DENIED)):
            errs.append(f"{where}[{i}].to must be an absolute path (not /proc, /sys, /dev or a Docker socket)")
        else:
            out.append({"from": src, "to": dst})
    return out


def _argv(v, where: str, errs: list) -> list[str]:
    if not (isinstance(v, list) and v and len(v) <= LIMITS["argv"] and all(isinstance(a, str) and 0 < len(a) <= LIMITS["arg_len"] and "\x00" not in a for a in v)):
        errs.append(f"{where} must be a list of 1 to {LIMITS['argv']} non-empty strings (an argument list, not a shell string)")
        return []
    return list(v)


def _env(v, where: str, errs: list) -> dict:
    if v is None:
        return {}
    if not isinstance(v, dict) or len(v) > LIMITS["env"]:
        errs.append(f"{where} must be an object of at most {LIMITS['env']} variables")
        return {}
    out = {}
    for k, val in v.items():
        if not ENV_KEY.match(str(k)) or not isinstance(val, (str, int, float, bool)) or len(str(val)) > LIMITS["env_len"]:
            errs.append(f"{where}.{k}: bad name or value")
        else:
            out[k] = str(val).lower() if isinstance(val, bool) else str(val)
    return out


def _app_spec(app: dict, names: set, w: str, errs: list, sibling: bool = False, partial: bool = False) -> dict:
    """The part of a plan that describes something built from source and run: the application, or a sibling service built from another repository.
    partial: a sibling's build and port may still be missing (SRIF fills them from that repository before the plan goes to the executor)."""
    a: dict = {}
    if sibling:
        if "build" in app:
            if _keys(app["build"], {"dockerfile"}, f"{w}.build", errs):
                df = app["build"].get("dockerfile", "Dockerfile")
                if not isinstance(df, str) or not DOCKERFILE.match(df):
                    errs.append(f"{w}.build.dockerfile must be a relative path inside the repository")
                a["build"] = {"dockerfile": df}
        elif not partial:
            errs.append(f"{w} needs build.dockerfile")
    elif ("build" in app) == ("image" in app):
        errs.append("app needs exactly one of build or image")
    if not sibling and "build" in app:
        if _keys(app["build"], {"dockerfile"}, "app.build", errs):
            df = app["build"].get("dockerfile", "Dockerfile")
            if not isinstance(df, str) or not DOCKERFILE.match(df):
                errs.append("app.build.dockerfile must be a relative path inside the repository")
            a["build"] = {"dockerfile": df}
    elif not sibling and "image" in app:
        if not isinstance(app["image"], str) or not IMAGE.match(app["image"]):
            errs.append("app.image is not a valid image reference")
        a["image"] = app["image"]
    http = app.get("http", True)
    if not isinstance(http, bool):
        errs.append(f"{w}.http must be true or false")
        http = True
    exposed = app.get("exposed", True)
    if not isinstance(exposed, bool):
        errs.append(f"{w}.exposed must be true or false")
        exposed = True
    stay = app.get("stay_seconds", 20)
    if not isinstance(stay, int) or isinstance(stay, bool) or not 5 <= stay <= 120:
        errs.append(f"{w}.stay_seconds must be a number from 5 to 120")
        stay = 20
    port = app.get("port")
    good = isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    if http and not good and not (sibling and partial and port is None):
        errs.append(f"{w}.port must be a number from 1 to 65535")
    elif not http:
        port = port if good else 0
    hp = app.get("health_path", "/")
    if not isinstance(hp, str) or not PATH.match(hp):
        errs.append(f"{w}.health_path must start with / and contain no spaces")
    deps = app.get("depends_on") or []
    if not isinstance(deps, list) or any(d not in names for d in deps):
        errs.append(f"{w}.depends_on may only name supporting services{' or siblings' if not sibling else ''} in this plan")
        deps = []
    a.update(port=port, health_path=hp, depends_on=list(deps), env=_env(app.get("env"), f"{w}.env", errs), http=http, stay_seconds=stay, exposed=exposed)
    return a


def validate(plan, allowed_images=DEFAULT_ALLOWED_IMAGES, repositories=None, partial=False) -> tuple[dict, list[str]]:
    """Return (normalised plan, errors). The plan may be executed only if errors is empty."""
    errs: list[str] = []
    if not _keys(plan, {"app", "services", "siblings", "setup", "tests", "unknowns"}, "plan", errs):
        return {}, errs
    out: dict = {"services": [], "siblings": [], "setup": [], "tests": [], "unknowns": []}

    services = plan.get("services") or []
    if not isinstance(services, list) or len(services) > LIMITS["services"]:
        errs.append(f"services must be a list of at most {LIMITS['services']}")
        services = []
    names = set()
    for i, s in enumerate(services):
        w = f"services[{i}]"
        raw = []
        if isinstance(s, dict) and "depends_on" in s:  # which of the other supporting services this one waits for; checked against the plan after the loop (a name that is not there is dropped, not refused)
            raw = s["depends_on"] if isinstance(s["depends_on"], list) else []
            s = {k: v for k, v in s.items() if k != "depends_on"}
        if not _keys(s, {"name", "image", "env", "healthcheck", "command", "entrypoint", "user", "files"}, w, errs):
            continue
        n, img = s.get("name", ""), s.get("image", "")
        if not isinstance(n, str) or not NAME.match(n) or n in RESERVED or n in names:
            errs.append(f"{w}.name must be unique, lower-case, and not 'app' or 'probe'")
        if not isinstance(img, str) or not IMAGE.match(img):
            errs.append(f"{w}.image is not a valid image reference")
        elif not image_allowed(img, allowed_images):
            errs.append(f"{w}.image {img} is not on the supporting-service allow-list")
        names.add(n)
        hc = _argv(s["healthcheck"], f"{w}.healthcheck", errs) if s.get("healthcheck") else default_health(str(img))
        cmd = _argv(s["command"], f"{w}.command", errs) if s.get("command") else []
        ep = _argv(s["entrypoint"], f"{w}.entrypoint", errs) if s.get("entrypoint") else []
        user = s.get("user", "")
        if user and not (isinstance(user, str) and USER.match(user)):
            errs.append(f"{w}.user must be a user name or number (optionally name:group)")
            user = ""
        files = _files(s.get("files"), f"{w}.files", errs)
        out["services"].append({"name": n, "image": img, "env": _env(s.get("env"), f"{w}.env", errs), "healthcheck": hc, "command": cmd, "entrypoint": ep, "user": user, "files": files,
                                "depends_on": [d for d in raw if isinstance(d, str)]})

    for sv in out["services"]:
        sv["depends_on"] = [d for d in dict.fromkeys(sv["depends_on"]) if d in names and d != sv["name"]]
    graph = {sv["name"]: sv["depends_on"] for sv in out["services"]}

    def cyclic(n, seen=()):
        return n in seen or any(cyclic(d, seen + (n,)) for d in graph.get(n, []))
    if any(cyclic(n) for n in graph):
        errs.append("services: depends_on has a cycle")
    sibs = plan.get("siblings") or []
    if not isinstance(sibs, list) or len(sibs) > LIMITS["siblings"]:
        errs.append(f"siblings must be a list of at most {LIMITS['siblings']}")
        sibs = []
    sib_names: set = set()
    for i, sb in enumerate(sibs):
        w = f"siblings[{i}]"
        if not _keys(sb, {"name", "repository", "build", "port", "env", "health_path", "depends_on", "http", "stay_seconds", "exposed"}, w, errs):
            continue
        n, repo = sb.get("name", ""), sb.get("repository", "")
        if not isinstance(n, str) or not NAME.match(n) or n in RESERVED or n in names or n in sib_names:
            errs.append(f"{w}.name must be unique, lower-case, and not 'app' or 'probe'")
        if not isinstance(repo, str) or not REPO.match(repo) or len(repo) > 200:
            errs.append(f"{w}.repository must be a GitLab project path such as group/project")
        elif repositories is not None and repo not in repositories:
            errs.append(f"{w}.repository {repo} is not a repository of this application")
        spec = _app_spec(sb, names | sib_names, w, errs, sibling=True, partial=partial)
        out["siblings"].append({"name": n, "repository": repo, **spec})
        sib_names.add(n)

    app = plan.get("app")
    if _keys(app, {"build", "image", "port", "env", "health_path", "depends_on", "http", "stay_seconds", "exposed"}, "app", errs):
        out["app"] = _app_spec(app, names | sib_names, "app", errs)

    for key, limit in (("setup", LIMITS["setup"]), ("tests", LIMITS["tests"]), ("unknowns", LIMITS["unknowns"])):
        if not isinstance(plan.get(key) or [], list) or len(plan.get(key) or []) > limit:
            errs.append(f"{key} must be a list of at most {limit}")
    for i, st in enumerate(plan.get("setup") or [] if isinstance(plan.get("setup"), list) else []):
        w = f"setup[{i}]"
        if _keys(st, {"service", "command"}, w, errs):
            if st.get("service") not in names | {"app"}:
                errs.append(f"{w}.service must be app or a supporting service")
            out["setup"].append({"service": st.get("service"), "command": _argv(st.get("command"), f"{w}.command", errs)})
    for i, t in enumerate(plan.get("tests") or [] if isinstance(plan.get("tests"), list) else []):
        w = f"tests[{i}]"
        if isinstance(t, dict) and t.get("type") == "process":  # the process is still running at the end: for applications with no web server
            if _keys(t, {"name", "type"}, w, errs):
                out["tests"].append({"name": str(t.get("name") or "Process stays running")[:100], "type": "process"})
            continue
        if _keys(t, {"name", "method", "path", "expect_status", "body_contains", "service"}, w, errs):
            m, p, es = str(t.get("method", "GET")).upper(), t.get("path", ""), t.get("expect_status")
            if m not in METHODS:
                errs.append(f"{w}.method must be one of {', '.join(sorted(METHODS))}")
            if not isinstance(p, str) or not PATH.match(p):
                errs.append(f"{w}.path must start with / and contain no spaces")
            if es is not None and not (isinstance(es, int) and 100 <= es <= 599):
                errs.append(f"{w}.expect_status must be an HTTP status")
            bc = t.get("body_contains")
            if bc is not None and (not isinstance(bc, str) or len(bc) > 200):
                errs.append(f"{w}.body_contains must be text of at most 200 characters")
            sv = t.get("service", "app")
            if sv != "app" and sv not in sib_names:
                errs.append(f"{w}.service must be app or a sibling of this plan")
                sv = "app"
            out["tests"].append({"name": str(t.get("name") or f"{m} {p}")[:100], "method": m, "path": p, "expect_status": es, "body_contains": bc, "service": sv})
    probed = {t.get("service", "app") for t in out["tests"] if t.get("type") != "process"}
    for sb in out["siblings"]:  # every exposed HTTP service is an entry point: it must answer, not only the app
        if sb.get("exposed", True) and sb.get("http", True) and sb.get("port") and sb["name"] not in probed and not partial:
            out["tests"].append({"name": f"{sb['name']} answers", "method": "GET", "path": sb.get("health_path", "/"), "expect_status": None, "body_contains": None, "service": sb["name"]})
    if out.get("app") and not out["app"].get("http", True) and not out["tests"]:
        out["tests"] = [{"name": "Process stays running", "type": "process"}]
    out["unknowns"] = [str(u)[:300] for u in (plan.get("unknowns") or []) if isinstance(plan.get("unknowns"), list)]
    return out, errs


HOST = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def hosts(value) -> tuple[list[str], list[str]]:
    """Registry allow-list: host names, or *.domain for its subdomains. No IP addresses, ports, paths or bare wildcards."""
    items = value if isinstance(value, list) else re.split(r"[\s,]+", str(value or ""))
    out, errs = [], []
    for h in (str(i).strip().lower().rstrip(".") for i in items):
        if not h:
            continue
        if not HOST.match(h) or len(h) > 253:
            errs.append(f"{h[:80]} is not a host name (use e.g. repo1.maven.org or *.example.com)")
        elif h not in out:
            out.append(h)
    if len(out) > 50:
        errs.append("at most 50 registries")
    return out, errs


def host_allowed(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == a or (a.startswith("*.") and host.endswith(a[1:])) for a in allowed)


# ---- base images (Dockerfile FROM and friends) ----
# The Docker daemon pulls base images itself, outside the build proxy, so the executor pulls them first, but only those on this
# allow-list, and builds without pulling. Entries are full references: registry/path, or registry/path/* for everything under it.
DEFAULT_BASE_IMAGES = "docker.io/library/*"
PATTERN = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(:\d{1,5})?(/[a-z0-9._-]+)+(/\*)?$|^([a-z0-9-]+\.)+[a-z]{2,63}(:\d{1,5})?/\*$")
DOCKER_HUB = {"docker.io", "index.docker.io", "registry-1.docker.io"}


def image_ref(image: str) -> str:
    """registry/path of an image reference, without tag or digest; Docker Hub short names expanded (node -> docker.io/library/node)."""
    name = image.split("@")[0].lower()
    head, _, last = name.rpartition("/")
    name = (head + "/" if head else "") + last.split(":")[0]
    first = name.split("/")[0]
    if "/" not in name:
        return f"docker.io/library/{name}"
    if "." in first or ":" in first or first == "localhost":
        reg, rest = name.split("/", 1)
        return f"docker.io/{rest}" if reg in DOCKER_HUB else name
    return f"docker.io/{name}"


def image_patterns(value) -> tuple[list[str], list[str]]:
    """Base-image allow-list: docker.io/library/*, registry.example.com/group/*, or one image such as docker.io/bitnami/kafka."""
    items = value if isinstance(value, list) else re.split(r"[\s,]+", str(value or ""))
    out, errs = [], []
    for p in (str(i).strip().lower() for i in items):
        if not p:
            continue
        if not PATTERN.match(p) or len(p) > 255:
            errs.append(f"{p[:80]} is not a registry path (use e.g. docker.io/library/* or registry.example.com/group/image)")
        elif p not in out:
            out.append(p)
    if len(out) > 50:
        errs.append("at most 50 base-image entries")
    return out, errs


def base_image_allowed(image: str, patterns: list[str]) -> bool:
    ref = image_ref(image)
    return any(ref == p or (p.endswith("/*") and ref.startswith(p[:-1])) for p in patterns)


def pattern_within(p: str, ceiling: list[str]) -> bool:
    return any(p == c or (c.endswith("/*") and p.startswith(c[:-1])) for c in ceiling)


SYNTAX = re.compile(r"(?im)^[ \t]*#[ \t]*syntax[ \t]*=.*\n?")
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+][^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)")


def _subst(s: str, args: dict) -> str | None:
    def one(m):
        name, default = m.group(1) or m.group(2), m.group(0)
        if name in args and args[name] is not None:
            return args[name]
        d = re.match(r"\$\{[^:}]+:?-([^}]*)\}", default)
        if d:
            return d.group(1)
        raise KeyError(name)
    try:
        return _VAR.sub(one, s)
    except KeyError:
        return None


def dockerfile_images(text: str) -> tuple[list[str], list[str]]:
    """Every image a Dockerfile makes the daemon fetch (FROM, COPY --from, RUN --mount from=), with build-arg defaults applied,
    plus refusals for what would reach outside the proxy. Returns (images, errors). Run on the Dockerfile after the syntax line is removed."""
    lines = re.sub(r"\\[ \t]*\r?\n", " ", text).splitlines()
    args: dict = {}
    stages: set[str] = set()
    images: list[str] = []
    errs: list[str] = []
    seen_from = False

    def use(ref: str, where: str):
        r = _subst(ref, args)
        if r is None or not r or "$" in r:
            errs.append(f"{where}: image {ref} depends on a build argument without a default; SRIF does not set build arguments")
        elif r.lower() in stages or r.isdigit() or r.lower() == "scratch":
            pass
        elif not IMAGE.match(r.lower()):
            errs.append(f"{where}: {r[:100]} is not an image reference")
        elif r not in images:
            images.append(r)

    for n, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        word, _, rest = line.partition(" ")
        word = word.upper()
        if word == "ARG" and not seen_from:
            for name, eq, val in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)(=?)(\"[^\"]*\"|'[^']*'|\S*)", rest):
                args[name] = val.strip("\"'") if eq else None
        elif word == "FROM":
            seen_from = True
            parts = [p for p in rest.split() if not p.startswith("--")]
            if not parts:
                errs.append(f"line {n}: FROM without an image")
                continue
            use(parts[0], f"line {n}")
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages.add(parts[2].lower())
        elif word in ("COPY", "ADD", "RUN"):
            for m in re.finditer(r"--from=(\S+)", rest):
                use(m.group(1).strip("\"'"), f"line {n}")
            for m in re.finditer(r"--mount=(\S+)", rest):
                f = re.search(r"(?:^|,)from=([^,]+)", m.group(1))
                if f:
                    use(f.group(1), f"line {n}")
            if re.search(r"--network=host|--security=insecure", rest):
                errs.append(f"line {n}: RUN --network=host and --security=insecure are not allowed")
            if word == "ADD" and re.search(r"(?i)(^|\s)(\S+://|git@)", re.sub(r"--\S+", "", rest)):
                errs.append(f"line {n}: ADD from a URL or git repository is fetched by the Docker daemon outside the proxy; download it in a RUN step instead")
    return images, errs
