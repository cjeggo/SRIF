"""Execution plan for a dynamic assessment, and the controller policy that validates it (MVP Phase 2, spec 5.3 and 5.4).

A plan is data, never commands to a shell. It is produced by a preparer (deterministic today, a model later) and is
validated twice: in SRIF before it is sent, and in the executor, which is authoritative. Anything not in the schema is
rejected, so a plan cannot ask for privileged mode, volumes, host ports, host networking or extra capabilities.
Resource limits and timeouts are policy, set by the executor, and never read from the plan.

Plan shape:
  {"app": {"build": {"dockerfile": "Dockerfile"} | "image": "...", "port": 8080, "env": {...}, "health_path": "/", "depends_on": ["db"]},
   "services": [{"name": "db", "image": "postgres:16", "env": {...}, "healthcheck": ["pg_isready", "-U", "app"]}],
   "setup": [{"service": "app", "command": ["./migrate.sh"]}],
   "tests": [{"name": "home page", "method": "GET", "path": "/", "expect_status": 200}],
   "unknowns": ["what the preparer could not establish"]}
"""
import re

NAME = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}(:[A-Za-z0-9._-]{1,64})?(@sha256:[a-f0-9]{64})?$")
DOCKERFILE = re.compile(r"^(?!/)(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$")
PATH = re.compile(r"^/[\x21-\x7e]{0,500}$")  # printable, no spaces
METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
RESERVED = {"app", "probe"}

# Supporting-service images the controller will pull. Prefix match on the repository part (before the tag).
DEFAULT_ALLOWED_IMAGES = ("postgres", "mysql", "mariadb", "mongo", "redis", "rabbitmq", "memcached", "bitnami/kafka", "apache/kafka",
                          "mcr.microsoft.com/mssql/server", "minio/minio", "quay.io/keycloak/keycloak")
DEFAULT_HEALTH = {"postgres": ["pg_isready"], "mysql": ["mysqladmin", "ping", "-h", "localhost"], "mariadb": ["healthcheck.sh", "--connect"],
                  "redis": ["redis-cli", "ping"], "mongo": ["mongosh", "--quiet", "--eval", "db.runCommand({ping:1})"],
                  "rabbitmq": ["rabbitmq-diagnostics", "-q", "ping"]}
LIMITS = {"services": 6, "setup": 10, "tests": 30, "env": 50, "argv": 30, "arg_len": 1000, "env_len": 2000, "unknowns": 30}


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


def validate(plan, allowed_images=DEFAULT_ALLOWED_IMAGES) -> tuple[dict, list[str]]:
    """Return (normalised plan, errors). The plan may be executed only if errors is empty."""
    errs: list[str] = []
    if not _keys(plan, {"app", "services", "setup", "tests", "unknowns"}, "plan", errs):
        return {}, errs
    out: dict = {"services": [], "setup": [], "tests": [], "unknowns": []}

    services = plan.get("services") or []
    if not isinstance(services, list) or len(services) > LIMITS["services"]:
        errs.append(f"services must be a list of at most {LIMITS['services']}")
        services = []
    names = set()
    for i, s in enumerate(services):
        w = f"services[{i}]"
        if not _keys(s, {"name", "image", "env", "healthcheck"}, w, errs):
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
        out["services"].append({"name": n, "image": img, "env": _env(s.get("env"), f"{w}.env", errs), "healthcheck": hc})

    app = plan.get("app")
    if _keys(app, {"build", "image", "port", "env", "health_path", "depends_on"}, "app", errs):
        a: dict = {}
        if ("build" in app) == ("image" in app):
            errs.append("app needs exactly one of build or image")
        if "build" in app:
            if _keys(app["build"], {"dockerfile"}, "app.build", errs):
                df = app["build"].get("dockerfile", "Dockerfile")
                if not isinstance(df, str) or not DOCKERFILE.match(df):
                    errs.append("app.build.dockerfile must be a relative path inside the repository")
                a["build"] = {"dockerfile": df}
        elif "image" in app:
            if not isinstance(app["image"], str) or not IMAGE.match(app["image"]):
                errs.append("app.image is not a valid image reference")
            a["image"] = app["image"]
        port = app.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            errs.append("app.port must be a number from 1 to 65535")
        hp = app.get("health_path", "/")
        if not isinstance(hp, str) or not PATH.match(hp):
            errs.append("app.health_path must start with / and contain no spaces")
        deps = app.get("depends_on") or []
        if not isinstance(deps, list) or any(d not in names for d in deps):
            errs.append("app.depends_on may only name supporting services in this plan")
            deps = []
        a.update(port=port, health_path=hp, depends_on=list(deps), env=_env(app.get("env"), "app.env", errs))
        out["app"] = a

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
        if _keys(t, {"name", "method", "path", "expect_status", "body_contains"}, w, errs):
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
            out["tests"].append({"name": str(t.get("name") or f"{m} {p}")[:100], "method": m, "path": p, "expect_status": es, "body_contains": bc})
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
