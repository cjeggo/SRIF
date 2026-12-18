"""Model-prepared plans for a dynamic assessment (DSARI Phase 3, build order step 2).

The deterministic preparer (prepare.py) always goes first. When a build or start fails, a model is shown a bounded, redacted view of the
repository plus the failure and proposes a revised plan in the same format. Nothing it says is trusted: the plan goes through
plan.validate here and again in the executor, so it cannot ask for privileged mode, volumes, host ports or images outside the allow-list.

What is sent is limited here, before the gateway: key files only, a size cap per file and in total, files that look like secrets withheld,
and values of secret-looking settings replaced. The evidence kept for each attempt lists exactly which files were sent.
"""
import json
import os
import re

from . import config, gateway
from . import plan as planlib

SKIP_DIRS = {".git", "node_modules", "target", "build", ".gradle", ".idea", ".vscode", "dist", "vendor", "__pycache__", ".venv", "venv", "test", "tests"}
KEY_FILE = re.compile(
    r"(?i)^(dockerfile[\w.-]*|[\w.-]*\.dockerfile|docker-compose[\w.-]*\.ya?ml|compose\.ya?ml|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|package\.json|"
    r"requirements[\w.-]*\.txt|pyproject\.toml|go\.mod|makefile|application[\w-]*\.(properties|ya?ml)|bootstrap[\w-]*\.ya?ml|logback[\w-]*\.xml|log4j2?[\w-]*\.(xml|ya?ml|properties)|\.env\.(example|sample|template)|readme(\.md)?|(sample|example|default|dev|local)[\w.-]*config[\w.-]*\.(json|ya?ml)|[\w-]*config[\w-]*[.-](sample|example|dev|local)[\w.-]*\.(json|ya?ml))$")
SECRET_FILE = re.compile(r"(?i)(\.pem|\.key|\.p12|\.pfx|\.jks|\.keystore|\.crt|id_rsa|id_ed25519|\.env|credentials[\w.-]*|secrets?\.(ya?ml|json|properties))$")
SECRET_KEY = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|client[_-]?secret|auth)")
LINE = re.compile(r"^(\s*[-\w.\"']*?)([\"']?[\w.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)[\w.\-]*[\"']?\s*[:=]\s*)(.+)$", re.I)
PLACEHOLDER = re.compile(r"^\$\{[^}:]+\}$|^<.*>$|^\{\{.*\}\}$|^$")
BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{20,}")
MAX_FILE, MAX_TOTAL, MAX_TREE, MAX_LOG = 6000, 50_000, 300, 6000
ORDER = ("dockerfile", "compose", "pom", "build.gradle", "settings.gradle", "package", "requirements", "pyproject", "go.mod", "application", "bootstrap", "logback", "log4j", ".env", "makefile", "readme")


def redact(text: str) -> tuple[str, int]:
    """Replace the value of any secret-looking setting, and bearer tokens. A value that is only a ${PLACEHOLDER} is kept: it names a variable, not a secret."""
    n = 0
    out = []
    for line in text.splitlines():
        m = LINE.match(line)
        if m and not PLACEHOLDER.match(m.group(3).strip().strip("\"'")):
            line, n = m.group(1) + m.group(2) + "<redacted>", n + 1
        line, k = BEARER.subn(r"\1<redacted>", line)
        out.append(line)
        n += k
    return "\n".join(out), n


def _rank(name: str) -> int:
    low = name.lower()
    return next((i for i, k in enumerate(ORDER) if low.startswith(k) or k in low), len(ORDER))


def migration_facts(src: str) -> list[str]:
    """Plain facts found in the checkout, not guesses: does the application migrate its own database? (Liquibase or Flyway in a build file, and where its changelogs are.)"""
    facts = []
    for tool in ("Liquibase", "Flyway"):
        hit = next((b for b in ("pom.xml", "build.gradle", "build.gradle.kts") if os.path.isfile(os.path.join(src, b))
                    and tool.lower() in open(os.path.join(src, b), errors="replace").read(400_000).lower()), "")
        if not hit:
            continue
        where = next((os.path.relpath(r, src) for r, ds, _ in os.walk(src) if os.path.basename(r).lower() in ("liquibase", "migration", "migrations") and r.count(os.sep) - src.count(os.sep) < 9), "")
        facts.append(f"{tool} is a dependency of this application ({hit})" + (f" and its migrations are under {where}" if where else "")
                     + ": the application creates and updates its OWN database schema when it starts, unless it is switched off. Keep it switched ON. Any supporting database script is only a baseline "
                       "and may be older than the code, so let the migrations bring the schema up to date and never add columns or tables by hand.")
    return facts


def gather(src: str) -> dict:
    """{tree, files: [{path, text}], skipped, redactions, bytes} for a repository checkout. Bounded and redacted; never reads a file that looks like a key or credential."""
    tree, found, skipped = [], [], []
    for root, dirs, files in os.walk(src):
        rel = os.path.relpath(root, src)
        depth = 0 if rel == "." else rel.count(os.sep) + 1
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".") or d == ".srif")
        if depth > 5:
            dirs[:] = []
        for f in sorted(files):
            path = os.path.normpath(os.path.join(rel, f)) if rel != "." else f
            if len(tree) < MAX_TREE:
                tree.append(path)
            full = os.path.join(root, f)
            if os.path.islink(full):
                continue
            if SECRET_FILE.search(f):
                skipped.append(path)
            elif KEY_FILE.match(f) or (path.startswith(".srif" + os.sep) and f.endswith(".Dockerfile")):
                found.append((depth, _rank(f), path, full))
    files_out, total, redactions = [], 0, 0
    for _, _, path, full in sorted(found):
        try:
            with open(full, errors="replace") as fh:
                text = fh.read(MAX_FILE)
        except OSError:
            continue
        if "PRIVATE KEY-----" in text:
            skipped.append(path)
            continue
        text, n = redact(text)
        if total + len(text) > MAX_TOTAL:
            break
        files_out.append({"path": path, "text": text})
        total += len(text)
        redactions += n
    return {"tree": tree, "files": files_out, "skipped": skipped, "redactions": redactions, "bytes": total, "facts": migration_facts(src)}


SYSTEM = """You prepare a disposable test environment for a software repository so a security assessment can run against it.
You are given the repository's key files (secret values already removed), the plan that was tried and how it failed.
Reply with ONE JSON object only, no prose, in exactly this shape:
""" + (planlib.__doc__.split("Plan shape:", 1)[1].split('"""')[0] if "Plan shape:" in (planlib.__doc__ or "") else "{}") + """
Rules:
- app.build.dockerfile: keep the previous plan's, or name a Dockerfile that appears in the file list.
- You MAY write the build recipe yourself: put the complete Dockerfile text in "dockerfile_text" (then app.build.dockerfile is ignored). A SIBLING can have one too: put "dockerfile_text" inside that sibling's "build" object (it is built from that sibling's own repository checkout). A Dockerfile that only COPYs an artifact built elsewhere (build/libs/*.jar, target/*.jar, dist/) can NEVER work here: write your own that builds it from source. Do this when the repository has no usable Dockerfile (none at all, or one that needs an artifact built elsewhere, or an image that is not available). Build from source with the repository's own build tool (multi-stage: build, then run). Download nothing except through that build tool. Every FROM image must be on this build allow-list: {allow}.
- If the repository's EXISTING Dockerfile fetches a base image that is NOT on that allow-list, choose the closest allowed image and list it in "image_substitutions": [{"from": "the image exactly as written in that Dockerfile", "to": "an allowed image", "reason": "one sentence on what differs: version, operating system, JDK"}]. Only images a Dockerfile really fetches can be substituted; with no Dockerfile, write your own instead.
- For a legacy application (Java 6, Tomcat 7) look in the allow-list for an image that already matches the real runtime (for example a java6/tomcat7 image) and use it as the base before falling back to a newer JDK; compiling Java 6-era code with a newer javac often fails on overload ambiguity.
- If the sandbox cannot match the real runtime (for example the application targets Java 6 or a specific Tomcat version and you can only use Java 8 or another Tomcat), list every difference that could change a security result in "runtime_differences": ["one plain sentence each"]. If the failure shows an image could not be pulled (timeout, no such host, denied), that registry cannot be reached from the sandbox host: do NOT use any image from it again, even if it is on the allow-list; use an image from another allowed registry (for example docker.io/library/...) and list the difference. Put "dockerfile_text", "image_substitutions" and "runtime_differences" at the top level of the JSON, next to "app", never inside it. SRIF shows every substitution and difference to the user and treats a negative result from a stand-in runtime as weaker.
- Leave every supporting service on its default port (Postgres 5432, and so on) and do NOT set PGPORT or change an image's entrypoint or init mechanism: point the application at that port by changing its own configuration (an environment variable, or a sed in its Dockerfile). A moved port breaks the image's health check, its init scripts and its sockets, and costs a whole attempt to find.
- NEVER build with ./gradlew or ./mvnw: the wrapper downloads the build tool from a host the sandbox cannot reach (the build fails with "407 Proxy Authentication Required"). Build in an image that already contains the tool: docker.io/library/gradle:8-jdk21 (run `gradle --no-daemon bootJar -x test`) or docker.io/library/maven:3-eclipse-temurin-21 (`mvn -B -DskipTests package`), then copy the jar into a JRE image. Do NOT write your own Maven settings.xml and do NOT add a mirror: SRIF already supplies a settings.xml with the private package registry login and its mirrors, and a settings.xml of your own replaces it, so the repository's internal packages can no longer be downloaded.
- A service healthcheck must be trivial and need no login or seed data: a port check (["bash", "-c", "exec 3<>/dev/tcp/localhost/8080"]), pg_isready, redis-cli ping. Never put credentials, kcadm.sh or setup work in a healthcheck: do that in "setup".
- Supporting services (databases, queues) may only use these images: {images}. Give them synthetic credentials made up by you.
- Every environment variable the application needs to start must be set in app.env or the services' env, using made-up values. Never invent real-looking secrets.
- Commands are argument lists, never shell strings. No volumes, ports, privileged mode, networks or host settings: they are not in the format and are refused.
- If the application cannot start without another repository of the same application (listed under "Other repositories"), add it under "siblings" with its repository path exactly as listed. SRIF builds it from its own repository and runs it beside the application. Give it a short name, made-up env values, depends_on for any supporting service it needs, and its port and health_path if you can tell (otherwise SRIF reads them from its Dockerfile). Point the application at it by name, for example http://<name>:<port>. At most 10 siblings; never invent a repository that is not listed.
- Do NOT give up because the application needs data or configuration: your job is to get it running. Setup steps aimed at a SUPPORTING service run as soon as that service is healthy and BEFORE the application and siblings start, so create what they need at start-up there (a database schema the application's migrations assume, a Keycloak realm, topics); steps aimed at app or a sibling run after they are up. A database needs its schema or seed rows: add "setup" steps that run in the database service (for example ["psql", "-U", "app", "-d", "app", "-c", "CREATE TABLE ..."]) or in the application (a migration command it ships). A Keycloak server needs a realm, a client and a user: start it with its import or start-dev command and create them with "setup" steps (kcadm.sh) using made-up credentials, and point the application at it. A Kafka or RabbitMQ broker needs its topics or queues: create them the same way. Pick the simplest thing that makes the application start and answer, and list each made-up thing in "unknowns". Only say it cannot run when it truly needs a system that is neither supporting infrastructure nor a listed repository.
- A batch job, worker or consumer with no web server: set app.http to false (port and health_path are then ignored) and the test is that the process stays running (app.stay_seconds, default 20).
- If the application exited without printing anything, look at the logging configuration files shown: an appender is often active only in some Spring profile or environment variable, so set that profile or variable so errors reach the console. State what you changed in "unknowns".
- Build only what the application runs in production. A module, library or dependency that is only for tests, fixtures, examples, benchmarks or local tooling (a test-support or stub project, a tracing or telemetry helper used by tests) is NOT needed: leave it out of the build (exclude the module or the dependency, or build only the deployable module) instead of fighting to resolve it, and list it in "unknowns". Never strip or rewrite the build's repositories to make such a thing resolve.
- Anything that would be reachable from the outside world in production is an entry point and is tested: set "exposed": true on app and on each sibling that is (an ingress, route or gateway entry in the deployment files, a published port, a service the API gateway routes to, a controller serving requests). Set "exposed": false only for a service that is internal in production (reached only by other services), and say which file shows it in "unknowns". Management ports such as an actuator on an exposed service are in scope. Anything unclear stays true.
- Put every assumption and every thing you could not establish in "unknowns", one sentence each.
- If the failure shows the application cannot run without something you cannot provide (an external service, a license, real data), say so in "unknowns" and still return your best plan.
""" + "- Hard limits (a plan over any of them is refused): " + ", ".join(f"{k} {v}" for k, v in planlib.LIMITS.items()) + ". Combine setup commands into one bash -c script rather than many steps.\n- A Spring Boot service that exits with no error in its output may log only OpenTelemetry spans: set OTEL_TRACES_EXPORTER=none, OTEL_METRICS_EXPORTER=none and OTEL_LOGS_EXPORTER=none, and if the repository ships its own logback.xml, point LOGGING_CONFIG at its path inside the image. Do NOT point LOGGING_CONFIG at a classpath file you have not seen: it makes logback fail at start-up.\n- If a failure says schema \"X\" does not exist (Liquibase, Flyway, Hibernate), do NOT work around it with datasource or Hikari settings (they cannot be set from environment variables once the pool starts). Add a \"setup\" step on the database service: {\"service\": \"db\", \"command\": [\"psql\", \"-U\", \"<user>\", \"-d\", \"<database>\", \"-c\", \"CREATE SCHEMA IF NOT EXISTS X\"]}. Setup steps run once the database is healthy, before the application and siblings start.\n"


def _files_part(ctx: dict) -> list[str]:
    parts = ["## Files in the repository (first %d)\n%s" % (len(ctx["tree"]), "\n".join(ctx["tree"]))]
    for f in ctx["files"]:
        parts.append(f"## {f['path']}\n{f['text']}")
    if ctx.get("facts"):  # found by SRIF in the checkout itself: they outrank anyone's note
        parts.append("## Facts found in the repository\n" + "\n".join(ctx["facts"]))
    if ctx.get("scout"):  # a reader's summary of the real configuration and start-up order, made before the first plan
        parts.append("## Configuration and start-up order found by reading the repositories (a summary: verify it against the files, and use what it found)\n" + ctx["scout"])
    if ctx.get("seed"):  # the team's own compose file: names the controller will pin, and how they run their services locally
        parts.append(ctx["seed"])
    if ctx.get("lessons"):  # what earlier runs already found out about these repositories
        parts.append(ctx["lessons"])
    if ctx.get("support"):  # supporting repositories (database scripts etc.) set on the application: names and notes only, never their contents
        parts.append(ctx["support"])
    return parts


def build_messages(ctx: dict, prev_plan: dict | None, failure: str, logs: str, analysis: dict | None = None, siblings: list | None = None, sibling_ctx: dict | None = None, allowed: list | None = None, full: bool = False) -> tuple[str, str]:
    """The plan request. First plan (no failure yet): prev_plan is only a starting point SRIF worked out without a model. Revision: it is what was tried."""
    system = SYSTEM.replace("{images}", ", ".join(planlib.DEFAULT_ALLOWED_IMAGES)).replace("{allow}", ", ".join(allowed or planlib.DEFAULT_ALLOWED_IMAGES))
    parts = _files_part(ctx)
    if siblings:
        parts.append("## Other repositories in the same application (names only)\n" + "\n".join(siblings))
    for repo, c in (sibling_ctx or {}).items():  # the key files of a sibling the analysis said this service needs: enough to write its entry
        parts.append(f"## Sibling repository {repo} (key files)\n" + "\n".join(f"### {f['path']}\n{f['text'][:2500]}" for f in c["files"][:5]))
    if analysis:
        parts.append("## Analysis made before building\n" + json.dumps(analysis, indent=1)[:4000])
    if prev_plan is not None:
        parts.append(("## Previous plan\n" if failure else "## Starting point worked out without a model (may be wrong or incomplete)\n") + json.dumps(prev_plan, indent=1)[:8000])
    if failure:
        parts.append("## How it failed\n" + failure[-MAX_LOG:])
    if logs:
        parts.append("## Application and build log (end)\n" + logs[-MAX_LOG:])
    if full:
        parts.append("## This is a FULL APPLICATION TEST\nThe whole application will be attacked from outside, so build as much of it as the sandbox can hold: add as siblings EVERY listed repository this service talks to at run time (not only at start-up), with the infrastructure and seed data they need. Leave one out only if it truly cannot run here, and say why in \"unknowns\". If a build failed, FIX that build in your revision; never fix it by removing the sibling or a supporting service.")
    return system, "\n\n".join(parts) + ("\n\nReturn the revised plan as one JSON object." if failure else "\n\nReturn the plan as one JSON object.")


def parse_json(text: str) -> dict:
    """The JSON object in a model's reply (it may wrap it in a code fence or add a sentence)."""
    a, b = text.find("{"), text.rfind("}")
    if a < 0 or b <= a:
        raise ValueError("the reply contains no JSON object")
    try:
        plan = json.loads(text[a:b + 1])
    except ValueError as e:
        raise ValueError(f"the reply is not valid JSON: {e}")
    if not isinstance(plan, dict):
        raise ValueError("the reply is not a JSON object")
    return plan


def propose(db, entry, ctx: dict, prev_plan: dict | None, failure: str, logs: str, assessment_id: int, analysis: dict | None = None, siblings: list | None = None, sibling_ctx: dict | None = None, full: bool = False, agent=None) -> dict:
    """One model call (or, with `agent(system, user)`, a bounded read-then-answer loop in its place). Returns the gateway answer (text, cost, outcome). A refusal or empty answer comes back with outcome 'refused': it is never read as a plan."""
    system, user = build_messages(ctx, prev_plan, failure, logs, analysis, siblings, sibling_ctx, planlib.image_patterns(config.get("dsari.base_images"))[0], full)
    if agent:  # the agent adds the budget notice to each turn itself
        return agent(system, user)
    return gateway.complete(db, entry, system, user + gateway.budget_notice(db, assessment_id), "plan", assessment_id, 48000)  # room for a whole Dockerfile and a reasoning model's thinking (24000 ran out on GLM-5.3 and nearly on Kimi)


# ---- analysis before building: can this repository start on its own, and what does it need? ----
ANALYSE_SYSTEM = """You assess a software repository BEFORE anyone tries to build it, to say what it needs in order to run in a disposable test environment.
You are given its key files (secret values already removed) and the names of the other repositories in the same application.
Reply with ONE JSON object only, no prose, exactly this shape:
{"summary": "one or two sentences: what this service is",
 "language": "java", "build_tool": "gradle", "port": 8080,
 "needs": {"infrastructure": ["postgres"], "sibling_services": ["names from the repository list that this service needs running"], "external": ["other systems it calls that are not in the repository list"]},
 "startable_alone": true or false,
 "confidence": "high" or "medium" or "low",
 "reasons": ["short sentences: why it can or cannot start on its own"]}
Rules:
- "infrastructure" means things a container can provide: databases, message brokers (kafka, pulsar, rabbitmq), caches, identity providers (keycloak).
- Only name a sibling if the files show this service calls or depends on it at start-up. Use the names exactly as listed.
- "startable_alone" is true only if the service can start and keep running with just infrastructure and made-up configuration. If it has a web server it must also answer its health endpoint; a batch job, worker or consumer with no web server is judged only by staying up, so having no HTTP endpoint is never a reason for false.
What SRIF provides, so none of these is a reason for "startable_alone": false:
- Infrastructure: {images} are started next to the service with made-up credentials, and a start command can be given.
- Data and configuration it needs to start (schema, seed rows, an identity-provider realm, topics) is SRIF's job to create with setup steps, so needing it is never a reason for false.
- Credentials for private GitLab package and image registries are supplied to the build, so a private dependency is not a blocker.
- Anything the service calls only while handling a request, not while starting, does not stop it starting: say so in "reasons" and keep startable_alone true.
What does make it false: it needs another service of this application running at start-up (a sibling), or an external system at start-up that is not infrastructure of the kinds above.
- If you cannot tell, say so: confidence "low", never guess.
"""


def analyse_messages(ctx: dict, siblings: list, starting_point: dict | None, full: bool = False) -> tuple[str, str]:
    parts = _files_part(ctx)
    parts.append("## Other repositories in the same application\n" + ("\n".join(siblings) if siblings else "(none)"))
    if starting_point:
        parts.append("## What SRIF's own preparer found without a model\n" + json.dumps({k: starting_point.get(k) for k in ("app", "unknowns")}, indent=1)[:3000])
    if full:
        parts.append("## This is a FULL APPLICATION TEST\nThe whole application will be attacked from outside. In \"sibling_services\" name EVERY listed repository this service talks to at run time, not only those it needs to start.")
    return ANALYSE_SYSTEM.replace("{images}", ", ".join(planlib.DEFAULT_ALLOWED_IMAGES)), "\n\n".join(parts) + "\n\nReturn the analysis as one JSON object."


def clean_analysis(raw: dict, siblings: list) -> dict:
    """The analysis as SRIF will use it: only known fields, bounded, siblings limited to repositories that really exist in the application."""
    def strs(v, n=12, w=200):
        return [str(x)[:w] for x in v][:n] if isinstance(v, list) else []
    needs = raw.get("needs") if isinstance(raw.get("needs"), dict) else {}
    named = strs(needs.get("sibling_services"))
    known = [s for s in named if s in siblings]
    return {"summary": str(raw.get("summary", ""))[:400], "language": str(raw.get("language", ""))[:30], "build_tool": str(raw.get("build_tool", ""))[:30],
            "port": raw.get("port") if isinstance(raw.get("port"), int) else None,
            "needs": {"infrastructure": strs(needs.get("infrastructure")), "sibling_services": known,
                      "external": strs(needs.get("external")) + [f"{s} (not a repository of this application)" for s in named if s not in siblings]},
            "startable_alone": raw.get("startable_alone") is True,
            "confidence": raw.get("confidence") if raw.get("confidence") in ("high", "medium", "low") else "low", "reasons": strs(raw.get("reasons"))}


def analyse(db, entry, ctx: dict, siblings: list, starting_point: dict | None, assessment_id: int, full: bool = False) -> dict:
    system, user = analyse_messages(ctx, siblings, starting_point, full)
    return gateway.complete(db, entry, system, user, "analyse", assessment_id, 8000)  # ponytail: a reasoning model spends its thinking inside this limit; 2000 left nothing for the answer


parse_plan = parse_json  # a plan and an analysis are both one JSON object in a reply
