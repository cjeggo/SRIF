"""Assessment worker: a separate process that claims queued jobs from the database and runs them.

Runs every kind of job: repository scans, DSARI code reviews and scans, and the live pentest (run_pentest).
No Redis: a database-polled queue is enough for one worker (design allows a lightweight queue).
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import traceback
from urllib.parse import quote, urlparse

import httpx

from . import autosync, composeseed, config, evidence, exploit, extdast, gateway, identities, lessons, modelprep, pentest, pentest_store, schemainfer, scope
from .db import SessionLocal
from . import agent_link, compute, onboard, plan as planlib, prepare, reviewer, scans
from .models import Application, Assessment, EvidenceArtifact, Finding, ImageSubstitution, Observation, RegistryConnection, now

POLL_SECONDS = 2


def log(db, a: Assessment, line: str):
    a.log += f"[{now():%H:%M:%S}] {line}\n"
    db.commit()


LANE = os.environ.get("WORKER_LANE", "build")  # build: everything but reads (sandbox runs, pentests, builds) | read: targeted and AI SAST reads | tick: no jobs, only automatic evidence
WID = os.environ.get("WORKER_ID", LANE)  # stable per service, so a restart only fails the runs this worker itself left behind


def claim(db) -> Assessment | None:
    q = db.query(Assessment).filter_by(status="queued")
    q = q.filter(Assessment.kind.in_(evidence.READ_KINDS)) if LANE == "read" else q.filter(~Assessment.kind.in_(evidence.READ_KINDS))
    a = q.order_by(Assessment.id).with_for_update(skip_locked=True).first()
    if a:
        a.status, a.started_at, a.runner = "running", now(), "strix-dast" if a.kind == "strix" else scans.KINDS.get(a.kind, {}).get("source", a.kind)  # code-review has no scan-kind entry
        a.config = {**(a.config or {}), "worker": WID}
        log(db, a, f"Claimed by worker {WID}. Profile {a.profile}, target {a.target} ({a.environment}).")
    return a


class Stop(Exception):
    def __init__(self, msg: str, status: str = "failed"):
        super().__init__(msg)
        self.status = status  # failed | timed_out | requires_intervention


class SiblingProblem(Stop):
    """A sibling the plan names cannot be used (cannot be fetched, no build recipe, a base image that is not allowed): the model can fix that by dropping or changing the sibling, so it goes back to it. If the attempts run out, a person is asked."""

    def __init__(self, msg: str):
        super().__init__(msg, "requires_intervention")


def run(db, a: Assessment, cmd: list[str], timeout: int, secret: str = "", **kw) -> int:
    """Run a command, polling for cancellation and the time limit. Output goes to the job log with any secret scrubbed."""
    with tempfile.TemporaryFile("w+") as out:
        p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, text=True, **kw)
        end = time.time() + timeout
        while p.poll() is None:
            time.sleep(1)
            db.refresh(a)
            if a.cancel_requested or time.time() > end:
                p.kill()
                p.wait()
                raise Stop("Cancelled on request." if a.cancel_requested else f"Stopped: exceeded the {timeout // 60} minute limit.", "timed_out")
        out.seek(0)
        text = out.read()[-2000:]
    if text.strip():
        log(db, a, (text.replace(secret, "***") if secret else text).strip())
    return p.returncode


MAX_ARCHIVE_MB = 500


def fetch_repo(db, a: Assessment, work: str, base: str, token: str, target: str | None = None) -> tuple[str, str]:
    """fetch_once, tried three times when GitLab is briefly unwell (5xx, 429, a dropped connection): a hiccup on a source download must not end a run. Anything else is final."""
    for n in range(3):
        try:
            return fetch_once(db, a, work, base, token, target)
        except (Stop, httpx.TransportError) as e:
            if n == 2 or not (isinstance(e, httpx.TransportError) or re.match(r"GitLab returned (5\d\d|429)\b", str(e))):
                raise
            log(db, a, f"GitLab was not ready ({str(e).splitlines()[0][:80]}); trying again in {10 * (n + 1)} s.")
            shutil.rmtree(os.path.join(work, "src"), ignore_errors=True)
            time.sleep(10 * (n + 1))


FETCH_CACHE = "/tmp/srif-fetch-cache"


def cache_path(c, pid: str, branch: str) -> str:
    """Where this commit's archive is kept for a while, or "" when the cache is off or the commit is unknown. Keyed by the commit, so a repository that changed is fetched again.
    Source code stays on the worker's disk for dsari.fetch_cache_minutes (0 = never kept) and no longer; nothing else reads it."""
    if int(float(config.get("dsari.fetch_cache_minutes") or 0)) <= 0:
        return ""
    try:
        r = c.get(f"/projects/{pid}/repository/commits", params={"ref_name": branch, "per_page": 1})
        sha = r.json()[0]["id"] if r.status_code == 200 and r.json() else ""
    except (httpx.HTTPError, ValueError, KeyError, IndexError):
        return ""
    return os.path.join(FETCH_CACHE, hashlib.sha1(f"{pid}:{sha}".encode()).hexdigest() + ".tar.gz") if sha else ""


def keep_cached(archive: str, path: str):
    os.makedirs(FETCH_CACHE, mode=0o700, exist_ok=True)
    tmp = path + f".{os.getpid()}.tmp"
    shutil.copy(archive, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    prune_cache()


def prune_cache(now_: float | None = None):
    """Remove archives older than the keep time, and the oldest beyond 30."""
    keep = int(float(config.get("dsari.fetch_cache_minutes") or 0)) * 60
    t = now_ or time.time()
    files = sorted((os.path.join(FETCH_CACHE, f) for f in os.listdir(FETCH_CACHE) if f.endswith((".tar.gz", ".tmp"))), key=os.path.getmtime) if os.path.isdir(FETCH_CACHE) else []
    for i, f in enumerate(files):
        if t - os.path.getmtime(f) > keep or len(files) - i > 30:
            os.remove(f)


def fetch_once(db, a: Assessment, work: str, base: str, token: str, target: str | None = None) -> tuple[str, str]:
    """Download the default branch as an archive over the same API the connector uses (read-only, no git, no token in any command line)."""
    pid = quote(target or a.target, safe="")
    with httpx.Client(base_url=f"{base}/api/v4", headers={"PRIVATE-TOKEN": token}, timeout=httpx.Timeout(60, read=240), follow_redirects=True) as c:  # GitLab builds an archive on demand: allow it time before it is called a failure
        proj = c.get(f"/projects/{pid}")
        if proj.status_code != 200:
            raise Stop(f"GitLab returned {proj.status_code} for the project. Check the token has read access to repository contents.")
        archive = os.path.join(work, "src.tar.gz")
        size = 0
        branch = proj.json()["default_branch"]
        cached = cache_path(c, pid, branch)  # the archive of this exact commit, if it was fetched a short while ago
        if cached and os.path.isfile(cached):
            shutil.copy(cached, archive)
        else:
            with c.stream("GET", f"/projects/{pid}/repository/archive.tar.gz", params={"sha": branch}) as r, open(archive, "wb") as fh:
                if r.status_code != 200:
                    r.read()
                    raise Stop(f"GitLab returned {r.status_code} for the repository archive: {r.text[:200]}")
                for chunk in r.iter_bytes(1 << 20):
                    size += len(chunk)
                    if size > MAX_ARCHIVE_MB << 20:
                        raise Stop(f"Repository archive is larger than {MAX_ARCHIVE_MB} MB; not scanned.")
                    fh.write(chunk)
            if cached:
                keep_cached(archive, cached)
    src = os.path.join(work, "src")
    os.mkdir(src)
    with tarfile.open(archive) as t:
        t.extractall(src, filter="data")  # "data" refuses absolute paths, traversal and special files
    os.remove(archive)
    top = os.listdir(src)[0]  # "<project>-<branch>-<commit sha>"
    sha = top.rsplit("-", 1)[-1] if re.fullmatch(r"[0-9a-f]{40}", top.rsplit("-", 1)[-1]) else ""
    return os.path.join(src, top), sha


SUPPORT_HEAD = ("## Supporting repositories (database scripts and the like). They are NOT built and NOT part of the application.\n"
                "Their files are copied read-only into /srif-support/<repository name>/ inside each SUPPORTING SERVICE (under \"services\") that has a setup step, just before its setup steps run. "
                "To load a script, add a setup step aimed at that service, for example [\"bash\", \"-c\", \"psql -U app -d appdb -f /srif-support/<name>/<path>\"] (no ON_ERROR_STOP: a few errors in old scripts are expected). "
                "Create the roles, databases and schemas the scripts expect BEFORE loading them, in the same step. Each repository's note is context from the people who own it. If the application's own code or configuration (including the facts above) contradicts a note, the code wins: follow the code and say so in unknowns.")


def fetch_support(db, a: Assessment, work: str, base: str, token: str) -> tuple[str, str]:
    """The supporting repositories set on the application: fetched read-only (same as any source), packed for the executor, described for the planner. Never scanned, never findings."""
    entries = (db.get(Application, a.application_id).supporting_repos or [])[:5]
    if not entries:
        return "", ""
    root = os.path.join(work, "support")
    os.mkdir(root)
    parts = [SUPPORT_HEAD]
    for e in entries:
        name = re.sub(r"[^A-Za-z0-9._-]", "-", e["path"].rsplit("/", 1)[-1])
        d = os.path.join(work, f"sup-{name}")
        os.mkdir(d)
        log(db, a, f"Fetching supporting repository {e['path']}.")
        try:
            src_ = fetch_repo(db, a, d, base, token, target=e["path"])[0]
        except Stop as s:
            raise Stop(f"Supporting repository {e['path']} could not be fetched: {str(s).splitlines()[0]}", "requires_intervention")
        shutil.copytree(src_, os.path.join(root, name), ignore=shutil.ignore_patterns(".git"))
        files = sorted((os.path.relpath(os.path.join(dp, f), os.path.join(root, name)), os.path.getsize(os.path.join(dp, f)))
                       for dp, _, fs in os.walk(os.path.join(root, name)) for f in fs)
        rank = lambda x: (0 if x[0].endswith((".sql", ".sh", ".json", ".yml", ".yaml")) else 1, x[0])
        listing = "\n".join(f"{p} ({n // 1024} KB)" for p, n in sorted(files, key=rank)[:150])
        readme = next((os.path.join(root, name, f) for f in os.listdir(os.path.join(root, name)) if f.lower().startswith("readme")), "")
        head = modelprep.redact(open(readme, errors="replace").read()[:1500])[0] if readme else ""
        parts.append(f"### {name} (GitLab {e['path']}), copied to /srif-support/{name}/\nNote from its owners: {e.get('note') or 'none'}\nFiles (first 150, scripts first):\n{listing}" + (f"\nREADME start:\n{head}" if head else ""))
        log(db, a, f"Supporting repository {name}: {len(files)} files, handed to the sandbox's supporting services, not scanned.")
    archive = os.path.join(work, "support.tar.gz")
    with tarfile.open(archive, "w:gz") as t:
        t.add(root, arcname=".")
    return archive, "\n\n".join(parts)[:12000]


def schema_scout(db, a: Assessment, work: str, src: str, archive: str, text: str) -> tuple[str, str]:
    """Write the schema the JPA entities describe into the support tree, so the planner can load it into the
    database service (files + setup), unless the team's own SQL already creates most of the mapped tables. Returns the (re)packed support archive and the planner text. Only the application's own repository is read; siblings are fetched later."""
    root = os.path.join(work, "support")
    try:
        res = schemainfer.generate(src, os.path.join(root, "srif-schema"))
    except Exception as e:  # a parser fault must never stop the build
        log(db, a, f"Schema from code failed ({type(e).__name__}); planning without it.")
        return archive, text
    if not res:
        return archive, text
    real = set()  # tables the team's own SQL creates: release deltas and partial migrations are not a schema, so only a script set that covers most of the entities counts
    for r in (src, root):
        for dp, _, fs in os.walk(r):
            for f in fs:
                if f.endswith(".sql") and not dp.startswith(os.path.join(root, "srif-schema")):
                    with open(os.path.join(dp, f), errors="ignore") as fh:
                        real |= {m.strip('`"[]').split(".")[-1].strip('`"[]').lower() for m in re.findall(r"create\s+table\s+(?:if\s+not\s+exists\s+)?([\w`\".\[\]]+)", fh.read(), re.I)}
    covered = sum(1 for n in res["names"] if n.lower() in real)
    if covered >= 0.8 * len(res["names"]):
        shutil.rmtree(os.path.join(root, "srif-schema"), ignore_errors=True)
        log(db, a, f"The team's SQL already creates {covered} of {len(res['names'])} tables the code maps; no schema is generated.")
        return archive, text
    log(db, a, f"The team's SQL creates only {covered} of {len(res['names'])} tables the code maps: schema built from the JPA entities ({res['tables']} tables, {res['foreign_keys']} foreign keys, {len(res['warnings'])} warnings).")
    archive = os.path.join(work, "support.tar.gz")
    with tarfile.open(archive, "w:gz") as t:
        t.add(root, arcname=".")
    note = (f"### srif-schema (generated by SRIF from the JPA entities), copied to /srif-support/srif-schema/\nThe team's own SQL creates only {covered} of the {len(res['names'])} tables the code maps. One folder per database engine: " + ", ".join(f"srif-schema/{f.split('/')[0]}" for f in res["files"]) + " (each holds schema.sql). Copy only the folder for the engine of the database service, for example files [{from: srif-schema/postgres, to: /docker-entrypoint-initdb.d}]." +
            f". {res['tables']} tables, {res['foreign_keys']} foreign keys; pick the file for the database engine in use and load it before the application starts.")
    return archive, (text + "\n\n" + note)[:12000]


def run_repo_scan(db, a: Assessment):
    """Fetch the repository read-only, scan it, ingest findings, delete the copy."""
    token, base = config.get("gitlab.token"), config.get("gitlab.url").rstrip("/")
    if not token:
        raise Stop("GitLab token is not configured (Admin > Settings).")
    minutes = int(a.config.get("max_minutes", 20))
    work = tempfile.mkdtemp(prefix="srif-scan-")
    env = {**os.environ, "HOME": work}
    try:
        log(db, a, f"Downloading {a.target} (default branch, read-only)")
        src, sha = fetch_repo(db, a, work, base, token)
        log(db, a, f"Scanning commit {sha[:12] or 'unknown'}")
        cache = os.path.join(work, "cache")
        if a.kind == "sast":
            runs = [(["semgrep", "scan", "--config", "p/default", "--json", "--output", "{out}", "--metrics", "off", "--quiet", "--timeout", "30", "."], scans.parse_semgrep)]
        else:  # separate runs so Trivy never tries to resolve dependencies (it hangs on private Maven parents)
            base_args = ["--format", "json", "--output", "{out}", "--quiet", "--cache-dir", cache]
            runs = [(["trivy", "config", *base_args, "."], scans.parse_trivy),
                    (["trivy", "fs", "--scanners", "secret", "--offline-scan", *base_args, "."], scans.parse_trivy)]
        items = []
        for n, (cmd, parse) in enumerate(runs):
            out = os.path.join(work, f"result{n}.json")
            rc = run(db, a, [c.replace("{out}", out) for c in cmd], minutes * 60, cwd=src, env=env)
            if rc not in (0, 1) or not os.path.exists(out):
                raise Stop(f"{cmd[0]} exited with code {rc}; no results were ingested.")
            with open(out) as fh:
                items += parse(json.load(fh))
        r = scans.ingest(db, a.application_id, scans.KINDS[a.kind]["source"], a.target, sha, items)
        db.refresh(a)
        log(db, a, f"{r['total']} findings: {r['created']} new, {r['updated']} still present, {r['no_longer_detected']} no longer detected. Copy deleted.")
        a.status, a.finished_at = "completed", now()
        db.commit()
    finally:
        shutil.rmtree(work, ignore_errors=True)


MAX_EVIDENCE = 2_000_000


def stage(db, a: Assessment, name: str):
    a.stage = name
    log(db, a, f"Stage: {name.replace('_', ' ')}")


def keep(db, a: Assessment, name: str, content: str):
    """Store evidence in SRIF so it outlives the sandbox. Oversized text keeps its end (where errors are)."""
    content = content[-MAX_EVIDENCE:]
    data = content.encode()
    db.add(EvidenceArtifact(assessment_id=a.id, name=name[:120], content=content, sha256=hashlib.sha256(data).hexdigest(), size=len(data)))
    db.commit()


def wait_step(db, a: Assessment, ex: compute.Executor, env_id: str, step: str, end: float) -> dict:
    ex.start(env_id, step)
    while True:
        time.sleep(3)
        st = ex.status(env_id)
        if st["state"] != "running":
            break
        db.refresh(a)
        if a.cancel_requested:
            raise Stop("Cancelled on request.")
        if time.time() > end:
            raise Stop(f"Stopped: exceeded the {a.config.get('max_minutes', 60)} minute limit.", "timed_out")
    if st["state"] == "failed":
        tail = "\n".join(st["log"].strip().splitlines()[-15:])
        err = st["error"]
        status = "timed_out" if "minute limit" in err else "requires_intervention" if ("allow-list" in err or "Dockerfile refused" in err) else "failed"
        raise Stop(f"Executor step {step} failed: {err}\n{tail}", status)
    return st


MAX_ATTEMPTS = 3  # the deterministic plan, then up to two revisions by the model
APP_KINDS = ("app-test", "sandbox-dast")  # build everything of one application and have Strix attack it black box; sandbox-dast also gets the supporting repositories and writes no findings
MAX_SIBLINGS = 10  # other repositories of the application that one sandbox will build beside the one under test


def ensure_siblings(db, a: Assessment, p: dict, work: str, base: str, token: str, bases: list, subs: dict, known: set, cache: dict) -> tuple[dict, dict]:
    """For a plan that names sibling services: fetch each repository (once), give it the Dockerfile and port SRIF's own preparer finds unless the plan states them,
    check the whole plan again as complete, and pack each source for the executor. Returns (plan, {sibling name: archive})."""
    if not p.get("siblings"):
        return p, {}
    for sb in p["siblings"]:
        repo = sb["repository"]
        if repo not in cache:
            d = os.path.join(work, f"sib{len(cache)}")
            os.mkdir(d)
            log(db, a, f"Fetching sibling repository {repo}.")
            try:
                cache[repo] = fetch_repo(db, a, d, base, token, target=repo)[0]
            except (Stop, httpx.TransportError) as e:  # a refusal, or GitLab not answering after the retries
                why = str(e).splitlines()[0][:200] if isinstance(e, Stop) else f"GitLab did not answer ({type(e).__name__})"
                raise SiblingProblem(f"Sibling {sb['name']} ({repo}) could not be fetched: {why}. Drop it from the plan, or name another repository of this application.")
        mt = ((a.config if a else {}).get("sibling_dockerfiles") or {}).get(sb["name"])
        if mt and (sb.get("build") or {}).get("dockerfile") == prepare.MODEL_DOCKERFILE:  # the model wrote this sibling's recipe
            bad = [i for i in planlib.dockerfile_images(planlib.SYNTAX.sub("", mt))[0] if not planlib.base_image_allowed(i, bases)]
            if bad:
                raise SiblingProblem(f"The model-written Dockerfile for sibling {sb['name']} starts from {', '.join(bad)}, which is not on the base-image allow-list. Use an allowed base image.")
            os.makedirs(os.path.join(cache[repo], ".srif"), exist_ok=True)
            with open(os.path.join(cache[repo], prepare.MODEL_DOCKERFILE), "w") as fh:
                fh.write(mt)
        own = (sb.get("build") or {}).get("dockerfile")
        if own and own not in (prepare.MODEL_DOCKERFILE, prepare.GENERATED):  # the repository's own Dockerfile: if it copies in an artifact built elsewhere (a CI jar) it cannot work here, and SRIF's from-source one is the rule, not a model's guess
            prop, _ = prepare.prepare(cache[repo], bases, subs)
            found = (prop.get("app") or {}).get("build") or {}
            if found.get("dockerfile") == prepare.GENERATED:
                sb["build"] = found
                note = f"Sibling {sb['name']}: the repository's Dockerfile needs an artifact built elsewhere, so SRIF's own from-source Dockerfile is used (base image and OS differ from the real one)."
                p["unknowns"] = list(p.get("unknowns") or []) + [note]
                log(db, a, note)
        if not sb.get("build") or (sb.get("http", True) and not sb.get("port")):
            prop, _ = prepare.prepare(cache[repo], bases, subs)
            found = prop.get("app")
            if not found or "build" not in found:
                raise SiblingProblem(f"Sibling {sb['name']} ({repo}) has no build definition SRIF can use. " + " ".join(prop.get("unknowns", [])[:2]) + " Write its Dockerfile in the plan, or drop the sibling.")
            if not sb.get("build"):
                sb["build"] = found["build"]
            if sb.get("http", True) and not sb.get("port"):
                sb["port"] = found["port"]
            log(db, a, f"Sibling {sb['name']}: built from {sb['build']['dockerfile']}, port {sb['port']}.")
    p2, errs = planlib.validate(p, repositories=known)
    if errs:
        raise Stop("The plan with its siblings was refused by the execution controller:\n- " + "\n- ".join(errs), "requires_intervention")
    archives = {}
    for sb in p2["siblings"]:
        path = os.path.join(work, f"sibling-{sb['name']}.tar.gz")
        with tarfile.open(path, "w:gz") as t:
            t.add(cache[sb["repository"]], arcname=".")
        archives[sb["name"]] = path
    return p2, archives


def retryable(s: "Stop") -> bool:
    """A failed build, start or setup can be fixed by a better plan. A timeout, a cancel, an allow-list refusal or a plan refused by the controller cannot."""
    return isinstance(s, SiblingProblem) or (s.status == "failed" and any(f"Executor step {x} failed" in str(s) for x in ("build", "deploy", "setup")))


def run_sandbox(db, a: Assessment, ex: compute.Executor, p: dict, archive: str, regs: list, bases: list, creds: list, end: float, n: int, carry: dict, sib_archives: dict | None = None) -> dict:
    """One attempt of a run: build, start, set up, test. All attempts of a run share one sandbox (the first provisions it, later ones send the revised plan, so images and
    unchanged services stay and only what changed is rebuilt and restarted). Evidence is collected after every attempt, under attempt<n>/; release() destroys the sandbox."""
    env_id = carry.get("env_id", "")
    pre = "" if n == 1 else f"attempt{n}/"
    try:
        if env_id:
            try:
                ex.revise(env_id, p)
                log(db, a, f"Sandbox {env_id} kept for attempt {n}: only what changed is rebuilt and restarted.")
            except compute.ProviderError as e:  # gone (executor restarted, time limit) or the plan was refused: start a fresh one
                log(db, a, f"Sandbox {env_id} could not be reused ({str(e)[:200]}); provisioning a new one.")
                env_id = carry["env_id"] = ""
        if not env_id:
            env_id = carry["env_id"] = ex.provision(p, f"assessment-{a.id}", regs, bases, creds, (db.get(Application, a.application_id).product if a.application_id else a.product) or "")["id"]
            log(db, a, f"Sandbox {env_id} provisioned on the executor.")
        ex.upload(env_id, archive)
        for sname, spath in (sib_archives or {}).items():
            ex.upload_sibling(env_id, sname, spath)
        if carry.get("support"):
            ex.upload_support(env_id, carry["support"])
        for name, step in (("building", "build"), ("deploying", "deploy"), ("deploying", "setup"), ("assessing", "test")):
            if step == "setup" and not p["setup"]:
                continue
            if a.stage != name:
                stage(db, a, name)
            st = wait_step(db, a, ex, env_id, step, end)
        if carry.get("hook"):  # DSARI exploitability: the application is up and answered its checks; Strix attacks it before the sandbox is destroyed
            carry["hook"](env_id, p)
        return st
    except compute.ProviderError as e:
        raise Stop(str(e))
    finally:
        if env_id:
            if a.stage != "collecting_evidence":
                db.rollback()
                stage(db, a, "collecting_evidence")
            try:
                wait_step(db, a, ex, env_id, "collect", time.time() + 180)
            except (Stop, compute.ProviderError) as e:
                log(db, a, f"Container logs not collected: {e}")
            try:
                arts = ex.artifacts(env_id)
                exits = "\n\n".join(f"[{k}]\n{v[-2500:]}" for k, v in arts.items() if k == "app-exit.txt" or k.startswith("exit-"))  # why a service stopped: the application, or a supporting or sibling service
                errs_ = "\n".join(ln for ln in arts.get("executor-log.txt", "").splitlines() if re.search(r"Error response|i/o timeout|no such host|denied|unauthorized|forbidden|could not pull", ln))[-1500:]
                carry["logs"] = ((("--- executor errors (a pull that timed out or was denied means that registry cannot be reached from here) ---\n" + errs_ + "\n") if errs_ else "")
                                 + exits + "\n--- all containers (end) ---\n" + (arts.get("container-logs.txt", "") or arts.get("executor-log.txt", ""))[-3000:]).strip()
                for name, content in arts.items():
                    keep(db, a, pre + name, content)
                log(db, a, "Evidence stored in SRIF.")
            except compute.ProviderError as e:
                log(db, a, f"Evidence not retrieved: {e}")


def release(db, a: Assessment, ex: compute.Executor, carry: dict):
    """End of a run: destroy its sandbox, unless the run asked to hold it (config hold_sandbox: for a person to inspect a failed stack; the executor's time limit still ends it)."""
    env_id = carry.pop("env_id", "")
    if not env_id:
        return
    if a.config.get("hold_sandbox"):
        log(db, a, f"Sandbox {env_id} is HELD for inspection and is removed by the executor at its time limit (EXEC_TTL_MINUTES).")
        return
    try:
        ex.destroy(env_id)
        log(db, a, f"Sandbox {env_id} destroyed.")
    except compute.ProviderError as e:
        log(db, a, f"WARNING: sandbox {env_id} not confirmed destroyed ({e}). The executor removes it at its time limit or restart.")


def analyse_repo(db, a: Assessment, entry, src: str, siblings: list, starting: dict | None, can_build_siblings: bool = False) -> dict | None:
    """Before any build: ask a model what the repository needs to run and whether it can start on its own. Advisory: if the model fails, the run goes on without it.
    Stops the run early (requires intervention) when the analysis is confident it cannot start alone, unless 'try anyway' was ticked at launch."""
    stage(db, a, "analysing")
    ctx = {**modelprep.gather(src), "support": a.config.get("support_text", ""), "scout": a.config.get("scout_text", ""), "lessons": a.config.get("lessons_text", "")}
    log(db, a, f"Analysing with {entry.name}: {len(ctx['files'])} key files ({ctx['bytes']} characters; {ctx['redactions']} secret-looking values replaced; {len(ctx['skipped'])} withheld) and the names of {len(siblings)} other repositories.")
    record = {"model": entry.name, "files_sent": [f["path"] for f in ctx["files"]], "withheld": ctx["skipped"], "redactions": ctx["redactions"], "sibling_names_sent": siblings}
    try:
        reply = modelprep.analyse(db, entry, ctx, siblings, starting, a.id, a.kind in APP_KINDS)
        record["outcome"], record["cost_usd"] = reply["outcome"], reply["cost_usd"]
        if reply["outcome"] != "ok":
            raise ValueError(f"the model returned no answer ({reply['outcome']}{': ' + reply['note'] if reply.get('note') else ''})")
        record["reply"] = reply["text"][:6000]
        an = modelprep.clean_analysis(modelprep.parse_json(reply["text"]), siblings)
    except (gateway.GatewayError, ValueError) as e:
        keep(db, a, "analysis.json", json.dumps({**record, "error": str(e)}, indent=1))
        log(db, a, f"Analysis not available ({e}). Going on without it.")
        return None
    keep(db, a, "analysis.json", json.dumps({**record, "analysis": an}, indent=1))
    log(db, a, f"Analysis: {an['summary']}")
    n = an["needs"]
    log(db, a, f"Needs: infrastructure {', '.join(n['infrastructure']) or 'none'}; sibling services {', '.join(n['sibling_services']) or 'none'}; external {', '.join(n['external']) or 'none'}.")
    log(db, a, f"Can start alone: {'yes' if an['startable_alone'] else 'no'} (confidence {an['confidence']}). " + " ".join(an["reasons"][:3]))
    only_siblings = bool(n["sibling_services"]) and not n["external"] and len(n["sibling_services"]) <= MAX_SIBLINGS and can_build_siblings
    if not an["startable_alone"] and an["confidence"] in ("high", "medium") and not a.config.get("try_anyway"):
        if only_siblings:  # SRIF can build these beside it
            log(db, a, f"It needs {len(n['sibling_services'])} other repositories of this application ({', '.join(n['sibling_services'])}). SRIF will build them in the same sandbox.")
            return an
        raise Stop("Stopped before building: the analysis says this service cannot start on its own"
                   + (f", because it needs {', '.join(n['sibling_services'])}" if n["sibling_services"] else "")
                   + (f" ({' '.join(an['reasons'][:2])})" if an["reasons"] else "")
                   + (f". More than {MAX_SIBLINGS} sibling services, or an external system, is more than one sandbox can provide" if n["sibling_services"] or n["external"] else "")
                   + ". Launch again with 'Try anyway' to build it regardless.", "requires_intervention")
    return an


def revise(db, a: Assessment, entry, src: str, prev: dict | None, failure: str, logs: str, n: int, *args, **kw) -> dict:
    """_revise, but a plan the execution controller refuses goes back to the model with the exact refusals (twice at most) instead of ending the run."""
    tries = 3
    k = 0
    while True:
        try:
            return _revise(db, a, entry, src, prev, failure, logs, n, *args, **kw)
        except Stop as s:
            if "refused by the execution controller" not in str(s):
                raise
            if re.search(r"identical to the plan|nothing about", str(s)):
                tries = 5  # a revision that changed nothing is not a reason to end the run: it is told so more firmly, and given two more asks
            if k + 1 >= tries:
                raise
            log(db, a, f"The controller refused the plan ({' '.join(str(s).split())[:300]}). Sending the refusals back to the model (try {k + 2} of {tries}).")
            failure = (failure + "\n\n" if failure else "") + "Your last plan was REFUSED by the execution controller. Fix exactly these and return the whole plan again:\n" + str(s) + (
                "\nYour last two plans did not change what the failure is about. Make ONE concrete change to the service or Dockerfile the diagnosis names (its fix, or the first of next_likely); do not resend the same plan." if tries == 5 else "")
            k += 1


def _revise(db, a: Assessment, entry, src: str, prev: dict | None, failure: str, logs: str, n: int, analysis: dict | None = None, siblings: list | None = None, first: bool = False, sibling_ctx: dict | None = None) -> dict:
    """Ask the model for a plan: the first one (first=True, prev is SRIF's own starting point) or a revision after a failed attempt. Returns a validated plan or stops as 'requires intervention'."""
    ctx = {**modelprep.gather(src), "support": a.config.get("support_text", ""), "scout": a.config.get("scout_text", ""), "lessons": a.config.get("lessons_text", ""), "seed": a.config.get("seed_text", "")}
    log(db, a, f"Sending {len(ctx['files'])} key files ({ctx['bytes']} characters; {ctx['redactions']} secret-looking values replaced; {len(ctx['skipped'])} files withheld) to {entry.name}.")
    record = {"model": entry.name, "attempt": n, "files_sent": [f["path"] for f in ctx["files"]], "withheld": ctx["skipped"], "redactions": ctx["redactions"]}
    diag = ""
    if failure and "REFUSED by the execution controller" not in failure and a.kind == "sandbox-dast" and agent_link.enabled(a):  # the Diagnostician reads the failed attempt and the repositories first; the planner then gets a cause, not just an excerpt
        diag = agent_link.diagnose(db, entry, a, failure, logs, prev, lambda nm, tx: keep(db, a, f"attempt{n}/{nm}", tx), n - 1)
        if diag:
            log(db, a, "Diagnosis: " + " ".join(diag.split())[:600])
            try:  # keep it against the repository it is about, for this run's later attempts and every later run
                dj0 = modelprep.parse_json(diag)
                if isinstance(dj0, dict) and lessons.record(db, prev or {}, dj0, a.target, a.id):
                    a.config = {**a.config, "lessons_text": lessons.text_for(db, [a.target] + [s.get("repository") for s in (prev or {}).get("siblings", [])])}
            except ValueError:
                pass
            failure = failure + "\n\nDiagnosis from a reader of the failure and the repositories. Apply its fix (and each of next_likely) in this revision, unless a file in the repository contradicts it; if you choose a different fix, say why in unknowns. Do not keep an earlier workaround that the diagnosis shows is failing:\n" + diag
    try:
        for k in range(3):  # two more asks if the reply is not valid JSON (a model sometimes breaks a long reply); the error is shown to it
            agent = agent_link.make(db, entry, a, lambda nm, tx: keep(db, a, f"attempt{n}/{nm}" if n > 1 else nm, tx)) if a.kind == "sandbox-dast" and agent_link.enabled(a) else None
            reply = modelprep.propose(db, entry, ctx, prev, failure, logs, a.id, analysis, siblings, sibling_ctx, a.kind in APP_KINDS, agent=agent)
            if agent:
                log(db, a, f"{reply.get('note')}.")
            record["outcome"], record["cost_usd"] = reply["outcome"], reply["cost_usd"]
            if reply["outcome"] != "ok":
                if k < 2:  # an empty answer (no refusal text) happens now and then; more asks before giving up
                    log(db, a, f"{entry.name} returned no plan ({reply['outcome']}{': ' + reply['note'] if reply.get('note') else ''}). Asking again.")
                    continue
                raise Stop(f"{entry.name} did not return a plan ({reply['outcome']}{": " + reply["note"] if reply.get("note") else ""}). Recorded as insufficient evidence, not as safe.", "requires_intervention")
            record["reply"] = reply["text"][:8000]
            try:
                proposed = modelprep.parse_plan(reply["text"])
                break
            except ValueError as e:
                if k == 2:
                    raise
                log(db, a, f"The reply was not valid JSON ({e}). Asking again.")
                if failure:
                    failure = failure.split("\n\nYour previous reply was not valid JSON")[0] + f"\n\nYour previous reply was not valid JSON ({e}). Return ONE complete, valid JSON object only: double-quoted keys, no comments, no trailing commas, no text outside it."
    except gateway.GatewayError as e:
        keep(db, a, f"model-plan-attempt{n}.json", json.dumps({**record, "error": str(e)}, indent=1))
        raise Stop(f"The model could not prepare a plan: {e}", "requires_intervention")
    except ValueError as e:
        keep(db, a, f"model-plan-attempt{n}.json", json.dumps({**record, "error": str(e)}, indent=1))
        raise Stop(f"The model's reply could not be used: {e}", "requires_intervention")
    except Stop:
        keep(db, a, f"model-plan-attempt{n}.json", json.dumps(record, indent=1))
        raise
    ask = proposed.pop("need_more_budget", None) if isinstance(proposed, dict) else None
    if ask:  # the planner was told it is at 80% of the run's model budget and said it cannot finish: one extra budget, once, on the record
        if not a.config.get("budget_extra_usd"):
            a.config = {**a.config, "budget_extra_usd": float(config.get("models.budget_usd"))}
            log(db, a, f"The planner asked for more model budget: {str(ask)[:300]}. Granted once: ${config.get('models.budget_usd')} more.")
        else:
            log(db, a, f"The planner asked for more model budget again ({str(ask)[:200]}). The extra was already granted; not granted twice.")
    if a.config.get("seed") and isinstance(proposed, dict):  # the team's own definitions replace the model's version of the same services
        proposed, pinned = composeseed.pin(proposed, a.config["seed"])
        if pinned:
            log(db, a, "Pinned to the team's compose file: " + "; ".join(x.split(" uses ")[0] for x in pinned) + ".")
    app_ = proposed.get("app") if isinstance(proposed.get("app"), dict) else {}
    dtext = proposed.pop("dockerfile_text", None) or app_.pop("dockerfile_text", None)  # not part of the plan format: applied here, then recorded as stand-ins (models sometimes nest them in app)
    dsubs = proposed.pop("image_substitutions", None) or app_.pop("image_substitutions", None)
    ddiff = proposed.pop("runtime_differences", None) or app_.pop("runtime_differences", None)
    sib_texts = {}  # a sibling's model-written Dockerfile: held until its repository is fetched (ensure_siblings writes it), disclosed as a stand-in
    for sb in proposed.get("siblings") if isinstance(proposed.get("siblings"), list) else []:
        if isinstance(sb, dict):
            b_ = sb.get("build") if isinstance(sb.get("build"), dict) else {}
            t_ = sb.pop("dockerfile_text", None) or b_.pop("dockerfile_text", None)
            if isinstance(t_, str) and t_.strip() and len(t_) <= prepare.MAX_DOCKERFILE and isinstance(sb.get("name"), str):
                sib_texts[sb["name"]] = t_
                sb["build"] = {"dockerfile": prepare.MODEL_DOCKERFILE}
    pre = "" if n == 1 else f"attempt{n}/"
    standins, berrs, bfiles = prepare.apply_model_build(src, proposed, dtext, dsubs, planlib.image_patterns(config.get("dsari.base_images"))[0], entry.name, ddiff) if (dtext or dsubs or ddiff) else ([], [], {})
    p, errs = planlib.validate(proposed, repositories=set(siblings or []), partial=True)  # a sibling's Dockerfile and port are filled in from its repository afterwards
    errs = berrs + errs
    if a.kind in APP_KINDS and not first and prev:  # sticky: a revision fixes a failing sibling, it may not delete it
        dropped = [s["name"] for s in prev.get("siblings", []) if s.get("name") not in {x.get("name") for x in p.get("siblings", [])}]
        if dropped:
            errs.append(f"the revision removed sibling {', '.join(dropped)}; in a full application test a failing sibling must be fixed, not dropped")
    if a.kind == "sandbox-dast" and not errs:  # the Reviewer: refuse a plan that repeats a known waste before it costs a build (also the first plan: the static checks need no earlier attempt)
        try:
            dj = modelprep.parse_json(diag) if diag else None
        except ValueError:
            dj = None
        hosts_ = planlib.hosts(config.get("dsari.registries"))[0]
        errs += reviewer.review(p, None if first else prev, dj, {**sib_texts, **({"app": dtext} if dtext else {})}, a.config.get("sibling_dockerfiles", {}), hosts_)
    a.config = {**a.config, "sibling_dockerfiles": sib_texts or a.config.get("sibling_dockerfiles", {})}
    df0 = (p.get("app", {}).get("build") or {}).get("dockerfile")
    if not (dtext or dsubs or ddiff):  # nothing new this attempt: the earlier model-written recipe (and its stand-ins) still applies only if the plan still points at it
        standins = a.config.get("standins", []) if df0 in (prepare.MODEL_DOCKERFILE, prepare.MODEL_SUBSTITUTED) else []
    standins = standins + [{"kind": "dockerfile", "what": f"the build recipe (Dockerfile) of sibling {nm} was written by the model; the repository's own was not used", "by": entry.name} for nm in a.config.get("sibling_dockerfiles", {}) if nm in {x.get("name") for x in p.get("siblings", [])}]
    if not berrs:
        a.config = {**a.config, "standins": standins}  # the current attempt's stand-ins: what the result must disclose
        keep(db, a, pre + "standins.json", json.dumps(standins, indent=1))
        for path, text in bfiles.items():
            keep(db, a, pre + path.rsplit("/", 1)[-1], text)  # kept so a plan that worked can be reused later with its Dockerfile
        for sd in standins:
            log(db, a, "STAND-IN: " + (f"base image {sd['from']} replaced by {sd['to']} ({sd['reason']})" if sd["kind"] == "base_image" else sd["what"]))
    df = (p.get("app", {}).get("build") or {}).get("dockerfile")
    if not errs and df and not os.path.isfile(os.path.join(src, df)):
        errs.append(f"app.build.dockerfile {df} does not exist in the repository")
    keep(db, a, f"model-plan-attempt{n}.json", json.dumps({**record, "validated": p, "errors": errs}, indent=1))
    if errs:
        raise Stop("The model's plan was refused by the execution controller:\n- " + "\n- ".join(errs), "requires_intervention")
    log(db, a, f"Plan {'prepared' if first else 'revised'} by {entry.name} (cost ${reply['cost_usd']:.4f}).")
    for u in p.get("unknowns", []):
        log(db, a, f"Unknown: {u}")
    return p


class StrixStop(Stop):
    """Strix itself failed (not the build): never retried as a plan failure, never reported as 'the application would not start'."""


def rerate(db, finding_id: int):
    """A finished test can change the rating of every risk holding the finding (rung-aware risk): re-rate them, history row only if it moved."""
    from types import SimpleNamespace
    from . import routes_risk
    from .models import Risk, RiskFinding
    who = SimpleNamespace(username="srif-worker")
    for r in db.query(Risk).join(RiskFinding, RiskFinding.risk_id == Risk.id).filter(RiskFinding.finding_id == finding_id):
        routes_risk.reassess(db, r, who, only_if_changed=True)
    db.commit()


def strix_test(db, a: Assessment, f: Finding, entry, ex: compute.Executor, src: str, sha: str, archive: str, live: dict | None = None):
    """Brief -> Strix -> conclusion for one finding, all on the one model entry set for task 'dsari_exploit'. live={"env_id", "url"}: the running
    sandbox Strix attacks (DSARI Test exploitability); None: a source checkout only (AI code review). Evidence of a live run is kept under exploit/."""
    pre = "exploit/" if live else ""
    run_id = ""
    try:
        stage(db, a, "briefing")
        description = (f.detail or {}).get("description") or f.title
        standins = a.config.get("standins") or [] if live else []
        sin_txt = scope.standins_text(standins)
        bsys, busr = ((exploit.BRIEF_LIVE_SYSTEM, exploit.brief_live_user(f, f.repository, sha, description, live["url"], sin_txt)) if live
                      else (exploit.BRIEF_SYSTEM, exploit.brief_user(f, f.repository, sha, description)))
        brief = gateway.complete(db, entry, bsys, busr, "exploit_brief", a.id, 4000)
        if brief["outcome"] != "ok":
            raise StrixStop(f"{entry.name} did not return a testing brief ({brief['outcome']}).", "requires_intervention")
        brief_text = brief["text"].strip()
        keep(db, a, pre + "brief.txt", brief_text)
        log(db, a, f"Brief written by {entry.name} (cost ${brief['cost_usd']:.4f}).")

        stage(db, a, "assessing")
        bases = planlib.image_patterns(config.get("dsari.base_images"))[0]
        scan_mode, max_budget, timeout_min = config.get("dsari.strix_scan_mode"), float(config.get("dsari.strix_max_budget_usd")), int(float(config.get("dsari.strix_timeout_minutes")))
        llm_host = gateway.llm_host(entry)
        run_id = ex.strix_create(f"finding-{f.id}", gateway.strix_env(entry), scan_mode, max_budget, timeout_min, bases,
                                  registries=[llm_host] if llm_host else [],
                                  environment_id=live["env_id"] if live else "", target_url=live["url"] if live else "")["id"]
        a.config = {**(a.config or {}), "model": entry.name}  # which model Strix used, for the monthly spend report
        log(db, a, f"Strix run {run_id} provisioned (scan mode {scan_mode}, max budget ${max_budget:.2f}, {timeout_min} min limit, may reach {llm_host or 'nothing'} for its model).")
        ex.strix_upload(run_id, archive)
        ex.strix_start(run_id, brief_text)
        end = time.time() + timeout_min * 60 + 120
        while True:
            time.sleep(5)
            st = ex.strix_status(run_id)
            if st["state"] != "running":
                break
            db.refresh(a)
            if a.cancel_requested:
                raise Stop("Cancelled on request.")
            if time.time() > end:
                raise StrixStop("Strix did not stop at its own time limit.", "timed_out")
        a.log = (a.log + st["log"][-5000:])[-50_000:]
        rep = ex.strix_report(run_id)
        keep(db, a, pre + "strix-run.json", json.dumps(rep["report"], indent=1) if rep["report"] else "{}")
        finished = st["state"] == "ok" and bool(rep["report"])
        strix_summary = exploit.strix_report_summary(rep["report"]) if rep["report"] else f"Strix did not produce a report ({st.get('error') or 'no run.json'})."
        log(db, a, f"Strix finished: {'a report was produced' if finished else 'no usable report'}.")
        if not finished:  # a failed run (even one that left a partial run.json) is not evidence: say why, never ask a model to conclude from it
            keep(db, a, pre + "strix-failure.txt", (st.get("log") or "")[-20_000:])
            raise StrixStop(exploit.strix_failure({**st, "log": st.get("log", "")}, timeout_min, max_budget), "failed")

        stage(db, a, "concluding")
        concl = gateway.complete(db, entry, exploit.CONCLUDE_SYSTEM, exploit.conclude_user(f, brief_text, strix_summary, finished, sin_txt), "exploit_conclude", a.id, 4000)  # a reasoning model spends part of this thinking: 800 cut the JSON off mid-reply
        keep(db, a, pre + "conclusion-raw.txt", concl.get("text") or f"(no text; outcome {concl['outcome']})")
        result = exploit.parse_conclusion(concl["text"]) if concl["outcome"] == "ok" else {"outcome": "insufficient_evidence", "confidence": "low",
                 "rationale": f"The conclusion step did not return an answer ({concl['outcome']}); recorded as insufficient evidence, never as safe."}
        result = exploit.cap_for_standins(result, standins)
        if not finished and result["outcome"] not in ("insufficient_evidence",):
            result["rationale"] += " (Strix's run did not finish normally; this reading is weaker than usual.)"
        stmt = (scope.exploit_live_statement(f.repository, sha, result["outcome"], result["confidence"], scan_mode, finished, live["url"], standins) if live
                else scope.exploit_statement(f.repository, sha, result["outcome"], result["confidence"], scan_mode, finished))
        keep(db, a, pre + "conclusion.json", json.dumps(result, indent=1))
        keep(db, a, pre + "scope-statement.txt", stmt)
        a.summary = result["outcome"].replace("_", " ") + f" ({result['confidence']} confidence)"
        a.config = {**a.config, "scope": stmt, "conclusion": result}
        log(db, a, f"Conclusion: {a.summary}. {result['rationale']}")
        if not live:  # a live test is finished by run_dynamic, after the sandbox is destroyed and its own evidence kept
            a.status, a.finished_at = "completed", now()
        db.commit()
        rerate(db, f.id)
    finally:
        if run_id:
            try:
                ex.strix_destroy(run_id)
            except compute.ProviderError as e:
                log(db, a, f"WARNING: Strix run {run_id} not confirmed destroyed ({e}).")


def run_code_review(db, a: Assessment):
    """AI code review for one finding (SAST page; was the first "Test exploitability"). Strix examines
    a source checkout of the finding's own commit; it does not build or deploy the application (that is the next increment).
    Brief, Strix run and conclusion all use the one model entry set for task 'dsari_exploit' (Admin > Models)."""
    if a.finding_id is None and (a.config or {}).get("claim_ids"):
        return run_review_batch(db, a)
    f = db.get(Finding, a.finding_id)
    if not f:
        raise Stop("The finding this test was for no longer exists.", "requires_intervention")
    entry, why = gateway.check_for(db, "dsari_exploit", "source")
    if not entry:
        raise Stop(why, "requires_intervention")
    token, base = config.get("gitlab.token"), config.get("gitlab.url").rstrip("/")
    if not token:
        raise Stop("GitLab token is not configured (Admin > Settings).")
    try:
        ex = compute.Executor()
    except compute.ProviderError as e:
        raise Stop(str(e), "requires_intervention")
    work = tempfile.mkdtemp(prefix="srif-exploit-")
    try:
        stage(db, a, "preparing")
        src, sha = fetch_repo(db, a, work, base, token, target=f.repository)
        sha = f.commit_sha or sha
        log(db, a, f"Source: {f.repository} commit {sha[:12] or 'unknown'}, for finding {f.source_id}.")

        archive = os.path.join(work, "src.tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            t.add(src, arcname=".")
        strix_test(db, a, f, entry, ex, src, sha, archive)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run_review_batch(db, a: Assessment):
    """Targeted Intelligent SAST for a batch (automatic evidence, rung 1): ONE pull of one repository and one Strix read, source only, for every finding in config["claim_ids"].
    The same claim lines, reconcile and code-checked verdicts as the sandbox rung, written per finding as read-rung evidence. A read that quotes the code path is a positive; it never builds anything."""
    entry, why = gateway.check_for(db, "dsari_exploit", "source")
    rentry = gateway.entry_for(db, "srif_standard", "findings")
    if not entry or not rentry:
        raise Stop(why or "No model is set for 'SRIF build plans'.", "requires_intervention")
    token, base = config.get("gitlab.token"), config.get("gitlab.url").rstrip("/")
    if not token:
        raise Stop("GitLab token is not configured (Admin > Settings).")
    fs = [dict(id=f.id, kind=f.kind, title=f.title, component=f.component, location=f.location, source_id=f.source_id, cvss_score=f.cvss_score, kev=f.kev, severity_label=f.severity_label)
          for f in db.query(Finding).filter(Finding.id.in_(a.config["claim_ids"]), Finding.state == "open")]
    claims = extdast.pick_claims(fs)
    if not claims:
        raise Stop("None of the findings in this batch is still open and reachable.", "failed")
    try:
        ex = compute.Executor()
    except compute.ProviderError as e:
        raise Stop(str(e), "requires_intervention")
    work, run_id = tempfile.mkdtemp(prefix="srif-read-"), ""
    try:
        stage(db, a, "preparing")
        src, sha = fetch_repo(db, a, work, base, token)
        log(db, a, f"Source: {a.target} commit {sha[:12] or 'unknown'}. Strix reads it for {len(claims)} suspected weakness(es); the application is not built or run.")
        archive = os.path.join(work, "src.tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            t.add(src, arcname=".")
        stage(db, a, "assessing")
        bases = planlib.image_patterns(config.get("dsari.base_images"))[0]
        scan_mode, max_budget, timeout_min = config.get("dsari.strix_scan_mode"), float(config.get("dsari.sast_max_budget_usd")), int(float(config.get("dsari.sast_timeout_minutes")))
        llm_host = gateway.llm_host(entry)
        run_id = ex.strix_create(f"read-{a.id}", gateway.strix_env(entry), scan_mode, max_budget, timeout_min, bases, registries=[llm_host] if llm_host else [])["id"]
        a.config = {**(a.config or {}), "model": entry.name, "claims": claims}
        log(db, a, f"Strix run {run_id} provisioned (scan mode {scan_mode}, max budget ${max_budget:.2f}, {timeout_min} min limit).")
        ex.strix_upload(run_id, archive)
        ex.strix_start(run_id, exploit.read_claims_brief(claims))
        end = time.time() + timeout_min * 60 + 120
        while True:
            time.sleep(5)
            st = ex.strix_status(run_id)
            if st["state"] != "running":
                break
            db.refresh(a)
            if a.cancel_requested:
                raise Stop("Cancelled on request.")
            if time.time() > end:
                raise StrixStop("Strix did not stop at its own time limit.", "timed_out")
        a.log = (a.log + st["log"][-5000:])[-50_000:]
        rep = ex.strix_report(run_id)
        keep(db, a, "strix-run.json", json.dumps(rep["report"], indent=1) if rep["report"] else "{}")
        for name, txt in (rep.get("files") or {}).items():
            keep(db, a, "strix/" + name, txt)
        if not (st["state"] == "ok" and rep["report"]):
            keep(db, a, "strix-failure.txt", (st.get("log") or "")[-20_000:])
            raise StrixStop(exploit.strix_failure({**st, "log": st.get("log", "")}, timeout_min, max_budget) + " No findings were changed.", "failed")
        items = exploit.strix_md_items(rep.get("files") or {})
        said = extdast.parse_claim_lines(list((rep.get("files") or {}).values()) + [json.dumps(rep["report"] or {})])
        stage(db, a, "reconciling")
        product = (db.get(Application, a.application_id).product or "")
        narrative = "\n".join((rep.get("files") or {}).values())
        rec_raw = gateway.complete(db, rentry, extdast.RECONCILE_SYSTEM, extdast.reconcile_user(product, claims, said, items, [], narrative), "read_reconcile", a.id, 6000)
        keep(db, a, "reconcile-raw.txt", rec_raw.get("text") or f"(no text; outcome {rec_raw['outcome']})")
        rec = extdast.parse_reconcile(rec_raw["text"]) if rec_raw["outcome"] == "ok" else None
        if rec is None:
            raise StrixStop(f"The reconcile step ({rentry.name}) gave no usable answer, so no finding was updated.", "failed")
        said = extdast.adopt_prose(said, rec, narrative)
        n = pentest_store.counts(pentest_store.write_verdicts(db, a, claims, said, items, rec, rentry.name))  # a read never moves a rating (ladder.risk_state), so no rerate
        a.summary = f"of {len(claims)} finding(s) read: {n['found']} confirmed from the code, {n['possible']} possible, {n['not_found']} followed and not exploitable, {n['not_tested']} not examined"
        a.config = {**a.config, "scope": f"Strix ({scan_mode} scan) read the source of {a.target} at commit {sha[:12]}. The application was not built or run: a negative here says only that the code reading found no path."}
        log(db, a, a.summary)
        a.status, a.finished_at = "completed", now()
        db.commit()
    except compute.ProviderError as e:
        raise StrixStop(f"The executor refused or lost the Strix run: {e}", "failed")
    finally:
        if run_id:
            try:
                ex.strix_destroy(run_id)
            except compute.ProviderError as e:
                log(db, a, f"WARNING: Strix run {run_id} not confirmed destroyed ({e}).")
        shutil.rmtree(work, ignore_errors=True)


def run_ai_sast(db, a: Assessment):
    """AI code scan (SAST page): Strix reads a whole repository, source only. What it reports is extracted by the model into findings and ingested like any
    scanner's: re-found ones update, ones a later complete scan no longer reports become no_longer_detected. An unusable run never touches existing findings."""
    entry, why = gateway.check_for(db, "dsari_exploit", "source")
    if not entry:
        raise Stop(why, "requires_intervention")
    token, base = config.get("gitlab.token"), config.get("gitlab.url").rstrip("/")
    if not token:
        raise Stop("GitLab token is not configured (Admin > Settings).")
    try:
        ex = compute.Executor()
    except compute.ProviderError as e:
        raise Stop(str(e), "requires_intervention")
    work, run_id = tempfile.mkdtemp(prefix="srif-sast-"), ""
    try:
        stage(db, a, "preparing")
        src, sha = fetch_repo(db, a, work, base, token)
        log(db, a, f"Source: {a.target} commit {sha[:12] or 'unknown'}. Strix reads it; the application is not built or run.")
        archive = os.path.join(work, "src.tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            t.add(src, arcname=".")
        stage(db, a, "assessing")
        bases = planlib.image_patterns(config.get("dsari.base_images"))[0]
        scan_mode, max_budget, timeout_min = config.get("dsari.strix_scan_mode"), float(config.get("dsari.sast_max_budget_usd")), int(float(config.get("dsari.sast_timeout_minutes")))
        llm_host = gateway.llm_host(entry)
        run_id = ex.strix_create(f"sast-{a.id}", gateway.strix_env(entry), scan_mode, max_budget, timeout_min, bases, registries=[llm_host] if llm_host else [])["id"]
        a.config = {**(a.config or {}), "model": entry.name}  # which model Strix used, for the monthly spend report
        log(db, a, f"Strix run {run_id} provisioned (scan mode {scan_mode}, max budget ${max_budget:.2f}, {timeout_min} min limit).")
        ex.strix_upload(run_id, archive)
        ex.strix_start(run_id, exploit.SAST_BRIEF)
        end = time.time() + timeout_min * 60 + 120
        while True:
            time.sleep(5)
            st = ex.strix_status(run_id)
            if st["state"] != "running":
                break
            db.refresh(a)
            if a.cancel_requested:
                raise Stop("Cancelled on request.")
            if time.time() > end:
                raise StrixStop("Strix did not stop at its own time limit.", "timed_out")
        a.log = (a.log + st["log"][-5000:])[-50_000:]
        rep = ex.strix_report(run_id)
        keep(db, a, "strix-run.json", json.dumps(rep["report"], indent=1) if rep["report"] else "{}")
        for name, txt in (rep.get("files") or {}).items():
            keep(db, a, "strix/" + name, txt)
        finished = st["state"] == "ok" and bool(rep["report"])
        if not finished:
            keep(db, a, "strix-failure.txt", (st.get("log") or "")[-20_000:])
            raise StrixStop(exploit.strix_failure({**st, "log": st.get("log", "")}, timeout_min, max_budget) + " No findings were changed.", "failed")
        report_text = exploit.strix_report_summary(rep["report"])
        items = exploit.strix_md_items(rep.get("files") or {})
        if items:
            log(db, a, f"{len(items)} findings read directly from Strix's own vulnerability files (no model needed).")
        else:  # no vulnerability files: the model reads Strix's report instead
          stage(db, a, "extracting")
          ext = gateway.complete(db, entry, exploit.EXTRACT_SYSTEM, exploit.extract_user(a.target, report_text, rep.get("files") or {}), "sast_extract", a.id, 8000)
          keep(db, a, "extraction-raw.txt", ext.get("text") or f"(no text; outcome {ext['outcome']})")
          items = exploit.sast_items(ext["text"]) if ext["outcome"] == "ok" else None
          if items is None:
              raise StrixStop(f"Strix finished, but {entry.name} did not return a readable list of its findings ({ext['outcome']}). Existing findings were left unchanged; the raw reply and Strix's report are in the evidence.", "requires_intervention")
        r = scans.ingest(db, a.application_id, scans.KINDS["ai-sast"]["source"], a.target, sha, items)
        db.refresh(a)
        a.summary = f"{r['total']} findings ({r['created']} new)"
        a.config = {**a.config, "scope": f"Strix ({scan_mode} scan) read the source of {a.target} at commit {sha[:12]}. The application was not built or run; findings are an AI reading of the code, not confirmed exploits. "
                                         f"{len(items)} reported: {r['created']} new, {r['updated']} still present; {r['no_longer_detected']} earlier AI-scan findings no longer reported."}
        log(db, a, f"{r['total']} findings: {r['created']} new, {r['updated']} still present, {r['no_longer_detected']} no longer detected.")
        a.status, a.finished_at = "completed", now()
        db.commit()
    finally:
        if run_id:
            try:
                ex.strix_destroy(run_id)
            except compute.ProviderError as e:
                log(db, a, f"WARNING: Strix run {run_id} not confirmed destroyed ({e}).")
        shutil.rmtree(work, ignore_errors=True)


def retained_plan(db, target: str, resume: int = 0) -> tuple[dict, int, dict, list, dict] | None:
    """The plan of the latest run of this repository that actually worked: a build check whose probes all passed, or a DSARI test whose sandbox checks all passed.
    Its plan is stored as evidence (the last attempt's, which is the one that passed). Saves the model's cost, and its non-determinism, on every later run."""
    if resume:  # a build cycle that is continued starts from where the failed one stopped (its last plan), unless an earlier run of this repository passed
        hit = retained_plan(db, target)
        if hit:
            return hit
    runs = [db.get(Assessment, resume)] if resume else db.query(Assessment).filter(Assessment.target == target, Assessment.kind.in_(("dynamic", "exploit", "sandbox-dast")), Assessment.status == "completed").order_by(Assessment.id.desc()).limit(15)
    for r in runs:
        if not r:
            continue
        m = re.search(r"(\d+) of (\d+) probes passed", (r.summary if r.kind == "dynamic" else r.log) or "")
        if not resume and (not m or m.group(1) == "0" or (m.group(1) != m.group(2) if r.kind == "dynamic" else not onboard.probes_ok(r.log or ""))):  # every check passed, or the only failures are 4xx answers (the application is up)
            continue
        best, plan = -1, None
        ev = {e.name: e.content for e in db.query(EvidenceArtifact).filter(EvidenceArtifact.assessment_id == r.id)}
        for name, content in ev.items():
            k = re.fullmatch(r"(?:attempt(\d+)/)?plan\.json", name)
            if k and int(k.group(1) or 1) > best:
                try:
                    best, plan = int(k.group(1) or 1), json.loads(content)
                except ValueError:
                    pass
        if plan:
            def latest(n):  # an attempt stores a recipe only when it changed: take the newest one at or before the attempt whose plan is replayed
                for k in range(best, 0, -1):
                    if (pre := "" if k == 1 else f"attempt{k}/") + n in ev:
                        return ev[pre + n]
            files = {f".srif/{n}": t for n in ("model.Dockerfile", "model-substituted.Dockerfile") if (t := latest(n))}  # a Dockerfile the model wrote for the plan that worked
            try:
                standins = json.loads(latest("standins.json") or "[]")
            except ValueError:
                standins = []
            return plan, r.id, files, standins, (r.config or {}).get("sibling_dockerfiles") or {}  # a whole-application plan also needs its siblings' model-written Dockerfiles
    return None


def run_dynamic(db, a: Assessment):
    """Repository -> plan -> controlled build -> disposable deployment -> probe -> evidence -> sandbox destroyed (MVP Phase 2, slice 1).

    The worker never builds or runs the code: the executor on the execution VM does. The GitLab token stays here; the executor
    gets a tarball. The sandbox is destroyed whatever happens; the evidence is kept here first.
    """
    token, base = config.get("gitlab.token"), config.get("gitlab.url").rstrip("/")
    if not token:
        raise Stop("GitLab token is not configured (Admin > Settings).")
    try:
        ex = compute.Executor()
    except compute.ProviderError as e:
        raise Stop(str(e), "requires_intervention")
    end = time.time() + int(a.config.get("max_minutes", 60)) * 60
    work = tempfile.mkdtemp(prefix="srif-dyn-")
    try:
        stage(db, a, "preparing")
        src, sha = fetch_repo(db, a, work, base, token)
        log(db, a, f"Source: {a.target} commit {sha[:12] or 'unknown'}")
        sup_archive = ""
        if a.kind == "sandbox-dast":
            sup_archive, sup_text = fetch_support(db, a, work, base, token)
            sup_archive, sup_text = schema_scout(db, a, work, src, sup_archive, sup_text)
            seed = composeseed.load(os.path.join(work, "support")) if sup_archive else {}
            realms = identities.find(os.path.join(work, "support")) if sup_archive else []
            kc = next((n for n, d in (seed.get("services") or {}).items() if "keycloak" in d.get("image", "")), "keycloak")
            a.config = {**a.config, "support_text": sup_text, "seed": seed, "seed_text": composeseed.text_for(seed)}
            if realms:
                identities.HELD[a.id] = (identities.text(realms, kc), identities.pairs(realms))  # passwords stay out of the stored configuration
            if realms:
                log(db, a, f"Test identities for the attacker, from the team's own files: {identities.summary(realms)}.")
            if seed:
                log(db, a, f"The team's own compose file ({', '.join(seed['source'])}) defines {', '.join(seed['services'])}: the plan is pinned to those definitions, the model does not rewrite them.")
            db.commit()
        bases = planlib.image_patterns(config.get("dsari.base_images"))[0]
        product = db.get(Application, a.application_id).product
        conns = [c for c in db.query(RegistryConnection) if c.product in ("", product)]
        for c in conns:  # a registry connection in scope for this product joins the allow-lists for this run
            host = urlparse(c.url).netloc.lower()
            if c.purpose in ("images", "both") and "/dependency_proxy/containers" not in c.url and f"{host}/*" not in bases:  # the dependency proxy is a route to Docker Hub images, not a grant to pull anything at gitlab.com
                bases.append(f"{host}/*")
        subs = {s.source: s.target for s in db.query(ImageSubstitution)}
        proposed, basis = prepare.prepare(src, bases, subs)
        retained = None
        if not basis.startswith(".srif/plan.json"):  # a plan the team wrote in the repository is theirs; otherwise reuse the last one that worked (a full application test too: re-analysing gave a different set of siblings and a failed build, run 134)
            hit = retained_plan(db, a.target, int(a.config.get("resume_from") or 0))
            if hit:
                rp, rerrs = planlib.validate(hit[0], repositories={x.get("repository") for x in hit[0].get("siblings") or [] if isinstance(x, dict)})
                df = ((rp.get("app") or {}).get("build") or {}).get("dockerfile")
                for path, text in hit[2].items():  # restore the model-written Dockerfile the plan refers to
                    os.makedirs(os.path.join(src, ".srif"), exist_ok=True)
                    with open(os.path.join(src, path), "w") as fh:
                        fh.write(text)
                    keep(db, a, os.path.basename(path), text)  # stored again under this run, or a replay of a replay finds no recipe (HostedPage run 163)
                if hit[3]:
                    keep(db, a, "standins.json", json.dumps(hit[3]))
                if not rerrs and (not df or os.path.isfile(os.path.join(src, df))):
                    retained, proposed, basis = hit[1], hit[0], f"the plan that worked in run id {hit[1]} (retained)"
                    a.config = {**a.config, "standins": hit[3], "sibling_dockerfiles": hit[4]}
        p, errs = planlib.validate(proposed, repositories={x.get("repository") for x in proposed.get("siblings") or [] if isinstance(x, dict)} if retained else None)
        keep(db, a, "preparation.json", json.dumps({"basis": basis, "commit": sha, "proposed": proposed, "validated": p, "errors": errs}, indent=1))
        log(db, a, f"Plan from {basis}.")
        for u in p.get("unknowns", []):
            log(db, a, f"Unknown: {u}")
        entry, why_plan = gateway.check_for(db, "srif_standard", "source")
        analyser, why_analyse = gateway.check_for(db, "srif_analyse", "source")
        if retained:
            log(db, a, f"Reusing the plan that worked in run id {retained}: the model is not asked to analyse or plan, and is asked to revise only if this plan fails.")
            analyser = None
        elif not analyser:
            log(db, a, f"Repository analysis skipped. {why_analyse}")
        # the projects SRIF has seen for this application; a full application test may also use any repository onboarded under the same product (Decision 43)
        own = db.get(Application, a.application_id)
        ids = [a.application_id]
        if a.kind in APP_KINDS and own and own.product:
            ids = [i for (i,) in db.query(Application.id).filter_by(product=own.product)]
        siblings = sorted(r for (r,) in db.query(Observation.repository).filter(Observation.application_id.in_(ids)).distinct() if r != a.target)
        analysis = analyse_repo(db, a, analyser, src, siblings, proposed, can_build_siblings=bool(entry)) if analyser else None  # may stop the run early
        sib_cache: dict = {}  # sibling repository -> its checked-out source, fetched once per run
        a.config = {**a.config, "lessons_text": lessons.text_for(db, [a.target] + list(sib_cache) + [r for r in ((analysis or {}).get("needs", {}).get("sibling_services") or [])])}
        agent_link.ROOTS[a.id] = {"app": src, "support": os.path.join(work, "support"), "siblings": sib_cache}  # what the planner agent may read; ponytail: entries are tiny and live until the worker restarts
        sib_ctx: dict = {}
        for repo in ((analysis or {}).get("needs", {}).get("sibling_services") or [])[:MAX_SIBLINGS]:  # what the model needs to see to write their entries
            try:
                d = os.path.join(work, f"sib{len(sib_cache)}")
                os.mkdir(d)
                sib_cache[repo] = fetch_repo(db, a, d, base, token, target=repo)[0]
                sib_ctx[repo] = modelprep.gather(sib_cache[repo])
            except Stop as s:
                log(db, a, f"Could not read sibling {repo} ({str(s).splitlines()[0]}).")
        if entry and not retained and a.kind == "sandbox-dast" and agent_link.enabled(a):  # the Config scout reads the real configuration of everything before the first plan, for every application
            st = agent_link.scout(db, entry, a, f"Application under test: {a.target}. Siblings the analysis expects: {', '.join(sib_cache) or 'none'}.", lambda nm, tx: keep(db, a, nm, tx))
            if st:
                a.config = {**a.config, "scout_text": st}
                log(db, a, f"Config scout: {len(st)} characters of configuration and start-up findings handed to the planner.")
            else:
                log(db, a, "Config scout: nothing usable; planning without it.")
        if entry and not retained:
            try:  # the model writes the first plan; SRIF's own plan is its starting point and the fallback
                p = revise(db, a, entry, src, None if errs else p, "", "", 1, analysis, siblings, first=True, sibling_ctx=sib_ctx)
            except Stop as s:
                if errs or a.kind in APP_KINDS:  # a full application test never falls back to SRIF's frontend-only plan
                    raise
                log(db, a, f"The model's plan was not used ({' '.join(str(s).split())}). Using SRIF's own plan.")
            missing = [r for r in ((analysis or {}).get("needs", {}).get("sibling_services") or [])[:MAX_SIBLINGS] if r not in {x.get("repository") for x in p.get("siblings", [])}]
            if a.kind in APP_KINDS and missing:  # a full application test must include what the application talks to: send the plan back once, not a silent frontend-only test
                log(db, a, f"The plan left out {', '.join(missing)}; a full application test must include them. Asking the model once more.")
                try:
                    p = revise(db, a, entry, src, p, f"The plan left out {', '.join(missing)}. This is a full application test, so each MUST be added under siblings with its infrastructure and seed data. "
                               "If its own Dockerfile expects an artifact built elsewhere (a CI-built jar), write dockerfile_text for that sibling that builds it from source with the repository's own build tool (for example the Gradle wrapper). "
                               "Credentials for private GitLab package registries ARE supplied to builds, so a private dependency is not a reason to leave it out.", "", 0, analysis, siblings, sibling_ctx=sib_ctx)
                except Stop as s:
                    raise Stop(f"The model could not produce a plan that includes {', '.join(missing)} ({' '.join(str(s).split())}). A full application test does not fall back to a frontend-only test.", "requires_intervention")
        elif errs:
            raise Stop("The plan was refused by the execution controller:\n- " + "\n- ".join(errs), "requires_intervention")
        archive = os.path.join(work, "src.tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            t.add(src, arcname=".")
        attempts = (int(a.config.get("max_attempts") or 6) if a.kind in APP_KINDS else MAX_ATTEMPTS) if entry else 1  # a whole application has more to get wrong: more revisions
        regs = planlib.hosts([urlparse(base).hostname or ""] + planlib.hosts(config.get("dsari.registries"))[0]
                             + [urlparse(c.url).hostname or "" for c in conns if c.purpose in ("packages", "both")])[0]
        creds = [{"name": c.name, "kind": c.kind, "host": urlparse(c.url).hostname or "", "url": c.url, "purpose": c.purpose, "username": c.username, "token": config.decrypt(c.token)}
                 for c in sorted(conns, key=lambda c: c.product == "") if c.token]  # this product's own first, then shared
        if creds:
            log(db, a, "Registry credentials passed to this sandbox (build stages and image pulls only, never the running app): " + ", ".join(c["name"] for c in creds) + ".")
        log(db, a, "Build may reach (HTTPS, through the executor's proxy): " + ", ".join(regs))
        log(db, a, "Base images allowed: " + (", ".join(bases) or "none"))
        carry = {"logs": "", "support": sup_archive}
        if a.kind in APP_KINDS and not a.config.get("build_only"):  # a build cycle only proves the application builds and starts
            carry["hook"] = lambda env_id, plan: strix_app(db, a, gateway.entry_for(db, "dsari_exploit", "source"), ex, env_id, plan, sha)
        if a.kind == "exploit":
            fx, xentry = db.get(Finding, a.finding_id), gateway.entry_for(db, "dsari_exploit", "source")

            def hook(env_id, plan):
                if not plan["app"].get("http", True):
                    raise Stop("This application does not serve HTTP (it is a batch job or worker), so there is nothing for Strix to attack over the network.", "requires_intervention")
                stage(db, a, "assessing")
                try:
                    strix_test(db, a, fx, xentry, ex, src, sha, archive, live={"env_id": env_id, "url": f"http://app:{plan['app']['port']}"})
                except compute.ProviderError as e:
                    raise StrixStop(f"The executor refused or lost the Strix run: {e}", "failed")
            carry["hook"] = hook
        used = 1
        prev_walls: dict[str, str] = {}
        sigs: list[str] = []
        try:
            for n in range(1, attempts + 1):
                used = n
                try:
                    p, sib_archives = ensure_siblings(db, a, p, work, base, token, bases, subs, set(siblings), sib_cache)
                    with tarfile.open(archive, "w:gz") as t:  # again every attempt: a revision may have written a Dockerfile into src since the last pack
                        t.add(src, arcname=".")
                    st = run_sandbox(db, a, ex, p, archive, regs, bases, creds, end, n, carry, sib_archives)
                    break
                except Stop as s:
                    db.refresh(a)
                    if n == attempts or a.cancel_requested or not retryable(s):
                        if not entry and retryable(s):
                            log(db, a, f"The plan was not revised. {why_plan}")
                        raise
                    text = str(s) + "\n" + carry["logs"]
                    walls, sig = onboard.hard_stops(text), onboard.failure_signature(text)
                    again = walls.keys() & prev_walls.keys()  # the same thing a plan cannot fix, twice running: stop and say what a person must do
                    if again:
                        raise Stop("Cannot go on: " + "; ".join(walls[k] for k in sorted(again)) + ". Then continue the build.", "requires_intervention")
                    sigs = (sigs + [sig])[-3:]
                    if len(sigs) == 3 and sigs[0] and len(set(sigs)) == 1:
                        raise Stop("Cannot go on: the last three attempts failed with the same errors, so the revisions change nothing that matters. This application is judged unbuildable here until something outside the plan changes.", "requires_intervention")
                    prev_walls = walls
                    log(db, a, f"Attempt {n} failed. Asking {entry.name} to revise the plan (attempt {n + 1} of {attempts}).")
                    p = revise(db, a, entry, src, p, str(s), carry["logs"], n + 1, analysis, siblings, sibling_ctx=sib_ctx)
        finally:  # every way out of the attempts: the sandbox they shared is destroyed (or held)
            release(db, a, ex, carry)
        results = st["results"]
        passed = sum(r["passed"] for r in results)
        for r in results:
            log(db, a, f"{'PASS' if r['passed'] else 'FAIL'} {r['name']}: " + (r["body_excerpt"] if r.get("type") == "process" else f"{r['method']} {r['path']} -> {r['status']}"))
        text = scope.statement(a.target, sha, p, analysis, sib_cache, entry.name if entry else "", used, attempts, len(p.get("unknowns", [])), results)
        if a.config.get("standins"):
            text = scope.standins_text(a.config["standins"]) + "\n\n" + text
        if a.kind in ("exploit", *APP_KINDS):  # the conclusion is the result; the sandbox's own scope statement follows the Strix one
            log(db, a, f"Sandbox checks: {passed} of {len(results)} probes passed.")
            if a.config.get("build_only"):
                a.summary = f"Build cycle: built and started in {used} attempt(s); {passed} of {len(results)} probes passed"
            a.config = {**a.config, "scope": a.config.get("scope", "") + "\n\nThe sandbox it ran in:\n" + text}
            keep(db, a, "sandbox-scope-statement.txt", text)
        else:
            a.summary = f"{passed} of {len(results)} probes passed"
            log(db, a, f"{a.summary}.")
            a.config = {**a.config, "scope": text}  # a new dict: the column is JSON and an in-place change would not be saved
            keep(db, a, "scope-statement.txt", text)
        a.status, a.finished_at = "completed", now()
        db.commit()
    finally:
        shutil.rmtree(work, ignore_errors=True)


REFUSED = ("Test refused: SRIF could not get this application running in a sandbox, so there is nothing to attack.\n{why}\n"
           "Alternative: AI code review on the finding gives a source-only opinion (results are under Testing > Code reviews); it is not a test.")


def run_exploit_live(db, a: Assessment):
    """DSARI Test exploitability: build and run the application like a dynamic assessment, then Strix attacks the running app (Decision 37).
    If the application cannot be started the test is refused with the reason: there is no source-only fallback under a DSARI label."""
    f = db.get(Finding, a.finding_id)
    if not f:
        raise Stop("The finding this test was for no longer exists.", "requires_intervention")
    entry, why = gateway.check_for(db, "dsari_exploit", "source")
    if not entry:
        raise Stop(why, "requires_intervention")
    try:
        run_dynamic(db, a)
    except StrixStop:
        raise  # Strix itself failed: its own reason is already specific
    except Stop as s:
        db.refresh(a)
        if a.cancel_requested:
            raise
        raise Stop(REFUSED.format(why=exploit.explain_refusal(str(s))), "requires_intervention")


def strix_app(db, a: Assessment, entry, ex: compute.Executor, env_id: str, p: dict, sha: str):
    """Full application test (Decision 39): Strix attacks everything that listens in the running sandbox, black box (URLs only, no source). Findings are
    what it proved, ingested as source strix-app. Runs inside the sandbox's lifetime (the hook of run_dynamic); run_dynamic completes the run afterwards."""
    if not entry:
        raise StrixStop("No model is set up for the exploitability flow (Admin > Models).", "requires_intervention")
    run_id = ""
    try:
        stage(db, a, "briefing")
        targets = ([("app", f"http://app:{p['app']['port']}", "the application's main service")] if p["app"].get("http", True) and p["app"].get("exposed", True) else []) + \
                  [(sb["name"], f"http://{sb['name']}:{sb['port']}", f"built from {sb['repository']}") for sb in p.get("siblings", []) if sb.get("http", True) and sb.get("port") and sb.get("exposed", True)]
        if not targets:
            raise Stop("Nothing in this application listens on a port (it is a batch job or worker), so there is nothing for Strix to attack over the network.", "requires_intervention")
        standins = a.config.get("standins") or []
        acc_text, held = identities.HELD.pop(a.id, ("", []))
        own = db.get(Application, a.application_id)
        ids = [i for (i,) in db.query(Application.id).filter_by(product=own.product)] if own and own.product else [a.application_id]
        services = {"app": {"repository": a.target, "application_id": a.application_id}}
        for sb in p.get("siblings", []):
            services[sb["name"]] = {"repository": sb["repository"], "application_id": pentest_store.app_for_repo(db, sb["repository"], ids)}
        for sv in p.get("services", []):  # the supporting services are stand-ins for the team's real ones: an issue on one is labelled so and never linked by code
            services.setdefault(sv["name"], {"repository": "", "application_id": None, "standin": True})
        claims = []
        if a.kind == "sandbox-dast":  # rung 2 of the evidence ladder: the open findings of the applications built here are tried too, and only what the run says it tried can become evidence
            fs = [dict(id=f.id, kind=f.kind, title=f.title, component=f.component, location=f.location, source_id=f.source_id, cvss_score=f.cvss_score, kev=f.kev, severity_label=f.severity_label)
                  for f in db.query(Finding).filter(Finding.application_id.in_(sorted({v["application_id"] for v in services.values() if v["application_id"]}) or [0]), Finding.state == "open")
                  if not a.config.get("claim_ids") or f.id in a.config["claim_ids"]]  # an automatic run is given its batch; a person's run tries the worst open findings
            claims = extdast.pick_claims(fs)
            a.config = {**a.config, "claims": claims}
            db.commit()
        brief = exploit.app_brief(db.get(Application, a.application_id).name, targets, scope.standins_text(standins), acc_text) + (("\n" + extdast.claims_text(claims)) if claims else "")
        keep(db, a, "exploit/brief.txt", identities.mask(brief, held))
        log(db, a, f"Black-box brief written from the sandbox layout (no model call, no source). Targets: {', '.join(u for _, u, _ in targets)}.")
        stage(db, a, "assessing")
        bases = planlib.image_patterns(config.get("dsari.base_images"))[0]
        scan_mode, max_budget, timeout_min = config.get("dsari.sandbox_scan_mode"), float(config.get("dsari.app_max_budget_usd")), int(float(config.get("dsari.app_timeout_minutes")))
        llm_host = gateway.llm_host(entry)
        run_id = ex.strix_create(f"app-{a.id}", gateway.strix_env(entry), scan_mode, max_budget, timeout_min, bases, registries=[llm_host] if llm_host else [],
                                 environment_id=env_id, target_url=targets[0][1], target_urls=[u for _, u, _ in targets])["id"]
        log(db, a, f"Strix run {run_id} provisioned, black box (scan mode {scan_mode}, max budget ${max_budget:.2f}, {timeout_min} min limit).")
        ex.strix_start(run_id, brief)
        end = time.time() + timeout_min * 60 + 120
        while True:
            time.sleep(5)
            st = ex.strix_status(run_id)
            if st["state"] != "running":
                break
            db.refresh(a)
            if a.cancel_requested:
                raise Stop("Cancelled on request.")
            if time.time() > end:
                raise StrixStop("Strix did not stop at its own time limit.", "timed_out")
        a.log = (a.log + identities.mask(st["log"][-5000:], held))[-50_000:]
        rep = ex.strix_report(run_id)
        rep = {**rep, "files": {n: identities.mask(t, held) for n, t in (rep.get("files") or {}).items()}, "report": json.loads(identities.mask(json.dumps(rep["report"]), held)) if rep.get("report") else rep.get("report")}
        keep(db, a, "exploit/strix-run.json", json.dumps(rep["report"], indent=1) if rep["report"] else "{}")
        for name, txt in (rep.get("files") or {}).items():
            keep(db, a, "exploit/strix/" + name, txt)
        if not (st["state"] == "ok" and rep["report"]):
            keep(db, a, "exploit/strix-failure.txt", identities.mask((st.get("log") or "")[-20_000:], held))
            raise StrixStop(exploit.strix_failure({**st, "log": st.get("log", "")}, timeout_min, max_budget) + " No findings were changed.", "failed")
        items = exploit.app_items(rep.get("files") or {})
        if a.kind == "sandbox-dast":  # product-level issues of this run, linked by code to the application that owns the attacked service (Decision 41 rules), promoted to Findings
            keep(db, a, "exploit/reported-issues.json", json.dumps([{"title": i["title"], "severity": i.get("severity_label"), "location": i["location"]} for i in items], indent=1))
            said, cc, tried = extdast.parse_claim_lines(list((rep.get("files") or {}).values()) + [json.dumps(rep["report"] or {})]), "", items
            rentry = gateway.entry_for(db, "srif_standard", "findings")
            if claims and rentry:
                stage(db, a, "reconciling")
                rec_raw = gateway.complete(db, rentry, extdast.RECONCILE_SYSTEM, extdast.reconcile_user(own.product if own else "", claims, said, items, []), "sandbox_reconcile", a.id, 6000)
                keep(db, a, "exploit/reconcile-raw.txt", rec_raw.get("text") or f"(no text; outcome {rec_raw['outcome']})")
                rec = extdast.parse_reconcile(rec_raw["text"]) if rec_raw["outcome"] == "ok" else None
                if rec is None:
                    cc = f"; the reconcile step ({rentry.name}) gave no usable answer, so no existing finding was updated"
                else:
                    n, tried = pentest_store.store_sandbox_claims(db, a, claims, said, items, rec, rentry.name)
                    cc = f"; of {len(claims)} existing finding(s) tried: {n['found']} exploited, {n['possible']} possible, {n['not_found']} attempted and not exploited, {n['not_tested']} not tested"
            elif claims:
                cc = "; no model is set for 'SRIF build plans', so the existing findings tried were not updated"
            a.config = {**a.config, "said": {str(k): v for k, v in said.items()}}
            sr = pentest_store.store_sandbox(db, a, own.product if own and own.product else a.target, tried, services)
            r = {"total": sr["total"], "created": sr["new"], "updated": sr["total"] - sr["new"], "no_longer_detected": 0}
            db.refresh(a)
            a.summary = (f"{sr['total']} found by Strix in the sandbox ({sr['linked']} linked to applications, {sr['total'] - sr['linked']} left for a person to link)" if sr["total"] else "nothing new reported by Strix against the sandbox") + cc
        else:
            r = scans.ingest(db, a.application_id, scans.KINDS["app-test"]["source"], a.target, sha, items)
            db.refresh(a)
            a.summary = f"{r['total']} proven in the sandbox ({r['created']} new)" if r["total"] else "nothing proven in the sandbox"
        a.config = {**a.config, "scope": f"Strix ({scan_mode} scan) attacked {len(targets)} service(s) of {a.target}'s sandbox black box, without the source: {', '.join(t for t, _, _ in targets)}. "
                                         f"It reported {len(items)}: {r['created']} new, {r['updated']} still present; {r['no_longer_detected']} earlier ones not reported this time (an AI run is not deterministic, so that is not proof of a fix). "
                                         "{('NOT BUILT, so not attacked: ' + ', '.join(a.config['left_out']) + '. ') if a.config.get('left_out') else ''}A finding here was proven against the sandbox, not the real deployment. Nothing found does NOT mean safe: it means this attacker, this budget and this build found nothing."}
        log(db, a, f"{a.summary}: {r['created']} new, {r['updated']} still present, {r['no_longer_detected']} no longer reported.")
        db.commit()
    except compute.ProviderError as e:
        raise StrixStop(f"The executor refused or lost the Strix run: {e}", "failed")
    finally:
        if run_id:
            try:
                ex.strix_destroy(run_id)
            except compute.ProviderError as e:
                log(db, a, f"WARNING: Strix run {run_id} not confirmed destroyed ({e}).")


def run_app_test(db, a: Assessment):
    """DSARI Full application test: build the application with what it needs, run it in the sandbox, Strix attacks it black box. Refused with the reason if it will not start."""
    entry, why = gateway.check_for(db, "dsari_exploit", "source")
    if not entry:
        raise Stop(why, "requires_intervention")
    try:
        run_dynamic(db, a)
    except StrixStop:
        raise
    except Stop as s:
        db.refresh(a)
        if a.cancel_requested:
            raise
        raise Stop(REFUSED.format(why=exploit.explain_refusal(str(s))), "requires_intervention")


def run_pentest(db, a: Assessment):
    """DSARI live pentest (Decision 36): Strix attacks a running, internet-reachable HTTPS system black box. Plumbing slice: the run, its evidence and its scope
    statement are kept on the assessment; turning the issues into product-level findings is the next slice. Refused up front, with the reason, when the
    target is behind the VPN or on an internal address."""
    c = a.config or {}
    if not c.get("authorised_host_confirmed") or not c.get("authorised_by"):
        raise Stop("The launch did not record who authorised testing this host, so the run is refused.", "requires_intervention")
    entry, why = gateway.check_for(db, "dsari_pentest", "findings")
    if not entry:
        raise Stop(why, "requires_intervention")
    try:
        ex = compute.Executor()
        stage(db, a, "checking target")
        chk = ex.reach_check(a.target)
    except compute.ProviderError as e:
        raise Stop(str(e), "requires_intervention")
    if not chk["ok"]:
        raise Stop(f"Target not reachable over the internet, nothing was run and no model was called: {chk['reason']}", "requires_intervention")
    log(db, a, f"Target {chk['host']} ({chk['addr']}) answered a TLS handshake from the execution VM's internet side.")
    scan_mode = a.profile if a.profile in ("quick", "standard", "deep") else "quick"  # the profile IS Strix's scan mode ("targeted", the old retest profile, runs as quick)
    max_budget, timeout_min = float(c.get("budget_usd") or 2), int(c.get("max_minutes") or 10)
    bases, run_id = planlib.image_patterns(config.get("dsari.base_images"))[0], ""
    try:
        stage(db, a, "assessing")
        llm_host = gateway.llm_host(entry)
        run_id = ex.strix_create(f"pentest-{a.id}", gateway.strix_env(entry), scan_mode, max_budget, timeout_min, bases, registries=[llm_host] if llm_host else [], live_target=a.target)["id"]
        a.config = {**c, "model": entry.name}
        log(db, a, f"Strix run {run_id} provisioned, black box, live (scan mode {scan_mode}, max budget ${max_budget:.2f}, {timeout_min} min limit). Reach: {llm_host or 'no model host'} and {chk['host']} only.")
        apps = [x for x in db.query(Application) if x.product and x.product.lower() == (a.product or "").lower()]
        fs = [dict(id=f.id, kind=f.kind, title=f.title, component=f.component, location=f.location, source_id=f.source_id, cvss_score=f.cvss_score, kev=f.kev, severity_label=f.severity_label)
              for f in db.query(Finding).filter(Finding.application_id.in_([x.id for x in apps] or [0]), Finding.state == "open")]
        claims = extdast.pick_claims(fs)  # claims are on by default: they are the only way a negative becomes evidence
        a.config = {**a.config, "claims": claims}
        brief = pentest.brief(a.target, extdast.claims_text(claims))
        keep(db, a, "pentest/brief.txt", brief)
        ex.strix_start(run_id, brief)
        end = time.time() + timeout_min * 60 + 120
        while True:
            time.sleep(5)
            st = ex.strix_status(run_id)
            if st["state"] != "running":
                break
            db.refresh(a)
            if a.cancel_requested:
                raise Stop("Cancelled on request.")
            if time.time() > end:
                raise StrixStop("Strix did not stop at its own time limit.", "timed_out")
        a.log = (a.log + st["log"][-5000:])[-50_000:]
        rep = ex.strix_report(run_id)
        keep(db, a, "pentest/strix-run.json", json.dumps(rep["report"], indent=1) if rep["report"] else "{}")
        for name, txt in (rep.get("files") or {}).items():
            keep(db, a, "pentest/strix/" + name, txt)
        egress = (rep.get("egress") or {}).get("requests") or {}
        keep(db, a, "pentest/egress.json", json.dumps(egress, indent=1))
        denied = sorted(h for h, n in egress.items() if n.get("denied"))
        finished = st["state"] == "ok" and bool(rep["report"])
        if not finished:
            keep(db, a, "pentest/strix-failure.txt", (st.get("log") or "")[-20_000:])
        items = exploit.strix_md_items(rep.get("files") or {})
        said = extdast.parse_claim_lines(list((rep.get("files") or {}).values()) + [json.dumps(rep["report"] or {})])
        outcome = ""
        rentry = gateway.entry_for(db, "srif_standard", "findings")
        if (items or claims) and rentry:
            stage(db, a, "reconciling")
            appd = [dict(id=x.id, name=x.name, ids=[x.name] + [r.gitlab_path for r in x.repositories] + [(urlparse(e.target).hostname or e.target) for e in x.environments if e.target]) for x in apps]
            rec_raw = gateway.complete(db, rentry, extdast.RECONCILE_SYSTEM, extdast.reconcile_user(a.product, claims, said, items, appd), "pentest_reconcile", a.id, 6000)
            keep(db, a, "pentest/reconcile-raw.txt", rec_raw.get("text") or f"(no text; outcome {rec_raw['outcome']})")
            rec = extdast.parse_reconcile(rec_raw["text"]) if rec_raw["outcome"] == "ok" else None
            if rec is None:
                outcome = f"; the reconcile step ({rentry.name}) gave no usable answer, so nothing was matched to findings"
            else:
                r = pentest_store.store(db, a, a.product, claims, said, items, rec, appd, rentry.name)
                outcome = f"; findings: {r['found']} found, {r['possible']} possible, {r['not_found']} attempted and not found, {r['not_tested']} not tested; {r['new_product_findings']} new product finding(s), {r['linked']} linked to an application"
        elif items or claims:
            outcome = "; no model is set for 'SRIF build plans', so results were not matched to findings"
        a.summary = ((f"{len(items)} issue(s) reported" if finished else f"did not finish; {len(items)} issue(s) reported so far") + outcome)[:200]
        a.config = {**a.config, "said": {str(k): v for k, v in said.items()}, "scope": scope.pentest_statement(a.target, chk["host"], entry.name, scan_mode, max_budget, timeout_min, finished, len(items), a.environment, denied)}
        log(db, a, a.summary)
        a.status, a.finished_at = ("completed" if finished else "failed"), now()
        db.commit()
    except compute.ProviderError as e:
        raise StrixStop(f"The executor refused or lost the Strix run: {e}", "failed")
    finally:
        if run_id:
            try:
                ex.strix_destroy(run_id)
            except compute.ProviderError as e:
                log(db, a, f"WARNING: Strix run {run_id} not confirmed destroyed ({e}).")


def main():
    print("srif worker started", flush=True)
    while True:
        try:
            with SessionLocal() as db:
                for a in db.query(Assessment).filter_by(status="running"):  # left behind by a previous worker of this id (the others are still working)
                    if (a.config or {}).get("worker", "build") != WID:
                        continue
                    a.status, a.finished_at = "failed", now()
                    a.log += "Worker restarted while this job was running.\n"
                db.commit()
                break
        except Exception:
            time.sleep(POLL_SECONDS)  # tables are created by the API on boot
    while True:
        try:
            with SessionLocal() as db:
                a = claim(db) if LANE != "tick" else None
                if a:
                    try:
                        {"strix": run_pentest, "dynamic": run_dynamic, "app-test": run_app_test, "sandbox-dast": run_app_test, "code-review": run_code_review, "ai-sast": run_ai_sast, "exploit": run_exploit_live}.get(a.kind, run_repo_scan)(db, a)
                    except Stop as s:
                        db.rollback()
                        a = db.get(Assessment, a.id)
                        a.status, a.finished_at = ("cancelled" if a.cancel_requested else s.status), now()
                        log(db, a, str(s))
                    except Exception:
                        db.rollback()
                        a = db.get(Assessment, a.id)
                        a.status, a.finished_at = "failed", now()
                        log(db, a, "Runner error:\n" + traceback.format_exc(limit=3))
                    continue
        except Exception:
            traceback.print_exc()
        if LANE == "build":
            try:
                autosync.tick()  # idle: the daily sync of one application, if one is due
            except Exception:
                traceback.print_exc()
        if LANE == "tick":
            evidence.safe_tick()  # automatic evidence and requests people made by hand: one process only, so a run is never started twice, and never held up by a long run
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
