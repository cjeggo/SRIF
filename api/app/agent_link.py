"""The only place SRIF knows about srif_agent: builds its workspace and model callable from SRIF's own pieces (checkouts, redaction, gateway)."""
import json
import os
import re
import shutil
import tempfile

from srif_agent import Limits, Workspace, run

from . import config, gateway, modelprep
from .models import EvidenceArtifact

ROOTS: dict[int, dict] = {}  # assessment id -> {"app": dir, "support": dir, "siblings": {repo: dir}} (set by the worker, live references)


def enabled(a) -> bool:
    return config.get("dsari.agent") == "on" and a.id in ROOTS


def workspace(a_id: int) -> Workspace:
    r = ROOTS[a_id]
    roots = {"app": r["app"]}
    if r.get("support") and os.path.isdir(r["support"]):
        for n in sorted(os.listdir(r["support"])):
            roots[f"support:{n}"] = os.path.join(r["support"], n)
    for repo, d in (r.get("siblings") or {}).items():
        roots[f"sibling:{repo.rsplit('/', 1)[-1]}"] = d
    return Workspace(roots, deny=lambda p: bool(modelprep.SECRET_FILE.search(os.path.basename(p))) or any(x in p.split(os.sep) for x in (".git", "node_modules")), redact=modelprep.redact)


def make(db, entry, a, keep):
    """A callable (system, user) -> the gateway's answer shape. `keep(name, text)` stores the transcript as evidence."""
    def call(system: str, user: str) -> dict:
        def model(s, u, mt):
            return gateway.complete(db, entry, s, u + gateway.budget_notice(db, a.id), "plan", a.id, mt)
        res = run(system, user, model, workspace(a.id), Limits())
        keep("model-agent.json", json.dumps({"stopped": res.stopped, "cost_usd": res.cost_usd, "steps": res.steps}, indent=1))
        looked = sum(len(s.get("asks", [])) for s in res.steps)
        return {"text": res.final, "cost_usd": res.cost_usd, "outcome": "ok" if res.final.strip() else "refused",
                "note": f"agent: {len(res.steps)} turn(s), {looked} look-up(s), stopped: {res.stopped}"}
    return call


DIAG_SYSTEM = """You diagnose why an attempt to start an application in a disposable sandbox failed. You are given the failure, the output the failing services left behind, and the plan that ran.
Find the SPECIFIC cause. Quote the error line that shows it. Then look in the repositories for what explains it (the file or setting an error names, the config the service really loads, the path a Dockerfile copies it to, the environment variable a start-up check reads) and say exactly what must change: which file or variable, and to what.
Typical causes to check first: a file copied to a different path than the code reads; an environment variable the code needs that the plan does not set (or one the plan sets under a different name); a service started before what it needs; credentials the plan gave one service but another expects; a build step that needs a registry the sandbox cannot reach.
Each attempt costs minutes, so do not stop at the first cause: from the repositories, also list what ELSE in the same service's configuration is likely to fail next once this is fixed (a second missing file, a schema, a credential, a port), so the next plan fixes them together.
Do not guess: if you cannot find it in the repositories, say what is missing. You do not write the plan; you explain the failure so the next plan can fix it.
Reply with ONE JSON object: {"service": "...", "cause": "one sentence", "evidence": "the quoted error", "fix": "the specific change", "where": ["file or variable"], "next_likely": ["other problems to fix in the same attempt"], "confidence": "high|medium|low"}"""


def evidence_dir(db, a_id: int) -> str:
    """The evidence this assessment has stored so far (container logs, compose, egress log, executor log; earlier attempts under attemptN/), written to a temp folder the Diagnostician may read."""
    d = tempfile.mkdtemp(prefix="srif-evidence-")
    for name, content in db.query(EvidenceArtifact.name, EvidenceArtifact.content).filter_by(assessment_id=a_id):
        if ".." in name or name.startswith("/"):
            continue
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w") as fh:
            fh.write(content)
    return d


def _is_request(text: str) -> bool:
    try:
        v = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip()))
    except ValueError:
        return False
    return isinstance(v, dict) and any(k in v for k in ("read", "list", "grep"))


def diagnose(db, entry, a, failure: str, logs: str, plan: dict | None, keep, attempt: int = 1) -> str:
    """The Diagnostician: reads the failed attempt's evidence and the repositories, returns text to hand to the planner. Empty string if it could not help."""
    def model(s, u, mt):
        return gateway.complete(db, entry, s, u + gateway.budget_notice(db, a.id), "diagnose", a.id, mt)
    user = "## The failure\n" + failure[:3000] + "\n\n## Output the services left behind\n" + (logs or "(none)")[-9000:] + "\n\n## The plan that ran\n" + json.dumps(plan or {})[:6000]
    ws, ev = workspace(a.id), evidence_dir(db, a.id)
    ws.roots["evidence"] = ev
    user += f"\n\n## Evidence folder\nRoot 'evidence' holds everything the sandbox recorded: container-logs.txt (every service's log), compose.json and containers.json (how each service was started: environment, ports, networks), executor-log.txt, egress.json (what was blocked). The attempt that just failed is {'at the top level' if attempt <= 1 else 'under attempt' + str(attempt) + '/'}; earlier attempts are under attemptN/. Read the log of the service a failing service depends on (for a database login failure: the database's own log and its environment)."
    try:
        res = run(DIAG_SYSTEM, user, model, ws, Limits(steps=7, read_total=60_000, read_step=18_000), 16000)
    except gateway.GatewayError:
        return ""
    finally:
        shutil.rmtree(ev, ignore_errors=True)
    keep("model-diagnosis.json", json.dumps({"stopped": res.stopped, "cost_usd": res.cost_usd, "steps": res.steps, "answer": res.final[:4000]}, indent=1))
    ans = res.final.strip()
    if _is_request(ans):  # it ran out of turns while still looking: that reply is a request, not a diagnosis
        return ""
    return ans[:2500] if res.stopped in ("final", "steps", "read_budget") else ""


SCOUT_SYSTEM = """You prepare the ground for a person who must start an application, and the services it talks to, in a disposable sandbox. You read repositories; you do not write the plan.
Find where each service's REAL runtime configuration is declared, in the repositories you can read: orchestration and deployment files (docker-compose, Helm values, GitOps or app-config folders, Kubernetes manifests), environment examples, application*.yml/properties, config/*.json, Dockerfile ENV lines, start-up scripts. Prefer the files the team itself uses to run the service over defaults in code.
For the application and for each sibling service, and for the infrastructure they use (database, broker, identity provider, cache), report:
- the configuration keys it needs to start (environment variable or config key), where each is declared (file), its kind (secret, url, port, flag, value), and an example value ONLY when it is not a secret. NEVER write a password, token or key value: write the key name and "secret".
- the port it listens on, and what it connects to (host and port as configured).
- what must exist BEFORE it starts (a database schema, a topic or namespace, a realm, a file at a path) and where the repositories say how to create it.
Also report CONFLICTS you can see (two files that disagree on a port or name; a config file that the Dockerfile copies to a different path than the code reads; a service that expects a name the other side does not provide) and what you could NOT find.
Be specific and short. Use the reading tools to confirm; do not guess.
Reply with ONE JSON object: {"services": [{"name": "...", "listens": "...", "connects_to": ["..."], "needs": [{"key": "...", "source": "file", "kind": "secret|url|port|flag|value", "example": "non-secret only"}], "must_exist_first": ["..."]}], "start_order": ["..."], "conflicts": ["..."], "not_found": ["..."]}"""


def scout(db, entry, a, ctx_names: str, keep) -> str:
    """The Config scout: one pass over the application, its siblings and its supporting repositories, before the first plan. Returns text for the planner (empty if it could not help)."""
    def model(s, u, mt):
        return gateway.complete(db, entry, s, u + gateway.budget_notice(db, a.id), "scout", a.id, mt)
    ws = workspace(a.id)
    user = f"Repositories you can read (roots): {', '.join(ws.roots)}.\n{ctx_names}\nStart by listing each root and looking for deployment and configuration files."
    try:
        res = run(SCOUT_SYSTEM, user, model, ws, Limits(steps=9, read_total=120_000, read_step=30_000), 16000)
    except gateway.GatewayError:
        return ""
    keep("model-scout.json", json.dumps({"stopped": res.stopped, "cost_usd": res.cost_usd, "steps": res.steps, "answer": res.final[:8000]}, indent=1))
    if _is_request(res.final):
        return ""
    return modelprep.redact(res.final.strip())[0][:7000] if res.stopped in ("final", "steps", "read_budget") else ""
