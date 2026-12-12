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

from . import gateway
from . import plan as planlib

SKIP_DIRS = {".git", "node_modules", "target", "build", ".gradle", ".idea", ".vscode", "dist", "vendor", "__pycache__", ".venv", "venv", "test", "tests"}
KEY_FILE = re.compile(
    r"(?i)^(dockerfile[\w.-]*|[\w.-]*\.dockerfile|docker-compose[\w.-]*\.ya?ml|compose\.ya?ml|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|package\.json|"
    r"requirements[\w.-]*\.txt|pyproject\.toml|go\.mod|makefile|application[\w-]*\.(properties|ya?ml)|bootstrap[\w-]*\.ya?ml|\.env\.(example|sample|template)|readme(\.md)?)$")
SECRET_FILE = re.compile(r"(?i)(\.pem|\.key|\.p12|\.pfx|\.jks|\.keystore|\.crt|id_rsa|id_ed25519|\.env|credentials[\w.-]*|secrets?\.(ya?ml|json|properties))$")
SECRET_KEY = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|client[_-]?secret|auth)")
LINE = re.compile(r"^(\s*[-\w.\"']*?)([\"']?[\w.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)[\w.\-]*[\"']?\s*[:=]\s*)(.+)$", re.I)
PLACEHOLDER = re.compile(r"^\$\{[^}:]+\}$|^<.*>$|^\{\{.*\}\}$|^$")
BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{20,}")
MAX_FILE, MAX_TOTAL, MAX_TREE, MAX_LOG = 6000, 50_000, 300, 6000
ORDER = ("dockerfile", "compose", "pom", "build.gradle", "settings.gradle", "package", "requirements", "pyproject", "go.mod", "application", "bootstrap", ".env", "makefile", "readme")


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
    return {"tree": tree, "files": files_out, "skipped": skipped, "redactions": redactions, "bytes": total}


SYSTEM = """You prepare a disposable test environment for a software repository so a security assessment can run against it.
You are given the repository's key files (secret values already removed), the plan that was tried and how it failed.
Reply with ONE JSON object only, no prose, in exactly this shape:
""" + (planlib.__doc__.split("Plan shape:", 1)[1].split('"""')[0] if "Plan shape:" in (planlib.__doc__ or "") else "{}") + """
Rules:
- Keep app.build.dockerfile as in the previous plan, or name a Dockerfile that appears in the file list. You cannot create files.
- Supporting services (databases, queues) may only use these images: {images}. Give them synthetic credentials made up by you.
- Every environment variable the application needs to start must be set in app.env or the services' env, using made-up values. Never invent real-looking secrets.
- Commands are argument lists, never shell strings. No volumes, ports, privileged mode, networks or host settings: they are not in the format and are refused.
- Put every assumption and every thing you could not establish in "unknowns", one sentence each.
- If the failure shows the application cannot run without something you cannot provide (an external service, a license, real data), say so in "unknowns" and still return your best plan.
"""


def build_messages(ctx: dict, prev_plan: dict | None, failure: str, logs: str) -> tuple[str, str]:
    system = SYSTEM.replace("{images}", ", ".join(planlib.DEFAULT_ALLOWED_IMAGES))
    parts = ["## Files in the repository (first %d)\n%s" % (len(ctx["tree"]), "\n".join(ctx["tree"]))]
    for f in ctx["files"]:
        parts.append(f"## {f['path']}\n{f['text']}")
    if prev_plan is not None:
        parts.append("## Previous plan\n" + json.dumps(prev_plan, indent=1)[:8000])
    if failure:
        parts.append("## How it failed\n" + failure[-MAX_LOG:])
    if logs:
        parts.append("## Application and build log (end)\n" + logs[-MAX_LOG:])
    return system, "\n\n".join(parts) + "\n\nReturn the revised plan as one JSON object."


def parse_plan(text: str) -> dict:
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


def propose(db, entry, ctx: dict, prev_plan: dict | None, failure: str, logs: str, assessment_id: int) -> dict:
    """One model call. Returns the gateway answer (text, cost, outcome). A refusal or empty answer comes back with outcome 'refused': it is never read as a plan."""
    system, user = build_messages(ctx, prev_plan, failure, logs)
    return gateway.complete(db, entry, system, user, "plan", assessment_id, 4000)
