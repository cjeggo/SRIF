"""Runtime settings: DB first (set by an admin in the UI), then environment, then default.

Secrets are encrypted at rest with a key derived from SECRET_KEY. Rotating SECRET_KEY makes stored
secrets unreadable (they read as unset and must be re-entered). Secret values are never returned by the API.
"""
import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken

from .db import SessionLocal
from .models import Setting, now

REGISTRY = {
    "gitlab.url": dict(group="GitLab", label="GitLab URL", secret=False, default="https://gitlab.com", env="GITLAB_URL"),
    "gitlab.token": dict(group="GitLab", label="GitLab token (read-only)", secret=True, env="GITLAB_TOKEN", required=True),
    "jira.url": dict(group="Jira", label="Jira base URL", secret=False, hint="https://yourorg.atlassian.net", required=True),
    "jira.email": dict(group="Jira", label="Jira account email", secret=False, hint="Jira Cloud only. Leave blank to use a Server/Data Center bearer token."),
    "jira.token": dict(group="Jira", label="Jira API token", secret=True, required=True),
    "jira.default_project": dict(group="Jira", label="Default Jira project key", secret=False, hint="Used when an application has no Jira project of its own."),
    "jira.issue_type": dict(group="Jira", label="Issue type", secret=False, default="Task"),
    "jira.risk_register_project": dict(group="Jira", label="Company Risk Register Project", secret=False,
                                       hint="Jira project key of the company risk register. SRIF's 'Add to company risk register' button creates the risk issue here. Blank in stub mode uses RISKREG."),
    "dsari.agent": dict(group="Dynamic assessment", label="Planner may read the repositories on request (on or off)", secret=False, default="off",
                        hint="On: for a Sandbox DAST run the planning model may ask to list, read and search the checked-out repositories (redacted, bounded, read-only) before it answers. Everything it reads goes to the planning model on the same route as the key files. Off: one call with the key files only."),
    "sync.enabled": dict(group="Automatic sync", label="Daily automatic sync (on or off)", secret=False, default="on",
                         hint="Once a day each application gets a GitLab inventory sync, a GitLab findings import and an OSV refresh. Applications are spread over the window below, never all at once."),
    "sync.start_hour_utc": dict(group="Automatic sync", label="Window start (hour, UTC, 1 to 23)", secret=False, default="1", number=True),
    "sync.window_hours": dict(group="Automatic sync", label="Window length (hours)", secret=False, default="6", number=True,
                              hint="Applications are spaced evenly across this window, at least 10 minutes apart."),
    "policy.pci_critical_days": dict(group="Remediation policy", label="PCI scope: Critical, days from fix release", secret=False, default="30",
                                     hint="PCI SSC FAQ 1597: critical vulnerabilities are resolved within one month of the fix being released."),
    "policy.pci_high_days": dict(group="Remediation policy", label="PCI scope: High, days from fix release", secret=False, default="60",
                                 hint="Company timeframe for High, aligned to the risk ranking. Set to 30 if High must also meet one month."),
    "policy.other_critical_days": dict(group="Remediation policy", label="Not PCI: Critical, days from fix release", secret=False, default="30"),
    "policy.other_high_days": dict(group="Remediation policy", label="Not PCI: High, days from fix release", secret=False, default="60"),
    "executor.url": dict(group="Dynamic assessment", label="Executor URL", secret=False, required=True,
                         hint="The SRIF executor on the separate execution VM, e.g. http://<execution-vm-ip>:8090. Never this VM."),
    "executor.token": dict(group="Dynamic assessment", label="Executor token", secret=True, required=True, hint="Same value as EXEC_TOKEN on the execution VM."),
    "dsari.registries": dict(group="Registry allow-lists", label="Allowed internet package registries", secret=False, default="",
                             hint="Builds use the GitLab package registry first (its host is always allowed). List any other registry builds may reach, "
                                  "separated by spaces or commas (the Registries screen shows one per row), e.g. repo.maven.apache.org (Maven Central), registry.npmjs.org, pypi.org, files.pythonhosted.org. *.example.com allows subdomains. "
                                  "HTTPS only; everything else is refused and logged."),
    "dsari.base_images": dict(group="Registry allow-lists", label="Allowed base images", secret=False, default="docker.io/library/*",
                              hint="Images a build may start from (FROM, COPY --from) or run as a prebuilt app. The executor pulls only these, then builds without pulling. "
                                   "Full registry paths, separated by spaces or commas (the Registries screen shows one per row): docker.io/library/* (Docker official images, the default), registry.example.com/group/* "
                                   "or one image such as docker.io/bitnami/kafka. Private registries need credentials, which are not supported yet."),
    "dsari.allow_notes": dict(group="Registry allow-lists", label="Descriptions of allow-list entries", secret=False, default="",
                              hint="What each allow-list entry is, shown next to it in Admin > Registries. Kept as JSON: {\"entry\": \"description\"}."),
    "dsari.strix_scan_mode": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Intelligent SAST and Targeted: scan mode", secret=False, default="standard", hint="Strix's scan modes. quick: fast checks for obvious vulnerabilities (minutes; meant for pull requests). standard: balanced testing for routine security reviews (30 minutes to 1 hour). deep: thorough penetration testing (1 to 4 hours)."),
    "dsari.strix_max_budget_usd": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Targeted Intelligent SAST: max spend per run (USD)", secret=False, default="3", number=True,
                                       hint="What Strix itself may spend on its model during one Targeted Intelligent SAST run (or a parked exploitability run). Not the live pentest profiles, and not SRIF's own model calls (brief and conclusion), which have their own budget under Models."),
    "dsari.strix_timeout_minutes": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Targeted Intelligent SAST: time limit per run (minutes)", secret=False, default="20", number=True),
    "dsari.sast_max_budget_usd": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Intelligent SAST: max spend per run (USD)", secret=False, default="8", number=True,
                                      hint="What Strix may spend reading a whole repository under Testing > Intelligent SAST. A whole repository costs far more than one finding, so it has its own cap."),
    "dsari.sast_timeout_minutes": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Intelligent SAST: time limit per run (minutes)", secret=False, default="40", number=True),
    "dsari.sandbox_scan_mode": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Sandbox DAST: scan mode", secret=False, default="standard", hint="Strix's scan modes: quick (minutes, meant for pull requests), standard (30 minutes to 1 hour), deep (1 to 4 hours). A whole application in a sandbox needs standard or more."),
    "dsari.app_max_budget_usd": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Full application test: Strix's max spend per run (USD)", secret=False, default="15", number=True,
                                     hint="What Strix may spend attacking a whole running application, black box, in the sandbox (Full application test, parked)."),
    "dsari.app_timeout_minutes": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Sandbox DAST: time limit per run (minutes)", secret=False, default="90", number=True),
    "dsari.auto_evidence": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Automatic evidence for new findings", secret=False, default="off",
                                hint="on: a NEW finding (first seen after this was switched on, not a duplicate, reachable from outside) is read by Targeted Intelligent SAST and then tried by a Sandbox DAST run, one run at a time, until the evidence is strong or only External DAST is left. Never launches External DAST. A person's request always goes first. Off: only requests made by hand run."),
    "dsari.build_cycle": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Post-onboarding build cycle", secret=False, default="off",
                              hint="on: SRIF tries to build every application that has not been tried yet, one at a time, up to 10 plan revisions each (no attack, build and start only). A person can also start one per application. A working plan is kept and replayed by later runs."),
    "dsari.auto_evidence_since": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Automatic evidence: only findings first seen after", secret=False, default="",
                                      hint="Set when automatic evidence is first switched on (so the findings already there are not all queued). Clear it to start again from now."),
    "dsari.auto_evidence_paused_until": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Automatic evidence: paused until (UTC)", secret=False, default="",
                                             hint="Set by SRIF when the model provider says no credit, no quota or too many requests: automatic runs wait until then, and a person's requests still run. Clear it to resume now."),
    "dsari.auto_evidence_backoff_hours": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Automatic evidence: current back-off (hours)", secret=False, default="0", number=True,
                                              hint="1 hour after the first refusal, doubling at each further one (up to 24), back to 0 after a run completes. SRIF never works around a limit; it waits."),
    "dsari.auto_evidence_settle_minutes": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Automatic evidence: wait after a new finding appears (minutes)", secret=False, default="30", number=True,
                                               hint="Lets the findings of one sync or scan arrive before a run starts, so they go into the same run."),
    "dsari.read_slots": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Source reads that may run at the same time", secret=False, default="3", number=True,
                             hint="Reads are cheap and need no build, so they run in parallel beside the one sandbox build. Must not exceed the read workers in docker-compose (worker-read1..3) or the executor's EXEC_STRIX_MAX_RUNS."),
    "dsari.fetch_cache_minutes": dict(group="Strix tests (Intelligent SAST, Targeted)", label="Keep a downloaded repository for reuse (minutes)", secret=False, default="120", number=True,
                                      hint="Runs close together reuse the archive of the same commit instead of downloading it again (fewer pulls from GitLab). The source code stays on the worker's disk for this long and no longer. 0 = never kept."),
    "models.uses": dict(group="Models", label="Which model does what", secret=False, default="", hint="JSON of task to model entry id. Set in Admin > Models."),
    "models.budget_usd": dict(group="Models", label="SRIF's own model calls: budget per run (USD)", secret=False, default="5", number=True,
                              hint="Covers SRIF's own model calls in one run (repository analysis, build plans, agents, the exploitability brief and conclusion). At 80% every call is told to wrap up. A planner that cannot finish may ask once for more: it is granted one extra budget of the same size and recorded in the run log. Then calls stop. It does not limit what Strix itself spends: that is set per flow under Strix limits."),
    "strix.max_concurrent": dict(group="External DAST (Strix)", label="Max concurrent jobs (every run type)", secret=False, default="1", number=True),
    "strix.cap_budget_usd": dict(group="External DAST budgets (Strix)", label="External DAST: hard cap on budget (USD)", secret=False, default="50", number=True,
                                 hint="No profile can exceed this. Lowering it also clamps existing profiles."),
    "strix.cap_minutes": dict(group="External DAST budgets (Strix)", label="External DAST: hard cap on run time (minutes)", secret=False, default="120", number=True),
}
# Assessment profiles: budget and time limit are editable here; the launch form and the worker read them from these settings.
PROFILE_DEFAULTS = {"quick": (2, 10, "Fast checks for obvious vulnerabilities"), "standard": (10, 45, "Balanced testing for routine security reviews"), "deep": (30, 120, "Thorough penetration testing")}  # Strix's three scan modes, by its names and wording
for _p, (_b, _m, _d) in PROFILE_DEFAULTS.items():
    REGISTRY[f"strix.profile.{_p}.budget_usd"] = dict(group="External DAST budgets (Strix)", label=f"External DAST, {_p} scan mode: budget (USD)", secret=False, default=str(_b), number=True, hint=f"External DAST only; the Strix test settings have their own budget. {_d}")
    REGISTRY[f"strix.profile.{_p}.max_minutes"] = dict(group="External DAST budgets (Strix)", label=f"External DAST, {_p} scan mode: run time (minutes)", secret=False, default=str(_m), number=True)


def profiles() -> dict:
    cap_b, cap_m = float(get("strix.cap_budget_usd")), float(get("strix.cap_minutes"))
    return {p: {"budget_usd": min(float(get(f"strix.profile.{p}.budget_usd")), cap_b),
                "max_minutes": int(min(float(get(f"strix.profile.{p}.max_minutes")), cap_m)), "description": d}
            for p, (_, _, d) in PROFILE_DEFAULTS.items()}


def validate(key: str, value: str) -> str | None:
    """Error text if the value is not acceptable for this setting, else None."""
    if key == "dsari.registries":
        from .plan import hosts
        errs = hosts(value)[1]
        return "; ".join(errs) if errs else None
    if key == "dsari.base_images":
        from .plan import image_patterns
        errs = image_patterns(value)[1]
        return "; ".join(errs) if errs else None
    if key == "dsari.allow_notes":
        import json
        try:
            d = json.loads(value or "{}")
        except ValueError:
            return "must be JSON"
        ok = isinstance(d, dict) and len(d) <= 200 and all(isinstance(k, str) and isinstance(v, str) and len(v) <= 200 for k, v in d.items())
        return None if ok else "must be an object of entry to description (200 characters each)"
    if key == "models.uses":
        import json
        try:
            return None if isinstance(json.loads(value or "{}"), dict) else "must be a JSON object"
        except ValueError:
            return "must be JSON"
    if key in ("dsari.strix_scan_mode", "dsari.sandbox_scan_mode"):
        return None if value in ("quick", "standard", "deep") else "must be quick, standard or deep"
    if key in ("sync.enabled", "dsari.agent"):
        return None if value.lower() in ("on", "off") else "must be on or off"
    if key == "sync.start_hour_utc" and value.replace(".", "", 1).isdigit() and not 1 <= float(value) <= 23:
        return "must be between 1 and 23"
    if not REGISTRY[key].get("number"):
        return None
    try:
        n = float(value)
    except ValueError:
        return "must be a number"
    if n <= 0:
        return "must be greater than zero"
    if key.startswith("strix.profile.") and n > float(get("strix.cap_budget_usd" if key.endswith("budget_usd") else "strix.cap_minutes")):
        return "exceeds the hard cap above; raise the cap first"
    return None


def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(os.environ["SECRET_KEY"].encode()).digest()))


def decrypt(value: str) -> str:
    """Plain text of a value stored with the secret-settings key (registry connection tokens). '' if it cannot be read."""
    try:
        return _fernet().decrypt(value.encode()).decode() if value else ""
    except InvalidToken:
        return ""


def _db_value(key: str) -> str | None:
    with SessionLocal() as db:
        row = db.get(Setting, key)
    if not row or not row.value:
        return None
    if not row.secret:
        return row.value
    try:
        return _fernet().decrypt(row.value.encode()).decode()
    except InvalidToken:
        return None


def get(key: str) -> str:
    meta = REGISTRY[key]
    return _db_value(key) or (os.environ.get(meta["env"], "") if meta.get("env") else "") or meta.get("default", "")


def put(db, key: str, value: str, user: str):
    meta = REGISTRY[key]
    row = db.get(Setting, key) or Setting(key=key)
    row.value = _fernet().encrypt(value.encode()).decode() if meta["secret"] else value
    row.secret, row.updated_by, row.updated_at = meta["secret"], user, now()
    db.add(row)


def clear(db, key: str):
    if row := db.get(Setting, key):
        db.delete(row)


def describe(db) -> list[dict]:
    """What the admin UI shows. Secret values are never included, only whether and where they are set."""
    rows = {s.key: s for s in db.query(Setting)}
    out = []
    for key, meta in REGISTRY.items():
        in_db = bool(rows.get(key) and _db_value(key))
        in_env = bool(meta.get("env") and os.environ.get(meta["env"]))
        out.append({
            "key": key, "group": meta["group"], "label": meta["label"], "secret": meta["secret"], "hint": meta.get("hint", ""), "number": bool(meta.get("number")), "required": bool(meta.get("required")),
            "source": "ui" if in_db else "environment" if in_env else "default" if meta.get("default") else "unset",
            "value": "" if meta["secret"] else (rows[key].value if in_db else ""),
            "default": meta.get("default", ""),
            "updated_by": rows[key].updated_by if in_db else "", "updated_at": rows[key].updated_at if in_db else None,
        })
    return out
