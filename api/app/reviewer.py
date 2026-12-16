"""The Reviewer: checks a revised plan BEFORE it is built (a build is minutes, a refusal is one model call). Pure code, no model.
Each check is a rule learned from a failed run; each returns a sentence the planner can act on. Add a rule when a run shows a repeatable waste."""
import re

APK = re.compile(r"(?im)^\s*RUN\b.*\bapk\s+(add|upgrade|update)\b")
APT = re.compile(r"(?im)^\s*RUN\b.*\bapt(-get)?\s+(update|upgrade|install)\b")
PKG_HOSTS = {"apk": ("alpinelinux.org",), "apt": ("debian.org", "ubuntu.com")}
PORT_ENV = ("PGPORT", "MYSQL_TCP_PORT", "REDIS_PORT")


def _spec(plan: dict, name: str):
    """Everything the plan says about one service, sibling or the app (for comparing two plans)."""
    app = plan.get("app") or {}
    item = next((x for x in (plan.get("services") or []) + (plan.get("siblings") or []) if x.get("name") == name), app if name == "app" else None)
    return item, [s for s in plan.get("setup") or [] if s.get("service") == name]


def review(plan: dict, prev: dict | None, diagnosis: dict | None, texts: dict, old_texts: dict, allowed_hosts: list[str]) -> list[str]:
    """plan: the revised plan; prev: the plan that failed; diagnosis: the Diagnostician's JSON (or None); texts / old_texts: model-written Dockerfiles by service now / before;
    allowed_hosts: hosts a build may reach. Returns the reasons to refuse (empty: build it)."""
    out = []
    for svc in plan.get("services") or []:  # a supporting service on a non-default port breaks its health check, init scripts and socket
        bad = [k for k in PORT_ENV if k in (svc.get("env") or {})]
        if bad or any(c == "-p" for c in (svc.get("command") or [])):
            out.append(f"service {svc['name']} is moved to a non-default port ({', '.join(bad) or 'command -p'}). Leave it on its default port and change the application's own configuration to point at it")
    for name, text in texts.items():  # package installs from hosts the sandbox cannot reach fail the build
        for kind, rx in (("apk", APK), ("apt", APT)):
            if rx.search(text) and not any(h.endswith(d) or d in h for h in allowed_hosts for d in PKG_HOSTS[kind]):
                out.append(f"the Dockerfile for {name} runs {kind} package commands, but the sandbox cannot reach the {kind} package servers ({', '.join(PKG_HOSTS[kind])}). Remove them, or use a base image that already contains the tool")
    if prev:
        names = [x.get("name") for x in (plan.get("services") or []) + (plan.get("siblings") or [])] + ["app"]
        changed = {n for n in names if _spec(plan, n) != _spec(prev, n)} | {n for n, t in texts.items() if t != old_texts.get(n)}
        if not changed:
            out.append("the revision is identical to the plan that just failed (no service, setup step or Dockerfile changed)")
        elif diagnosis and diagnosis.get("service"):
            s = str(diagnosis["service"])
            deps = set((_spec(plan, s)[0] or {}).get("depends_on") or []) | {s}
            if not (deps & changed):
                out.append(f"the diagnosis is about {s}, but nothing about {s} or what it depends on ({', '.join(sorted(deps - {s})) or 'nothing'}) was changed. Apply the diagnosis's fix")
    return out
