"""The team's own docker compose file, as a source of truth for the infrastructure of a sandbox.

A supporting repository often holds the stack the team runs locally (a docker-compose.yml with the exact Pulsar, Postgres or Keycloak settings, init scripts and
healthchecks). A model that writes those from memory gets them wrong in a different way every run, so they are translated here, by code, into SRIF's plan format and
the controller PINS the model's plan to them (see `pin`): the model chooses which services the application needs and what the application itself needs; it does
not rewrite what the team already wrote.

Only what the plan format can express is taken: image, environment, command, entrypoint, user, healthcheck, and bind mounts of files inside the same repository
(copied in before start, never mounted). Ports, volumes, container names, restart policy, platform and host paths outside the repository are dropped."""
import os
import re
import shlex

import yaml

NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}")


def _interp(v) -> str:
    """${VAR:-default} -> default, ${VAR} -> empty: the sandbox has no shell environment to read, the compose file's own defaults are what the team runs.
    A YAML true/false is written as the lower-case word compose itself would pass (Python's 'True' is rejected by tools such as Keycloak)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    return VAR.sub(lambda m: m.group(2) or "", str(v)).replace("$$", "$")


def _env(e) -> dict:
    if isinstance(e, list):
        e = dict(x.split("=", 1) if "=" in x else (x, "") for x in e)
    return {str(k): _interp(v) for k, v in (e or {}).items() if v is not None}


def _argv(v) -> list:
    if isinstance(v, str):
        return shlex.split(_interp(v))
    return [_interp(x) for x in v] if isinstance(v, list) else []


def _health(h) -> list:
    t = (h or {}).get("test")
    if isinstance(t, str):
        return ["/bin/sh", "-c", _interp(t)]
    if isinstance(t, list) and t:
        if t[0] == "CMD-SHELL" and len(t) > 1:
            return ["/bin/sh", "-c", _interp(" ".join(t[1:]))]
        if t[0] == "CMD":
            return [_interp(x) for x in t[1:]]
    return []


def _files(volumes, repo: str) -> list:
    """Bind mounts of paths inside the repository (./x:/y[:ro]) become files copied in before start. Named volumes and paths outside the repository are dropped."""
    out = []
    for v in volumes or []:
        if not isinstance(v, str):
            continue
        parts = v.split(":")
        if len(parts) < 2 or not parts[0].startswith("./") or ".." in parts[0].split("/") or not parts[1].startswith("/"):
            continue
        out.append({"from": f"{repo}/{os.path.normpath(parts[0])}", "to": parts[1]})
    return out


def parse(text: str, repo: str) -> dict:
    """One compose file -> {"services": {name: definition}, "setup": [...], "builds": {name: env}}. Raises ValueError for a file that is not a compose file."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ValueError(f"not valid YAML: {e}")
    if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
        raise ValueError("no services")
    services, inits, builds = {}, {}, {}
    for name, s in doc["services"].items():
        if not isinstance(s, dict):
            continue
        if "build" in s or not s.get("image"):  # built from a repository: SRIF builds those itself; the team's environment values are kept for the planner
            builds[name] = _env(s.get("environment"))
            continue
        d = {"image": str(s["image"]), "env": _env(s.get("environment")), "command": _argv(s.get("command")), "entrypoint": _argv(s.get("entrypoint")),
             "user": str(s.get("user") or ""), "healthcheck": _health(s.get("healthcheck")), "files": _files(s.get("volumes"), repo),
             "depends_on": list(s["depends_on"]) if isinstance(s.get("depends_on"), (dict, list)) else []}
        if str(s.get("restart", "")).lower() in ("no", "false") and d["entrypoint"]:  # a one-shot initialiser: it becomes a setup step in the service it waits for
            inits[name] = (d, [k for k, v in (s.get("depends_on") or {}).items()] if isinstance(s.get("depends_on"), dict) else list(s.get("depends_on") or []))
        else:
            services[name] = d
    setup = []
    for name, (d, deps) in inits.items():
        target = next((x for x in deps if x in services), "")
        if not target:
            continue
        services[target]["files"] += d["files"]
        setup.append({"service": target, "command": ["env", *[f"{k}={v}" for k, v in d["env"].items()], *d["entrypoint"], *d["command"]]})
    return {"services": services, "setup": setup, "builds": builds}


def load(support_root: str) -> dict:
    """The seed from every supporting repository folder under support_root (the first compose file found in each wins). {} when there is none."""
    seed = {"services": {}, "setup": [], "builds": {}, "source": []}
    if not support_root or not os.path.isdir(support_root):
        return {}
    for repo in sorted(os.listdir(support_root)):
        for fn in NAMES:
            path = os.path.join(support_root, repo, fn)
            if not os.path.isfile(path):
                continue
            try:
                got = parse(open(path, errors="replace").read(), repo)
            except ValueError:
                break
            for k in ("services", "builds"):
                for n, v in got[k].items():
                    seed[k].setdefault(n, v)
            seed["setup"] += [st for st in got["setup"] if st["service"] in got["services"]]
            seed["source"].append(f"{repo}/{fn}")
            break
    return seed if seed["services"] else {}


def text_for(seed: dict) -> str:
    """What the planner is told: the names the controller will pin, and how the team runs its own services locally."""
    if not seed:
        return ""
    lines = [f"- {n}: image {d['image']}" for n, d in seed["services"].items()]
    run = [f"- {n}: " + ", ".join(f"{k}={v}" for k, v in env.items()) for n, env in seed["builds"].items() if env]
    return ("## The team's own compose file (" + ", ".join(seed["source"]) + ")\n"
            "These infrastructure services are defined there. If the application needs one, put it in `services` under EXACTLY this name: the controller then replaces its image, "
            "environment, command, health check, start-up files and setup with the team's own, so do not write those yourself and do not add setup steps for it. Point the "
            "application at these names as hosts, as the team's compose does.\n" + "\n".join(lines)
            + ("\nHow the team runs the services built from source, locally (environment values; use them for the application and its siblings):\n" + "\n".join(run) if run else ""))


def pin(plan: dict, seed: dict) -> tuple[dict, list]:
    """The model's plan with every service the seed defines replaced by the team's definition, and the model's setup steps for those services replaced by the team's.
    Returns (plan, notes). A service the model named differently, or one the seed does not define, is left as written."""
    if not seed or not isinstance(plan, dict):
        return plan, []
    out, notes, pinned = dict(plan), [], set()
    svcs = []
    for s in plan.get("services") or []:
        d = seed["services"].get(s.get("name")) if isinstance(s, dict) else None
        if d:
            svcs.append({"name": s["name"], **{k: v for k, v in d.items() if v not in ("", [], {})}})
            pinned.add(s["name"])
            notes.append(f"service {s['name']} uses the team's own definition ({d['image']}) from their compose file")
        else:
            svcs.append(s)
    if not pinned:
        return plan, []
    todo = list(pinned)  # what the team's services wait for must exist too: add it from the team's compose, with its setup
    while todo:
        for dep in (seed["services"].get(todo.pop()) or {}).get("depends_on") or []:
            if dep in seed["services"] and dep not in pinned and dep not in {s.get("name") for s in svcs if isinstance(s, dict)}:
                svcs.append({"name": dep, **{k: v for k, v in seed["services"][dep].items() if v not in ("", [], {})}})
                pinned.add(dep)
                todo.append(dep)
                notes.append(f"service {dep} added from the team's compose file: a service of theirs waits for it")
    out["services"] = svcs
    out["setup"] = [st for st in plan.get("setup") or [] if not (isinstance(st, dict) and st.get("service") in pinned)] + [st for st in seed["setup"] if st["service"] in pinned]
    return out, notes
