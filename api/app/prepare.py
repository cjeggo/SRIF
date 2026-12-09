"""Build preparation for a dynamic assessment (MVP Phase 2, spec 5.3): repository in, proposed plan out.

Phase 1 preparer is deterministic and uses no model:
  1. `.srif/plan.json` in the repository, if present (lets a team state its own build and test plan);
  2. else a root Dockerfile: build it, take the port from EXPOSE, probe `/`.
What it cannot establish goes into `unknowns` instead of being invented. The model preparer (Phase 2) returns the same shape.
Everything returned here is untrusted and must pass plan.validate.
"""
import json
import os
import re

COMPOSE_FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
MAX_PLAN_BYTES = 64_000


def prepare(src: str) -> tuple[dict, str]:
    """Return (proposed plan, basis: one line saying where the plan came from)."""
    own = os.path.join(src, ".srif", "plan.json")
    if os.path.isfile(own) and not os.path.islink(own):
        if os.path.getsize(own) > MAX_PLAN_BYTES:
            return {"unknowns": [".srif/plan.json is too large"]}, ".srif/plan.json (rejected)"
        try:
            with open(own) as fh:
                return json.load(fh), ".srif/plan.json from the repository"
        except ValueError as e:
            return {"unknowns": [f".srif/plan.json is not valid JSON: {e}"]}, ".srif/plan.json (rejected)"

    unknowns = []
    if any(os.path.exists(os.path.join(src, c)) for c in COMPOSE_FILES):
        unknowns.append("A Compose file is present; supporting services in it are not read by the Phase 1 preparer. "
                        "Add .srif/plan.json, or wait for the model preparer.")
    df = os.path.join(src, "Dockerfile")
    if not os.path.isfile(df) or os.path.islink(df):
        return {"unknowns": unknowns + ["No Dockerfile at the repository root, so there is no known way to build and run it."]}, "no build definition found"
    with open(df, errors="replace") as fh:
        port = expose_port(fh.read(MAX_PLAN_BYTES))
    if not port:
        unknowns.append("The Dockerfile has no EXPOSE line; port 8080 assumed.")
    unknowns.append("Health and test path / assumed; required environment variables and supporting services not established.")
    return {"app": {"build": {"dockerfile": "Dockerfile"}, "port": port or 8080, "health_path": "/"},
            "tests": [{"name": "Application answers on /", "method": "GET", "path": "/"}],
            "unknowns": unknowns}, "root Dockerfile (deterministic preparer)"


def expose_port(dockerfile: str) -> int | None:
    """First port in the last stage's EXPOSE lines (8080, 8080/tcp)."""
    stage = re.split(r"(?im)^\s*FROM\s", dockerfile)[-1]
    m = re.search(r"(?im)^\s*EXPOSE\s+(\d{1,5})(?:/tcp)?\b", stage)
    return int(m.group(1)) if m and 0 < int(m.group(1)) < 65536 else None
