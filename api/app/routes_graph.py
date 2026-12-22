from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import current_user
from .db import get_db
from .graph import LEVEL_COLOUR, RANK, build_tree, repo_colour, worse
from .models import Application, Finding, Observation, Risk, User
from .routes_risk import _also, _is_duplicate, _overlaps, bucket

router = APIRouter()


@router.get("/graph/tree")
def tree(view: str = "path", product: str = "", application_id: int | None = None, db: Session = Depends(get_db), _: User = Depends(current_user)):
    """GitLab path tree, coloured by rollup. Built only from data SRIF already holds; paths come from observations and findings."""
    sevs: dict[str, list[str]] = {}
    kev: dict[str, int] = {}
    idx = _overlaps(db)
    for f in db.scalars(select(Finding).where(Finding.state == "open")):
        if _is_duplicate(f, _also(idx, f)):  # the same issue reported by a higher-ranked source: count one copy (same rule as Hide duplicates on Findings)
            continue
        sevs.setdefault(f.repository, []).append(bucket(f))
        kev[f.repository] = kev.get(f.repository, 0) + int(f.kev)
    observed = set(db.scalars(select(Observation.repository).distinct()))

    repos = {}
    for path in observed | set(sevs):
        s = sevs.get(path, [])
        counts = {k: sum(1 for x in s if x == k) for k in ("critical", "high", "medium", "low")}
        repos[path] = {"colour": repo_colour(s, path in observed), "counts": {**counts, "kev": kev.get(path, 0)}}

    app_risk: dict[str, str] = {}
    for a in db.scalars(select(Application).where(Application.status == "active")):
        if (product and a.product.lower() != product.lower()) or (application_id and a.id != application_id):
            continue
        cols = [LEVEL_COLOUR.get((r.residual or "").lower(), "grey")
                for r in db.scalars(select(Risk).where(Risk.application_id == a.id, Risk.status != "avoided"))]
        for r in a.repositories:  # the application's registered path may be a group above the projects
            if cols:
                app_risk[r.gitlab_path] = max(cols, key=RANK.get)
            for path in repos:
                if path == r.gitlab_path or path.startswith(r.gitlab_path.rstrip("/") + "/"):
                    repos[path]["application"] = a.name
    if product or application_id:  # only repos that belong to an application of this product; colours then roll up from just those
        repos = {p: i for p, i in repos.items() if i.get("application")}
    if view == "product":  # all applications > product > application > repository, from the Product field on each application
        by_path = sorted(((r.gitlab_path, a) for a in db.scalars(select(Application).where(Application.status == "active")) for r in a.repositories), key=lambda x: -len(x[0]))
        regrouped, risk = {}, {}
        for path, info in repos.items():
            a = next((a for p, a in by_path if path == p or path.startswith(p.rstrip("/") + "/")), None)
            key = f"{a.product or 'No product set'}/{a.name}" if a else "Unassigned"
            regrouped[f"{key}/{path.rsplit('/', 1)[-1]}"] = {**info, "repo": path}
        for p, c in app_risk.items():
            a = next((a for q, a in by_path if q == p), None)
            if a:
                k = f"{a.product or 'No product set'}/{a.name}"
                risk[k] = worse(risk.get(k, "green"), c)
        return build_tree(regrouped, risk, "All applications", hoist=False)
    return build_tree(repos, app_risk, "All applications")
