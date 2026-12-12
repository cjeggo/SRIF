"""GitLab inventory sync for one application: the route and the automatic daily sync both call this."""
from . import gitlab
from .models import Application, Observation, now


def sync_inventory(db, a: Application) -> dict:
    """Replace the application's GitLab observations with what GitLab shows now. Raises gitlab.GitLabError when GitLab cannot be read at all.
    The caller audits and commits."""
    scans = gitlab.scan([r.gitlab_path for r in a.repositories])

    t = now()
    for s in scans:
        if s["error"] and not s["observations"]:
            continue  # keep the previous snapshot for repos we failed to read
        db.query(Observation).filter_by(application_id=a.id, repository=s["project"], source="gitlab").delete()
        seen = set()
        for o in s["observations"]:
            key = (o["manifest_path"], o["name"], o["version"])
            if key in seen:
                continue
            seen.add(key)
            db.add(Observation(application_id=a.id, repository=s["project"], source="gitlab",
                               commit_sha=s["commit"], collected_at=t, **o))
    listed_new = 0
    for s in scans:  # GitLab's dependency list: transitive components the manifests do not state. Declared evidence wins where both exist.
        if s["listed"] is None:
            continue  # unavailable (no Ultimate or no Dependency: Read): keep whatever we had
        db.query(Observation).filter_by(application_id=a.id, repository=s["project"], source="gitlab-deps").delete()
        have = {(o["name"].lower(), o["version"]) for o in s["observations"]}
        for o in s["listed"]:
            if (o["name"].lower(), o["version"]) in have:
                continue
            have.add((o["name"].lower(), o["version"]))
            db.add(Observation(application_id=a.id, repository=s["project"], source="gitlab-deps", commit_sha=s["commit"], collected_at=t, **o))
            listed_new += 1
    summary = {
        "listed_new": listed_new, "listed_projects": sum(s["listed"] is not None and bool(s["listed"]) for s in scans),
        "listed_skipped_os_packages": sum(s["listed_skipped"] for s in scans),
        "listed_errors": sorted({s["listed_error"] for s in scans if s["listed_error"]}),
        "projects": len(scans), "manifests": sum(s["manifests"] for s in scans),
        "observations": sum(len(s["observations"]) for s in scans),
        "unresolved_versions": sum(s["unresolved"] for s in scans),
        "errors": [f"{s['project']}: {s['error']}" for s in scans if s["error"]],
    }
    return summary
