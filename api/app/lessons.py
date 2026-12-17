"""Lessons per repository: each Diagnostician finding is kept against the repository it is about, and the planner of any later run that includes that
repository is told them first (a sibling such as the decision engine is the same repository every run, so it should not be re-learned layer by layer)."""
from .models import SiblingLesson

KEEP = 12  # newest lessons per repository sent to the planner; ponytail: a plain list, prune or rank when a repository collects hundreds


def repos_for(plan: dict, service: str, app_repo: str) -> list[str]:
    """The repositories a diagnosis about `service` belongs to: the sibling itself, else the siblings that depend on it, else the application."""
    sibs = plan.get("siblings") or []
    own = [s["repository"] for s in sibs if s.get("name") == service and s.get("repository")]
    if own:
        return own
    users = [s["repository"] for s in sibs if service in (s.get("depends_on") or []) and s.get("repository")]
    return users or [app_repo]


def record(db, plan: dict, diagnosis: dict, app_repo: str, run_id: int) -> int:
    """Keep what a diagnosis found (cause and fix, then each next_likely). Returns how many were new."""
    service = str(diagnosis.get("service") or "")
    items = [f"{service}: {diagnosis.get('cause', '')} Fix: {diagnosis.get('fix', '')}"] if diagnosis.get("cause") else []
    items += [f"{service}: (likely next) {x}" for x in diagnosis.get("next_likely") or [] if isinstance(x, str)]
    new = 0
    for repo in repos_for(plan, service, app_repo):
        for t in items:
            t = " ".join(t.split())[:600]
            if t and not db.query(SiblingLesson).filter_by(repository=repo, text=t).first():
                db.add(SiblingLesson(repository=repo, text=t, run_id=run_id))
                new += 1
    db.commit()
    return new


def text_for(db, repos: list[str]) -> str:
    """The section for the planner, or empty."""
    parts = []
    for repo in dict.fromkeys(repos):
        rows = db.query(SiblingLesson).filter_by(repository=repo).order_by(SiblingLesson.id.desc()).limit(KEEP).all()
        if rows:
            parts.append(f"### {repo}\n" + "\n".join(f"- {r.text} (run {r.run_id})" for r in reversed(rows)))
    return ("## Lessons from earlier runs on these repositories (found by failed attempts; start from them, but a file in the repository wins if it contradicts one)\n" + "\n".join(parts)) if parts else ""
