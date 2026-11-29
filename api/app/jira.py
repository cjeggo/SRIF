"""Jira adapter. Real client when a Jira URL and token are configured, otherwise a labelled local stub.

The stub issues SRIF-style keys and lets a person move the status by hand, so the remediation and
verification flow can be exercised before Jira credentials exist. It never talks to a network.
The real client uses REST API v2 (plain-text descriptions) and has not yet been run against a live Jira.
"""
import httpx

from . import config

CATEGORY = {"To Do": "new", "In Progress": "indeterminate", "Done": "done"}  # stub statuses


class JiraError(Exception):
    pass


def configured() -> bool:
    return bool(config.get("jira.url") and config.get("jira.token"))


def _client() -> httpx.Client:
    email, token = config.get("jira.email"), config.get("jira.token")
    return httpx.Client(
        base_url=config.get("jira.url").rstrip("/"), timeout=30,
        auth=(email, token) if email else None,
        headers={} if email else {"Authorization": f"Bearer {token}"},
    )


def create_issue(project: str, summary: str, description: str, local_id: int) -> dict:
    if not configured():
        return {"mode": "stub", "key": f"{project}-{local_id}", "url": "", "status": "To Do", "category": "new"}
    body = {"fields": {"project": {"key": project}, "summary": summary[:250], "description": description,
                       "issuetype": {"name": config.get("jira.issue_type") or "Task"}}}
    with _client() as c:
        r = c.post("/rest/api/2/issue", json=body)
        if r.status_code not in (200, 201):
            raise JiraError(f"Jira returned {r.status_code}: {r.text[:300]}")
        key = r.json()["key"]
        return {"mode": "jira", "key": key, "url": f"{config.get('jira.url').rstrip('/')}/browse/{key}", "status": "To Do", "category": "new"}


def get_status(key: str) -> dict:
    with _client() as c:
        r = c.get(f"/rest/api/2/issue/{key}", params={"fields": "status"})
        if r.status_code != 200:
            raise JiraError(f"Jira returned {r.status_code} for {key}")
        s = r.json()["fields"]["status"]
        return {"status": s["name"], "category": s["statusCategory"]["key"]}


def myself() -> str:
    with _client() as c:
        r = c.get("/rest/api/2/myself")
        if r.status_code != 200:
            raise JiraError(f"Jira returned {r.status_code}")
        return r.json().get("displayName") or r.json().get("name", "")
