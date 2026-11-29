"""Read-only GitLab connector: resolve a group/project path, find manifests, parse them."""
import posixpath
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx

from . import config
from .maven import central_pom
from .parsers import MANIFESTS, SKIP_DIRS, is_runtime_file, parse, parse_runtimes

class GitLabError(Exception):
    pass


def _client() -> httpx.Client:
    token = config.get("gitlab.token")
    if not token:
        raise GitLabError("GitLab token is not configured (Admin > Settings)")
    return httpx.Client(base_url=config.get("gitlab.url").rstrip("/") + "/api/v4", headers={"PRIVATE-TOKEN": token}, timeout=30)


def _pages(c: httpx.Client, url: str, **params):
    page = 1
    while page:
        r = c.get(url, params={**params, "per_page": 100, "page": page})
        if r.status_code != 200:
            raise GitLabError(f"GET {url} -> {r.status_code}: {r.text[:200]}")
        yield from r.json()
        page = r.headers.get("x-next-page")


def resolve_projects(c: httpx.Client, path: str) -> list[dict]:
    """A path may be a group (all projects beneath it) or a single project."""
    enc = quote(path.strip("/"), safe="")
    g = c.get(f"/groups/{enc}")
    if g.status_code == 200:
        projects = list(_pages(c, f"/groups/{g.json()['id']}/projects", include_subgroups="true", archived="false"))
        return [p for p in projects if p.get("default_branch")]  # empty repos have no branch
    p = c.get(f"/projects/{enc}")
    if p.status_code == 200:
        return [p.json()]
    raise GitLabError(f"'{path}' is neither a visible group nor project ({g.status_code}/{p.status_code})")


def _pom_lookup(poms: dict[str, str]):
    """Find a parent/BOM pom: in this repo via relativePath first, then Maven Central."""

    def lookup(path, gav):
        rel = gav.get("relativePath", "../pom.xml") if path else ""  # empty relativePath = skip local lookup
        if rel:
            cand = posixpath.normpath(posixpath.join(posixpath.dirname(path), rel))
            if not cand.endswith(".xml"):
                cand = posixpath.join(cand, "pom.xml")
            if cand in poms and f"<artifactId>{gav['artifactId']}</artifactId>" in poms[cand]:
                return poms[cand], cand
        text = central_pom(gav.get("groupId", ""), gav["artifactId"], gav.get("version", ""))
        return (text, None) if text else None

    return lookup


PACKAGE_MANAGERS = {"maven": "Maven", "gradle": "Maven", "npm": "npm", "yarn": "npm", "pnpm": "npm", "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "setuptools": "PyPI"}


def dependency_list(c: httpx.Client, pid: int) -> tuple[list[dict], int]:
    """GitLab's dependency list (Ultimate; token needs Dependency: Read): every component including transitive ones, at its resolved version.
    Returns (components, skipped). OS packages (apt, apk, ...) are skipped: they belong to container images and arrive as container findings."""
    out, skipped = [], 0
    for d in _pages(c, f"/projects/{pid}/dependencies"):
        eco = PACKAGE_MANAGERS.get((d.get("package_manager") or "").lower())
        if not eco or not d.get("version"):
            skipped += 1
            continue
        name = d["name"].replace("/", ":", 1) if eco == "Maven" and ":" not in d["name"] else d["name"]
        out.append({"ecosystem": eco, "name": name, "version": d["version"], "manifest_path": (d.get("location") or {}).get("path") or d.get("dependency_file_path") or ""})
    return out, skipped


def scan_project(project: dict) -> dict:
    """Return {project, commit, observations[], manifests, unresolved, error}."""
    res = {"project": project["path_with_namespace"], "commit": "", "observations": [], "manifests": 0, "unresolved": 0, "error": None, "listed": None, "listed_skipped": 0, "listed_error": None}
    try:
        with _client() as c:
            branch = project["default_branch"]
            pid = project["id"]
            commit = c.get(f"/projects/{pid}/repository/commits", params={"ref_name": branch, "per_page": 1})
            res["commit"] = commit.json()[0]["id"] if commit.status_code == 200 and commit.json() else ""
            files = {}
            for item in _pages(c, f"/projects/{pid}/repository/tree", recursive="true", ref=branch):
                path = item["path"]
                if item["type"] != "blob" or not (path.rsplit("/", 1)[-1] in MANIFESTS or is_runtime_file(path.rsplit("/", 1)[-1])) or any(s in "/" + path for s in SKIP_DIRS):
                    continue
                raw = c.get(f"/projects/{pid}/repository/files/{quote(path, safe='')}/raw", params={"ref": branch})
                if raw.status_code == 200:
                    files[path] = raw.text
            lookup = _pom_lookup({p: t for p, t in files.items() if p.endswith("pom.xml")})
            for path, text in files.items():
                name = path.rsplit("/", 1)[-1]
                try:
                    comps, unresolved = parse(name, text, path, lookup) if name in MANIFESTS else ([], 0)
                    if is_runtime_file(name) or name == "pom.xml":
                        comps = comps + parse_runtimes(name, text, path, lookup)
                except Exception as e:  # one bad manifest must not sink the project
                    res["error"] = f"{path}: {type(e).__name__}"
                    continue
                res["manifests"] += name in MANIFESTS
                res["unresolved"] += unresolved
                res["observations"] += [{"ecosystem": e, "name": n, "version": v, "manifest_path": path} for e, n, v in comps]
            try:
                res["listed"], res["listed_skipped"] = dependency_list(c, pid)
            except GitLabError as e:  # no Ultimate, or the token lacks Dependency: Read: the manifest evidence above still stands
                res["listed_error"] = str(e)[:160]
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"
    return res


def scan(paths: list[str]) -> list[dict]:
    with _client() as c:
        projects = {p["id"]: p for path in paths for p in resolve_projects(c, path)}
    with ThreadPoolExecutor(6) as ex:
        return list(ex.map(scan_project, projects.values()))
