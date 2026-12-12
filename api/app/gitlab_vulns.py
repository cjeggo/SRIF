"""GitLab's own vulnerability report (Ultimate) -> findings with source 'gitlab'.

Only DETECTED and CONFIRMED records are read. Resolved and dismissed ones are left in GitLab on purpose: SRIF imports what
GitLab still considers open, and a record that later leaves that set becomes no_longer_detected (never "resolved").
The mapping is pure so it can be tested against saved GraphQL output.
"""
import httpx

from . import config
from .findings import kev_ids
from .gitlab import GitLabError
from .models import Application, Finding
from .scans import _clean, ingest

SOURCE = "gitlab"
KIND = {"DEPENDENCY_SCANNING": "dependency", "CONTAINER_SCANNING": "container", "SAST": "code", "SECRET_DETECTION": "secret"}
ECOSYSTEM = {"gemnasium-maven": "Maven", "gemnasium-python": "PyPI", "gemnasium": "npm"}
# GitLab's newer scanners ("Gemnasium", "GitLab SBoM Vulnerability Scanner") name no ecosystem, so it is read from the manifest file instead.
MANIFEST = {"Maven": ("pom.xml", ".gradle", ".gradle.kts", "gradle.lockfile"), "npm": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "package.json", "npm-shrinkwrap.json"),
            "PyPI": ("requirements.txt", "pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock"), "Go": ("go.sum", "go.mod"), "RubyGems": ("gemfile.lock",), "NuGet": ("packages.lock.json", ".csproj")}


def ecosystem_for(scanner: str, file: str) -> str:
    """The package ecosystem: the old per-ecosystem scanners say so by name, the others by the manifest they read. 'dependency' when neither does."""
    if scanner in ECOSYSTEM and scanner != "gemnasium":
        return ECOSYSTEM[scanner]
    f = file.lower()
    return next((e for e, ends in MANIFEST.items() if f.endswith(ends)), ECOSYSTEM.get(scanner, "dependency"))
NODE = """id title description solution severity reportType webUrl scanner{name} project{fullPath} identifiers{externalType externalId}
  location{ __typename
    ... on VulnerabilityLocationDependencyScanning{ file dependency{ package{name} version } }
    ... on VulnerabilityLocationContainerScanning{ image dependency{ package{name} version } }
    ... on VulnerabilityLocationSast{ file startLine }
    ... on VulnerabilityLocationSecretDetection{ file startLine } }"""


def _ident(n: dict, *types: str) -> str:
    return next((i["externalId"] for i in n.get("identifiers") or [] if i["externalType"] in types), "")


def to_item(n: dict) -> dict | None:
    """One GitLab vulnerability -> the dict scans.ingest takes (plus 'extra' columns). None for report types SRIF has no kind for."""
    kind = KIND.get(n["reportType"])
    if not kind:
        return None
    loc = n.get("location") or {}
    cve = _ident(n, "cve")
    detail = _clean({"description": (n.get("description") or "").strip(), "fix": (n.get("solution") or "").strip(),
                     "references": [n["webUrl"]] if n.get("webUrl") else [], "scanner": (n.get("scanner") or {}).get("name"),
                     "cwe": [f"CWE-{i['externalId']}" for i in n.get("identifiers") or [] if i["externalType"] == "cwe"],
                     "owasp": [i["externalId"] for i in n.get("identifiers") or [] if i["externalType"] == "owasp"]})
    it = {"kind": kind, "title": n["title"], "severity_label": "" if n["severity"] == "UNKNOWN" else n["severity"], "detail": detail,
          "extra": {"cve_id": cve or None, "vuln_ids": [i["externalId"] for i in n.get("identifiers") or [] if i["externalType"] in ("cve", "ghsa")]}}
    if kind in ("dependency", "container"):
        dep = loc.get("dependency") or {}
        pkg = (dep.get("package") or {}).get("name", "")
        eco = ecosystem_for((n.get("scanner") or {}).get("name", ""), loc.get("file", "")) if kind == "dependency" else "container"
        if eco == "Maven" and "/" in pkg:
            pkg = pkg.replace("/", ":", 1)  # GitLab writes group/artifact, SRIF writes group:artifact
        where = loc.get("file", "") if kind == "dependency" else loc.get("image", "")
        it.update(source_id=cve or _ident(n, "ghsa") or f"GL-{n['id'].rsplit('/', 1)[-1]}", ecosystem=eco, component=pkg, version=dep.get("version", ""),
                  location=where, manifest_paths=[where] if kind == "dependency" and where else [])
    else:
        path, line = loc.get("file", ""), loc.get("startLine") or 0
        it.update(source_id=next((i["externalId"] for i in n.get("identifiers") or []), "") or f"GL-{n['id'].rsplit('/', 1)[-1]}",
                  ecosystem=kind, component=path, version=f"L{line}", location=f"{path}:{line}", manifest_paths=[path])
    return it


def merge(items: list[dict]) -> list[dict]:
    """GitLab can report the same CVE for one package in several manifests or images; SRIF keeps one finding and lists every location."""
    out: dict[tuple, dict] = {}
    for it in items:
        k = (it["source_id"], it["ecosystem"], it["component"], it["version"])
        if k not in out:
            out[k] = it
            continue
        o = out[k]
        o["manifest_paths"] = sorted({*o["manifest_paths"], *it["manifest_paths"]})
        if it["location"] and it["location"] not in o["location"].split(", "):
            o["location"] = f"{o['location']}, {it['location']}"
    return list(out.values())


def _fetch_path(c: httpx.Client, path: str) -> list[dict]:
    for root in ("group", "project"):
        nodes, after = [], None
        q = ("query($p:ID!,$a:String){ %s(fullPath:$p){ vulnerabilities(first:100, after:$a, state:[DETECTED, CONFIRMED]){ "
             "pageInfo{hasNextPage endCursor} nodes{ %s } } } }" % (root, NODE))
        while True:
            r = c.post("/api/graphql", json={"query": q, "variables": {"p": path.strip("/"), "a": after}})
            body = r.json() if r.status_code == 200 else {}
            if body.get("errors") or r.status_code != 200:
                raise GitLabError(f"GraphQL {r.status_code}: {str(body.get('errors') or r.text)[:200]}")
            data = body["data"][root]
            if data is None:
                break  # not a group, try project
            v = data["vulnerabilities"]
            nodes += v["nodes"]
            if not v["pageInfo"]["hasNextPage"]:
                return nodes
            after = v["pageInfo"]["endCursor"]
    raise GitLabError(f"'{path}' is neither a visible group nor project, or the token cannot read its vulnerabilities")


def import_app(db, app: Application) -> dict:
    token = config.get("gitlab.token")
    if not token:
        raise GitLabError("GitLab token is not configured (Admin > Settings)")
    with httpx.Client(base_url=config.get("gitlab.url").rstrip("/"), headers={"PRIVATE-TOKEN": token}, timeout=90) as c:
        nodes = {n["id"]: n for r in app.repositories for n in _fetch_path(c, r.gitlab_path)}
    kev = kev_ids() or {}
    by_repo: dict[str, list[dict]] = {}
    skipped = 0
    for n in nodes.values():
        it = to_item(n)
        if it is None:
            skipped += 1
            continue
        if it["extra"]["cve_id"] in kev:
            d = kev[it["extra"]["cve_id"]]
            it["extra"].update(kev=True, kev_detail=d, kev_date_added=d.get("added", ""))
        by_repo.setdefault(n["project"]["fullPath"], []).append(it)
    for (repo,) in db.query(Finding.repository).filter_by(application_id=app.id, source=SOURCE).distinct():
        by_repo.setdefault(repo, [])  # repos GitLab no longer lists anything for: their findings become no_longer_detected
    tot = {"created": 0, "updated": 0, "no_longer_detected": 0, "total": 0}
    for repo, items in by_repo.items():
        for k, v in ingest(db, app.id, SOURCE, repo, "", merge(items)).items():
            tot[k] += v
    return {**tot, "fetched": len(nodes), "skipped_report_types": skipped, "repositories": len(by_repo)}
