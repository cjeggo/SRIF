"""SRIF-derived findings: match inventory components against OSV, enrich with CVSS and CISA KEV.

Findings are idempotent per (application, vuln, component, version, repository). A finding that
disappears is 'no_longer_detected', never 'resolved' - only verification can resolve it (FR-GL-06).
"""
import time
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import httpx
from sqlalchemy.orm import Session

from .cve import OSV, _norm, fixed_in
from .cvss import cvss3_score
from .models import Application, Finding, Observation, now
from .parsers import NON_PACKAGE

SOURCE = "srif-osv"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_kev = {"at": 0.0, "ids": None}


def kev_ids() -> dict[str, dict] | None:
    """{CVE id: KEV detail}. None when the feed has never been reachable (flag then stays as stored)."""
    if _kev["ids"] is None or time.time() - _kev["at"] > 12 * 3600:
        try:
            r = httpx.get(KEV_URL, timeout=30, follow_redirects=True)
            r.raise_for_status()
            _kev.update(at=time.time(), ids={
                v["cveID"]: {"added": v.get("dateAdded", ""), "due": v.get("dueDate", ""),
                             "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                             "action": v.get("requiredAction", ""), "name": v.get("vulnerabilityName", "")}
                for v in r.json()["vulnerabilities"]})
        except Exception:
            pass
    return _kev["ids"]


@lru_cache(maxsize=4096)
def _record(vuln_id: str) -> dict | None:
    try:
        r = httpx.get(OSV + vuln_id, timeout=20)
    except httpx.HTTPError:
        return None
    return r.json() if r.status_code == 200 else None


def _match(components: list[tuple]) -> list[list[str]]:
    out: list[list[str]] = []
    for i in range(0, len(components), 500):
        qs = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in components[i:i + 500]]
        r = httpx.post("https://api.osv.dev/v1/querybatch", json={"queries": qs}, timeout=60)
        r.raise_for_status()
        out += [[x["id"] for x in res.get("vulns", [])] for res in r.json()["results"]]
    return out


def _fixed(rec: dict, eco: str, name: str, version: str) -> str:
    for a in rec.get("affected", []):
        p = a.get("package", {})
        if p.get("ecosystem", "").lower() == eco.lower() and _norm(p.get("name", "")) == _norm(name):
            aff = {"ranges": [r for r in a.get("ranges", []) if r["type"] != "GIT"]}
            if fx := fixed_in(version, aff):
                return fx
    return ""


def _group(comp: tuple, ids: list[str]) -> dict[str, dict]:
    """Collapse GHSA/PYSEC/CVE records describing the same CVE into one entry per component."""
    groups: dict[str, list[dict]] = {}
    for rec in filter(None, map(_record, ids)):
        cves = [a for a in [rec["id"], *rec.get("aliases", [])] if a.startswith("CVE-")]
        groups.setdefault(cves[0] if cves else rec["id"], []).append(rec)
    out = {}
    for key, recs in groups.items():
        vector = next((s["score"] for r in recs for s in r.get("severity", []) if s.get("type") == "CVSS_V3"), "")
        label = next((r.get("database_specific", {}).get("severity", "") for r in recs if r.get("database_specific", {}).get("severity")), "")
        out[key] = {
            "ids": sorted({r["id"] for r in recs}),
            "cve": key if key.startswith("CVE-") else None,
            "title": next((r.get("summary") or "" for r in recs if r.get("summary")), ""),
            "vector": vector, "score": cvss3_score(vector) if vector else None, "label": label,
            "fixed": next(filter(None, (_fixed(r, *comp) for r in recs)), ""),
        }
    return out


def refresh(db: Session, app: Application) -> dict:
    obs = db.query(Observation).filter_by(application_id=app.id).filter(Observation.ecosystem.notin_(NON_PACKAGE)).all()
    comps = sorted({(o.ecosystem, o.name, o.version) for o in obs})
    matches = dict(zip(comps, _match(comps))) if comps else {}
    with ThreadPoolExecutor(8) as ex:  # warm the record cache
        list(ex.map(_record, {i for ids in matches.values() for i in ids}))
    kev = kev_ids()
    t = now()

    existing = {(f.source_id, f.ecosystem, f.component, f.version, f.repository): f
                for f in db.query(Finding).filter_by(application_id=app.id, source=SOURCE)}
    seen, created, updated = set(), 0, 0
    by_comp: dict[tuple, list[Observation]] = {}
    for o in obs:
        by_comp.setdefault((o.ecosystem, o.name, o.version), []).append(o)

    for comp, ids in matches.items():
        vulns = _group(comp, ids)
        for repo in sorted({o.repository for o in by_comp[comp]}):
            rows = [o for o in by_comp[comp] if o.repository == repo]
            for key, v in vulns.items():
                k = (key, *comp, repo)
                f = existing.get(k)
                if f and f.state == "false_positive":  # a person judged it: a scan never reopens it or gives it a rating again
                    seen.add(k)
                    continue
                if not f:
                    f = Finding(application_id=app.id, source=SOURCE, source_id=key, ecosystem=comp[0], component=comp[1],
                                version=comp[2], repository=repo, first_seen=t)
                    db.add(f)
                    created += 1
                else:
                    updated += 1
                f.cve_id, f.vuln_ids, f.title, f.fixed_version = v["cve"], v["ids"], v["title"], v["fixed"]
                f.cvss_score, f.cvss_vector, f.severity_label = v["score"], v["vector"], v["label"].title()
                if kev is not None:
                    f.kev_detail = kev.get(v["cve"] or "", {})
                    f.kev, f.kev_date_added = bool(f.kev_detail), f.kev_detail.get("added", "")
                f.manifest_paths = sorted({o.manifest_path for o in rows})
                f.commit_sha = max((o.commit_sha for o in rows), default="")
                f.observed_at = max(o.collected_at for o in rows)
                f.state, f.last_seen = "open", t
                seen.add(k)

    gone = 0
    for k, f in existing.items():
        if k not in seen and f.state == "open":
            f.state = "no_longer_detected"
            gone += 1
    db.flush()
    return {"components_checked": len(comps), "created": created, "updated": updated, "no_longer_detected": gone,
            "kev_hits": sum(1 for f in db.query(Finding).filter_by(application_id=app.id, state="open") if f.kev),
            "kev_feed": "ok" if kev is not None else "unavailable (KEV flags left as previously stored)"}
