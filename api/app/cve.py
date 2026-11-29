"""CVE advisory lookup (OSV) and correlation against the composition inventory.

Rule: missing or stale evidence is never "not affected" - it is "unknown".
"""
import re
from datetime import datetime, timedelta

from functools import lru_cache

import httpx
from packaging.version import InvalidVersion, Version

OSV = "https://api.osv.dev/v1/vulns/"
STALE_AFTER = timedelta(days=30)
RULE_VERSION = "v1"


def fetch_advisory(cve_id: str) -> dict:
    """Fetch a CVE from OSV and merge package ranges from its GHSA aliases.

    OSV's CVE records often carry only CPE/GIT ranges; the package-level
    ranges live on the aliased GHSA record.
    """
    with httpx.Client(timeout=20) as c:
        r = c.get(OSV + cve_id)
        if r.status_code == 404:
            raise LookupError(f"{cve_id} not found in OSV")
        r.raise_for_status()
        rec = r.json()
        records = [rec]
        for alias in rec.get("aliases", []):
            if alias.startswith("GHSA-"):
                a = c.get(OSV + alias)
                if a.status_code == 200:
                    records.append(a.json())
    affected = [
        {
            "ecosystem": a["package"]["ecosystem"],
            "name": a["package"]["name"],
            "versions": a.get("versions", []),
            "ranges": [
                {"type": r["type"], "events": r.get("events", [])}
                for r in a.get("ranges", [])
                if r["type"] != "GIT"
            ],
        }
        for r_ in records
        for a in r_.get("affected", [])
        if "package" in a
    ]
    return {
        "id": cve_id,
        "aliases": rec.get("aliases", []),
        "summary": rec.get("summary") or (rec.get("details") or "")[:300],
        "severity": rec.get("severity", []),
        "affected": affected,
        "source": "osv.dev",
    }


def _norm(name: str) -> str:
    return name.lower().replace("_", "-")


def _ver(s: str) -> Version:
    # Maven release qualifiers are not PEP 440; "3.2.0.RELEASE" is simply 3.2.0
    return Version(re.sub(r"[.-](RELEASE|FINAL|GA)$", "", s, flags=re.I))


def version_affected(version: str, aff: dict) -> bool | None:
    """True/False, or None when the version string can't be compared."""
    if version in aff["versions"]:
        return True
    try:
        v = _ver(version)
        for rng in aff["ranges"]:
            start = None
            for ev in rng["events"]:
                if "introduced" in ev:
                    start = _ver(ev["introduced"])
                elif start is not None and "fixed" in ev:
                    if start <= v < _ver(ev["fixed"]):
                        return True
                    start = None
                elif start is not None and "last_affected" in ev:
                    if start <= v <= _ver(ev["last_affected"]):
                        return True
                    start = None
            if start is not None and start <= v:  # introduced, never fixed
                return True
    except InvalidVersion:
        return None
    return False


def fixed_in(version: str, aff: dict) -> str:
    """The 'fixed' version of the range containing `version`, or '' if unknown/unfixed."""
    try:
        v = _ver(version)
        for rng in aff["ranges"]:
            start = None
            for ev in rng["events"]:
                if "introduced" in ev:
                    start = _ver(ev["introduced"])
                elif start is not None and "fixed" in ev:
                    if start <= v < _ver(ev["fixed"]):
                        return ev["fixed"]
                    start = None
                elif ev.keys() & {"last_affected", "limit"}:
                    start = None
    except InvalidVersion:
        pass
    return ""


def correlate(advisory: dict, observations: list[dict], now: datetime) -> dict[int, dict]:
    """Return {application_id: {outcome, reason, evidence[]}} for apps with matches.

    Apps with no matching observation are the caller's "unknown" - this function
    only speaks about evidence that exists.
    """
    per_app: dict[int, list[dict]] = {}
    for o in observations:
        # an advisory lists one entry per range for the same package: combine into one verdict per observation
        verdicts = [
            version_affected(o["version"], aff)
            for aff in advisory["affected"]
            if aff["ecosystem"].lower() == o["ecosystem"].lower() and _norm(aff["name"]) == _norm(o["name"])
        ]
        if verdicts:
            verdict = True if True in verdicts else None if None in verdicts else False
            stale = now - o["collected_at"] > STALE_AFTER
            per_app.setdefault(o["application_id"], []).append({**o, "in_range": verdict, "stale": stale})

    out = {}
    for app_id, ev in per_app.items():
        if any(e["in_range"] is True and not e["stale"] for e in ev):
            outcome, why = "confirmed_affected", "Fresh observation inside an affected range"
        elif any(e["in_range"] is True or e["in_range"] is None for e in ev):
            outcome = "potentially_affected"
            why = "Affected range matched on stale evidence" if any(e["in_range"] is True for e in ev) else "Version could not be compared to the advisory range"
        elif any(not e["stale"] for e in ev):
            outcome, why = "confirmed_not_affected", "Fresh observation outside every affected range"
        else:
            outcome, why = "unknown", "Only stale observations outside the affected range"
        out[app_id] = {"outcome": outcome, "reason": why, "evidence": ev}
    return out


@lru_cache(maxsize=256)
def advisory_text(vuln_id: str) -> dict:
    """Full OSV record text for the finding card: description, references, dates, CWE ids. Empty dict if unavailable."""
    try:
        r = httpx.get(OSV + vuln_id, timeout=15)
        if r.status_code != 200:
            return {}
        rec = r.json()
    except httpx.HTTPError:
        return {}
    return {"summary": rec.get("summary", ""), "details": rec.get("details", ""), "published": rec.get("published"), "modified": rec.get("modified"),
            "aliases": rec.get("aliases", []), "cwe": (rec.get("database_specific") or {}).get("cwe_ids", []),
            "references": [r_["url"] for r_ in rec.get("references", []) if r_.get("url")][:12]}


@lru_cache(maxsize=2048)
def osv_facts(ids: tuple) -> tuple[str, tuple]:
    """(CVSS v3 vector, CWE ids) for a finding, taken from whichever of its advisory ids OSV knows. Used by the consequence text."""
    vector, cwes = "", []
    for i in ids:
        try:
            r = httpx.get(OSV + i, timeout=15)
        except httpx.HTTPError:
            continue
        if r.status_code != 200:
            continue
        rec = r.json()
        vector = vector or next((s["score"] for s in rec.get("severity", []) if s.get("type") == "CVSS_V3"), "")
        cwes += [x for x in (rec.get("database_specific") or {}).get("cwe_ids", []) if x not in cwes]
        if vector and cwes:
            break
    return vector, tuple(cwes)
