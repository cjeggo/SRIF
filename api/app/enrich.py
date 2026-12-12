"""Rate the findings GitLab left unrated (container and some dependency findings arrive with severity UNKNOWN).

Looked up by CVE id: OSV first, then the NVD for the many OS-package CVEs OSV does not carry. A CVSS v3 vector gives
the score; otherwise a severity label is kept. Nothing is guessed: a CVE nobody rates stays unrated.
The NVD allows 5 requests per 30 seconds without an API key, so the run is slow but only ever has the new CVEs to do.
"""
import threading
import time

import httpx

from .cvss import cvss3_score
from .db import SessionLocal
from .findings import _record
from .models import Finding

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
STATE = {"running": False, "done": 0, "total": 0}
_lock = threading.Lock()
_tried: dict[str, float] = {}  # CVE -> when it was last looked up without an answer; not asked again for a day
RETRY_AFTER = 24 * 3600
NVD_GAP = 6.5  # seconds between NVD calls


def from_osv(rec: dict | None) -> tuple[str, str]:
    """(CVSS v3 vector, severity label) from an OSV record."""
    if not rec:
        return "", ""
    vector = next((s["score"] for s in rec.get("severity", []) if s.get("type") == "CVSS_V3"), "")
    return vector, (rec.get("database_specific") or {}).get("severity", "")


def from_nvd(body: dict) -> tuple[str, str]:
    """(CVSS v3 vector, severity label) from an NVD 2.0 response. v3.1 beats v3.0; with neither, a v4 or v2 severity is the label."""
    vulns = body.get("vulnerabilities") or []
    metrics = vulns[0]["cve"].get("metrics", {}) if vulns else {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            return metrics[key][0]["cvssData"]["vectorString"], ""
    for key in ("cvssMetricV40", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            return "", m.get("baseSeverity") or m["cvssData"].get("baseSeverity", "")
    return "", ""


def rate(cve: str, c: httpx.Client) -> tuple[str, str]:
    vector, label = from_osv(_record(cve))
    if vector or label:
        return vector, label
    time.sleep(NVD_GAP)
    r = c.get(NVD, params={"cveId": cve})
    r.raise_for_status()
    return from_nvd(r.json())


def apply(f: Finding, vector: str, label: str) -> bool:
    score = cvss3_score(vector) if vector else None
    if score is not None:
        f.cvss_vector, f.cvss_score = vector, score
    elif label:
        f.severity_label = label.upper()
    else:
        return False
    return True


def run():
    with SessionLocal() as db:
        todo: dict[str, list[Finding]] = {}
        for f in db.query(Finding).filter(Finding.state == "open", Finding.kind.in_(("dependency", "container")), Finding.cve_id.isnot(None),
                                          Finding.cvss_score.is_(None), Finding.cvss_vector == "", Finding.severity_label == ""):
            if time.time() - _tried.get(f.cve_id, 0) > RETRY_AFTER:
                todo.setdefault(f.cve_id, []).append(f)
        STATE.update(done=0, total=len(todo))
        with httpx.Client(timeout=20, headers={"User-Agent": "srif-enrich"}) as c:
            for cve, fs in todo.items():
                try:
                    vector, label = rate(cve, c)
                except Exception:  # network trouble or an NVD rate limit: leave it for the next run
                    STATE["done"] += 1
                    continue
                if not any([apply(f, vector, label) for f in fs]):
                    _tried[cve] = time.time()
                STATE["done"] += 1
                db.commit()  # a partial run keeps what it has rated


def start() -> bool:
    """Background run; a second call while one is running does nothing."""
    with _lock:
        if STATE["running"]:
            return False
        STATE["running"] = True
    threading.Thread(target=_safe, daemon=True).start()
    return True


def _safe():
    try:
        run()
    finally:
        STATE["running"] = False
