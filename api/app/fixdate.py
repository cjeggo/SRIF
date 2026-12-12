"""When did the vendor release the fix? Starts the remediation clock (deadline.py). Read-only lookups, cached on the finding.

Maven dependencies: the publish date of the fixed version on Maven Central.
Debian container packages: the Debian security advisory (DSA) date from OSV, matched on CVE and source package.
Anything else: recorded as "unknown" and shown as such; never guessed.
"""
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from email.utils import parsedate_to_datetime

import httpx

from . import deadline
from .db import SessionLocal
from .models import Finding

CENTRAL = "https://repo1.maven.org/maven2"
OSV = "https://api.osv.dev/v1"
STATE = {"running": False, "done": 0, "total": 0}
_lock = threading.Lock()


def _maven(c: httpx.Client, component: str, version: str) -> tuple[date | None, str]:
    """Publish date of the fixed version's POM on Maven Central (its Last-Modified header). The search API blocks bulk use, the repository does not."""
    g, _, a = component.partition(":")
    for v in (version, f"{version}.RELEASE") if g.startswith("org.springframework") else (version,):  # older Spring artifacts carry a .RELEASE suffix OSV omits
        r = c.head(f"{CENTRAL}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.pom", follow_redirects=True)
        if r.headers.get("retry-after") or r.status_code in (403, 429):  # Central is throttling us (it answers 404 with Retry-After): not "no such version", try again later
            raise RuntimeError("Maven Central is rate limiting this address")
        if r.status_code == 404:
            continue
        r.raise_for_status()
        lm = r.headers.get("last-modified")
        return (parsedate_to_datetime(lm).date(), "Maven Central publish date") if lm else (None, "unknown")
    return None, "unknown"  # e.g. the fix is in a renamed artifact (bcprov-jdk15on to jdk18on): no date to count from


def _debian(c: httpx.Client, cve: str, fixed: str) -> tuple[date | None, str]:
    rel = re.search(r"\+deb(\d+)u", fixed)
    if not (cve and rel):
        return None, "unknown"
    base = c.get(f"{OSV}/vulns/DEBIAN-{cve}")
    if base.status_code != 200:
        return None, "unknown"
    pkgs = {(a["package"]["name"], a["package"]["ecosystem"]) for a in base.json().get("affected", []) if a.get("package")}
    for name, eco in pkgs:
        if eco != f"Debian:{rel.group(1)}":
            continue
        for v in c.post(f"{OSV}/query", json={"package": {"name": name, "ecosystem": eco}}).json().get("vulns", []):
            if v["id"].startswith(("DSA-", "DLA-")) and cve in (v.get("aliases", []) + v.get("upstream", [])):
                return datetime.fromisoformat(v["published"].replace("Z", "+00:00")).date(), f"Debian security advisory {v['id']}"
    return None, "unknown"  # Debian often fixes minor issues in a point release with no advisory: no date to count from


def lookup(c: httpx.Client, f: Finding, fv: str) -> tuple[date | None, str]:
    try:
        if f.kind == "dependency" and f.ecosystem == "Maven" and ":" in f.component:
            return _maven(c, f.component, fv)
        if f.kind == "container":
            return _debian(c, f.cve_id or "", fv)
    except Exception:  # network trouble: leave it unchecked so the next run retries
        return None, ""
    return None, "unknown"


def run():
    """Looks up every open dependency or container finding that has a fix version and has not been looked up yet."""
    with SessionLocal() as db:
        todo = [f for f in db.query(Finding).filter(Finding.state == "open", Finding.kind.in_(deadline.VENDOR_KINDS), Finding.fix_basis == "")
                if deadline.fix_version(f)]
        keys: dict[tuple, list[Finding]] = {}
        for f in todo:
            keys.setdefault((f.kind, f.ecosystem, f.component, f.cve_id, deadline.fix_version(f)), []).append(f)
        STATE.update(running=True, done=0, total=len(keys))
        with httpx.Client(timeout=15, headers={"User-Agent": "srif-fix-dates"}) as c, ThreadPoolExecutor(6) as pool:
            results = pool.map(lambda kv: (kv[1], lookup(c, kv[1][0], kv[0][4])), keys.items())
            for fs, (when, basis) in results:
                for f in fs:
                    f.fix_released, f.fix_basis = when, basis
                STATE["done"] += 1
        db.commit()
    STATE["running"] = False


def start():
    """Background run; a second call while one is running does nothing."""
    with _lock:
        if STATE["running"]:
            return False
        STATE["running"] = True
    threading.Thread(target=lambda: (_safe()), daemon=True).start()
    return True


def _safe():
    try:
        run()
    finally:
        STATE["running"] = False
