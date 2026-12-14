"""When did the vendor release the fix? Starts the remediation clock (deadline.py). Read-only lookups, cached on the finding.

Maven dependencies: the publish date of the fixed version on Maven Central.
Debian container packages: the Debian security advisory (DSA) date from OSV, matched on CVE and source package.
Anything else: recorded as "unknown" and shown as such; never guessed.
"""
import re
import threading
from urllib.parse import quote
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from email.utils import parsedate_to_datetime

import httpx

from . import deadline, remai
from .db import SessionLocal
from .models import Finding

CENTRAL = "https://repo1.maven.org/maven2"
OSV = "https://api.osv.dev/v1"
DEPSDEV = "https://api.deps.dev/v3/systems"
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


def _depsdev(c: httpx.Client, system: str, name: str, version: str) -> tuple[date | None, str]:
    """Publish date of an npm or PyPI release from deps.dev (small answer; the registries' own documents are huge)."""
    r = c.get(f"{DEPSDEV}/{system}/packages/{quote(name, safe='')}/versions/{quote(version, safe='')}")
    if r.status_code == 404:
        return None, "unknown"
    r.raise_for_status()
    at = r.json().get("publishedAt")
    return (datetime.fromisoformat(at.replace("Z", "+00:00")).date(), "deps.dev publish date") if at else (None, "unknown")


def _upstream_fixed(c: httpx.Client, cve: str) -> bool:
    """Has the component's own maintainer fixed it (a fixing commit or release in the OSV record)? OSV answers 404 for CVEs it has no data on."""
    r = c.get(f"{OSV}/vulns/{cve}")
    if r.status_code == 404:
        return False
    r.raise_for_status()
    return any("fixed" in e for a in r.json().get("affected", []) for rg in a.get("ranges", []) for e in rg["events"])


def _channel(f: Finding) -> str:
    """Where the consumer gets the fix from. Libraries: the registry. Container packages: the distribution that built the image."""
    if f.kind == "dependency":
        return f.ecosystem.lower()
    if m := re.search(r"deb(\d+)", f.version):
        return f"debian:{m.group(1)}"
    return "ubuntu" if "ubuntu" in f.version else "alpine" if re.search(r"-r\d+$", f.version) else ""


def investigate(c: httpx.Client, f: Finding, fv: str, known: tuple[date | None, str]) -> dict:
    """The remediation conclusion for one finding. The clock starts only when the fix is in the channel we install from:
    fix_available = it is there (date may still be unknown); pending_vendor = the maintainer fixed it but our channel has not
    picked it up; no_fix = no fix found anywhere. `known` is a date found earlier (kept, so Maven Central is not asked twice)."""
    ch = _channel(f)
    out = {"state": "no_fix", "channel": ch, "released": None, "basis": "", "evidence": []}
    if fv:
        when, basis = known if known[0] else (
            _maven(c, f.component, fv) if f.ecosystem == "Maven" and ":" in f.component
            else _depsdev(c, f.ecosystem.lower(), f.component, fv) if f.ecosystem in ("npm", "PyPI")
            else _debian(c, f.cve_id or "", fv) if ch.startswith("debian") else (None, "unknown"))
        out.update(state="fix_available", released=when, basis=basis)
        if f.cve_id and ch.startswith("debian"):
            out["evidence"].append(f"https://security-tracker.debian.org/tracker/{f.cve_id}")
    elif f.kind == "container" and f.cve_id and _upstream_fixed(c, f.cve_id):
        out.update(state="pending_vendor", basis="fixed upstream, not yet in the distribution")
        out["evidence"].append(f"https://osv.dev/vulnerability/{f.cve_id}")
    return out


def lookup(c: httpx.Client, f: Finding, fv: str) -> dict | None:
    try:
        return investigate(c, f, fv, (f.fix_released, f.fix_basis))
    except Exception:  # network trouble: leave it unchecked so the next run retries
        return None


def run():
    """Investigates every open dependency or container finding that has not been investigated yet (one lookup per component version)."""
    with SessionLocal() as db:
        todo = [f for f in db.query(Finding).filter(Finding.state == "open", Finding.kind.in_(deadline.VENDOR_KINDS), Finding.rem_state == "")]
        keys: dict[tuple, list[Finding]] = {}
        for f in todo:
            keys.setdefault((f.kind, f.ecosystem, f.component, f.version, f.cve_id, deadline.fix_version(f)), []).append(f)
        STATE.update(running=True, done=0, total=len(keys))
        with httpx.Client(timeout=15, headers={"User-Agent": "srif-fix-dates"}) as c, ThreadPoolExecutor(6) as pool:
            for fs, res in pool.map(lambda kv: (kv[1], lookup(c, kv[1][0], kv[0][5])), keys.items()):
                for f in fs if res else []:
                    f.rem_state, f.rem_channel, f.rem_evidence = res["state"], res["channel"], res["evidence"]
                    if res["basis"] and not f.fix_released:
                        f.fix_released, f.fix_basis = res["released"], res["basis"]
                STATE["done"] += 1
        db.commit()
    remai.run()  # then a model reads advisories for what the rules could not date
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
