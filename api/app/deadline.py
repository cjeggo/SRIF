"""Remediation deadlines (PCI DSS 6.3.3 reading from PCI SSC FAQ 1597, Product Decisions 19).

The clock starts when the vendor RELEASES the fix, not when SRIF or a scan first saw the finding. Only vendor patches
(dependency and container findings) have a clock; code, secret and misconfiguration findings do not. Pure functions: no database here.
"""
import re
from datetime import date, timedelta

from . import config

VENDOR_KINDS = ("dependency", "container")
STAGES = ("overdue", "due_7", "due_14", "later", "date_unknown", "pending_vendor", "no_fix", "mitigated")  # the Dashboard buckets, worst first


def _common(a: str, b: str) -> int:
    n = 0
    for x, y in zip(re.split(r"[.-]", a), re.split(r"[.-]", b)):
        if x != y:
            break
        n += 1
    return n


def fix_version(f) -> str:
    """The fixed version: the stored one, else parsed from the scanner's advice. GitLab only carries text such as
    "Upgrade to versions 5.2.20.RELEASE, 5.3.18 or above"; with several, take the one on the installed version's own branch."""
    if f.fixed_version:
        return f.fixed_version
    m = re.search(r"[Uu]pgrade to (?:versions? )?(\d[\w.+~-]*(?:, \d[\w.+~-]*)*)", ((f.detail or {}).get("fix") or ""))
    if not m:
        return ""  # includes "Unfortunately, there is no solution available yet.": a real "no fix yet"
    return max(m.group(1).split(", "), key=lambda v: _common(v, f.version or ""))


def days_for(pci: bool, tier: str) -> int:
    key = f"policy.{'pci' if pci else 'other'}_{tier}_days"
    try:
        return int(config.get(key))
    except ValueError:
        return int(config.REGISTRY[key]["default"])


def clock(f, severity: str, pci: bool, mitigated: bool, today: date) -> dict:
    """severity = the finding's bucket (critical | high | medium | low | unrated). Returns the state and, where a clock runs, the due date."""
    out = {"state": "none", "tier": None, "days": None, "released": None, "due": None, "days_left": None, "basis": "", "pci": pci}
    if f.state != "open":
        return out
    if f.kind in VENDOR_KINDS and f.rem_state == "pending_vendor" and (f.rem_by or not fix_version(f)):
        out["state"] = "mitigated" if mitigated else "pending_vendor"  # fixed upstream but not in anything we can install: no clock until the vendor releases it
        return out
    tier = severity if severity in ("critical", "high") else None
    out["tier"] = tier
    if tier is None:
        out["state"] = "tra"  # everything else: a documented targeted risk analysis and company timeframes
        return out
    if f.kind not in VENDOR_KINDS:
        out["state"] = "not_vendor_fix"  # no vendor patch, so 6.3.3 has no release date to count from
        return out
    out["days"] = days_for(pci, tier)
    if not (f.rem_state == "fix_available" if f.rem_by else fix_version(f)):  # a person's override decides whether a fix exists
        out["state"] = "mitigated" if mitigated else "no_fix"
        return out
    rel = f.fix_released
    if rel:
        out.update(released=rel, due=rel + timedelta(days=out["days"]), basis=f.fix_basis)
        out["days_left"] = (out["due"] - today).days
    left = out["days_left"]
    out["state"] = ("mitigated" if mitigated else "date_unknown" if left is None else "overdue" if left < 0
                    else "due_7" if left <= 7 else "due_14" if left <= 14 else "later")
    return out
