"""SRIF risk methodology v1 - deterministic and fully explained. CVSS is an input, not the rating (FR-RISK-06).

inherent = technical level (+1 known exploited) (+1 internet exposed) (+/-1 business context), clamped Low..Critical
technical level = the highest of the open findings' levels, where a finding shown exploitable by a sandbox or live test (ladder.risk_state) counts one level higher
                  itself (a proven Medium is a High; a proven finding never lifts an unrelated finding)
residual = inherent minus 1 if at least one control is *validated* and applies to the risk's finding types (asserted controls never count, FR-CTRL-03),
           minus 1 more if the worst finding itself was tested and the attack did not succeed in an equivalent build or live (never from a code read)
confidence = starts at 3, loses a point per missing/stale input; Low confidence routes the risk to review (FR-RISK-10)
"""
from datetime import date

VERSION = "v1.1"  # v1.1 (2026-12-17): a finding shown exploitable is raised by one level itself, and the risk takes the highest effective level (v1 added one level to the whole risk)
LEVELS = ["Informational", "Low", "Medium", "High", "Critical"]
LABEL_LEVEL = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
STALE_DAYS = 30
CONTROL_VALID_DAYS = 365


def _tech_level(f: dict) -> tuple[int, str]:
    s = f.get("cvss_score")
    if s is not None:
        return (4 if s >= 9 else 3 if s >= 7 else 2 if s >= 4 else 1 if s > 0 else 0), f"CVSS {s}"
    label = (f.get("severity_label") or "").upper()
    if label in LABEL_LEVEL:
        return LABEL_LEVEL[label], f"advisory severity {label.title()}"
    return 2, "no severity data, assumed Medium"


def control_state(c: dict, today: date, kinds: set | None = None) -> tuple[bool, str]:
    """Is this control credited? Needs validated status, owner, evidence and a recent validation.
    kinds = finding kinds on the risk; a control limited to one kind only counts when the risk has that kind."""
    at = c.get("applies_to") or ""
    if kinds is not None and at and at not in kinds:
        return False, f"applies to {at} findings only"
    if c.get("status") != "validated":
        return False, "asserted only"
    if not (c.get("owner") and c.get("evidence")):
        return False, "validated without owner/evidence"
    lv = c.get("last_validated")
    if not lv or (today - lv).days > CONTROL_VALID_DAYS:
        return False, f"validation older than {CONTROL_VALID_DAYS} days"
    return True, "validated, in date"


def assess(app: dict, findings: list[dict], controls: list[dict], today: date) -> dict:
    steps = []
    open_f = [f for f in findings if f["state"] == "open"]
    if not open_f:
        steps.append({"step": "Technical", "effect": 0, "detail": "No open linked findings"})
        return {"inherent": "Informational", "residual": "Informational", "confidence": "High", "review_required": False, "steps": steps}

    levels = [(lv, 1 if f.get("proof") == "exploitable" and lv < 4 else 0, why, f) for (lv, why), f in ((_tech_level(f), f) for f in open_f)]
    raw, lift, why, worst = max(levels, key=lambda x: (x[0] + x[1], x[1]))  # highest effective level; between equals, the proven one
    base = raw + lift
    steps.append({"step": "Technical severity", "effect": raw, "detail": f"Worst open finding: {worst['source_id']} on {worst['component']} ({why}) = {LEVELS[raw]}"})
    if lift:
        steps.append({"step": "Exploit evidence", "effect": +1, "detail": f"{worst['source_id']} was shown exploitable (sandbox or live test), so it counts as {LEVELS[base]}, not {LEVELS[raw]}"})
    total = base

    kev = [f["source_id"] for f in open_f if f.get("kev")]
    if kev:
        total += 1
        steps.append({"step": "Threat context", "effect": +1, "detail": f"Known exploited (CISA KEV): {', '.join(sorted(set(kev)))}"})
    if app["exposure"] == "internet":
        total += 1
        steps.append({"step": "Exposure", "effect": +1, "detail": "Application is internet facing"})
    else:
        steps.append({"step": "Exposure", "effect": 0, "detail": f"Exposure is '{app['exposure']}'"})

    up = app["criticality"] == "critical" or app["data_sensitivity"] == "high"
    down = app["criticality"] == "low" and app["data_sensitivity"] == "low"
    adj = 1 if up else -1 if down else 0
    total += adj
    steps.append({"step": "Business context", "effect": adj, "detail": f"Criticality {app['criticality']}, data sensitivity {app['data_sensitivity']}"})

    inherent = min(max(total, 1), 4)
    credited, ignored = [], []
    for c in controls:
        ok, reason = control_state(c, today, {f.get("kind", "dependency") for f in open_f})
        (credited.append(c["type"]) if ok else ignored.append(f"{c['type']} ({reason})"))
    residual = max(inherent - (1 if credited else 0), 1)
    steps.append({"step": "Controls", "effect": residual - inherent,
                  "detail": ("Credited: " + ", ".join(credited) if credited
                             else "No validated controls credited")
                  + (". Not credited: " + "; ".join(ignored) if ignored else "")})
    if worst.get("proof") == "safe":  # only the finding that set the base severity can lower the residual; a safe one elsewhere changes nothing
        steps.append({"step": "Exploit evidence", "effect": -1 if residual > 1 else 0, "detail": f"The worst finding ({worst['source_id']}) was tested and the attack did not succeed (equivalent build or live system). "
                                                                                               "Not a statement of safety; the finding stays open."})
        residual = max(residual - 1, 1)

    conf, notes = 3, []
    if app["exposure"] == "unknown":
        conf -= 1; notes.append("exposure unknown")
    if app["data_sensitivity"] == "unknown":
        conf -= 1; notes.append("data sensitivity unknown")
    if any((today - f["observed_at"].date()).days > STALE_DAYS for f in open_f):
        conf -= 1; notes.append(f"inventory evidence older than {STALE_DAYS} days")
    if any(f.get("cvss_score") is None and f.get("kind", "dependency") == "dependency" for f in open_f):  # code/secret findings are rated by tool severity, not CVSS
        conf -= 1; notes.append("some findings lack a CVSS score")
    confidence = "High" if conf >= 3 else "Moderate" if conf == 2 else "Low"
    steps.append({"step": "Confidence", "effect": 0, "detail": confidence + (f" ({'; '.join(notes)})" if notes else "")})
    return {"inherent": LEVELS[inherent], "residual": LEVELS[residual], "confidence": confidence,
            "review_required": confidence == "Low", "steps": steps}
