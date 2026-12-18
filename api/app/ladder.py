"""Evidence ladder (vault note "SRIF - DSARI Evidence Ladder Design"): per finding, what each rung has said and which result carries the most evidence.

Rungs: 0 claimed (a scanner), 1 read (AI code review / AI code scan), 2 sandbox (Test exploitability / Full application test), 3 External DAST (a pentest of the deployed system).
The headline is the verdict with the MOST EVIDENCE, not the highest rung; a finding is never removed. Strength is derived, never typed:
strong > moderate > weak > none. Pure functions, no database: routes_risk gathers the runs.
"""
POSITIVE = {"confirmed_exploitable": "confirmed", "likely_exploitable": "possible", "potentially_exploitable": "possible"}
NEGATIVE = ("demonstrated_prevented", "not_currently_exploitable")
RANK = {"none": 0, "weak": 1, "moderate": 2, "strong": 3}
NAMES = {1: "SAST", 2: "Sandbox", 3: "External DAST"}

# What a result entitles the business to say (and, in the last column, not to).
WORDING = {
    (1, "not_confirmed"): "The AI review found no attack path in the source. Reading code cannot rule it out.",
    (2, "not_confirmed", "weak"): "Not shown exploitable in a stand-in or low-confidence build. It is not shown to be safe.",
    (2, "not_confirmed", "moderate"): "Not exploitable in an equivalent build. Only a live test can say anything about the real system.",
    (3, "not_confirmed"): "A capable attacker with this budget could not do it against the deployed system. Not the same as safe.",
}


def verdict(outcome: str) -> str:
    return POSITIVE.get(outcome) or ("not_confirmed" if outcome in NEGATIVE else "unable")


def strength(rung: int, v: str, confidence: str, standins: int, proof: bool = False) -> str:
    """Rung sets the ceiling; stand-ins and low confidence lower it. A positive with stored proof is strong at any rung."""
    if v == "unable":
        return "none"
    if v == "confirmed" and (proof or rung >= 2):
        return "strong" if confidence != "low" or proof else "moderate"
    if v in ("confirmed", "possible"):
        return "weak" if confidence == "low" else "moderate"
    if rung == 1 and proof:  # a read that quotes the code showing the attack path is blocked (a guard, dead code): checked against the source, not an opinion
        return "moderate" if confidence == "high" else "weak"
    if rung == 3:
        return "strong" if confidence == "high" else "moderate"
    if rung == 2:
        return "moderate" if confidence == "high" and not standins else "weak"
    return "weak"


def result(rung: int, run_id: int | None, source: str, outcome: str, confidence: str, standins: int = 0, proof: bool = False, text: str = "") -> dict:
    v = verdict(outcome)
    s = strength(rung, v, confidence, standins, proof)
    return {"rung": rung, "name": NAMES[rung], "run": run_id, "source": source, "outcome": outcome, "verdict": v, "confidence": confidence, "standins": standins, "strength": s,
            "text": text or WORDING.get((rung, v, s)) or WORDING.get((rung, v)) or ""}


def risk_state(headline: dict | None) -> str | None:
    """What the risk methodology may use from a finding's headline (design: SRIF - DSARI Results in Findings and Risk, made rung-aware). Deliberately narrow:
    exploitable = a positive with stored proof, a sandbox/live confirmation, or a read that quotes the code path (strong); safe = a prevented attack shown in an equivalent build with no stand-ins,
    a strong negative from the live rung, or a read that quotes the code showing it blocked (user decision 2026-12-18). A read that quotes nothing and a weak negative never move a rating; an unfinished or inconclusive run has no headline."""
    if not headline:
        return None
    if headline["verdict"] == "confirmed" and headline["strength"] == "strong":
        return "exploitable"
    if headline["verdict"] == "not_confirmed" and ((headline["rung"] == 3 and headline["strength"] == "strong") or
                                                  (headline["rung"] in (1, 2) and headline["outcome"] == "demonstrated_prevented" and headline["strength"] in ("moderate", "strong"))):
        return "safe"
    return None


def build(source: str, runs: list[dict]) -> dict:
    """source: the finding's own source tag. runs: this finding's completed code-review and exploit runs, oldest first, each
    {"id", "kind", "outcome", "confidence", "standins"}. Returns {"rungs": [...], "headline": result|None, "next": rung offered, "sufficient": bool}."""
    got: dict[int, dict] = {}
    if source == "strix-sast":  # an AI reading of the code reported it: a positive on the read rung
        got[1] = result(1, None, source, "likely_exploitable", "medium", text="Strix reported this from reading the source.")
    if source == "strix-app":  # Strix attacked the running sandbox and kept the proof
        got[2] = result(2, None, source, "confirmed_exploitable", "high", proof=True, text="Strix exploited it in the sandbox and kept the proof (see Detail).")
    if source == "strix-dast":  # an External DAST run exploited it on the real system and kept the proof
        got[3] = result(3, None, source, "confirmed_exploitable", "high", proof=True, text="External DAST exploited it on the deployed system and kept the proof (see Detail).")
    for r in runs:  # a later run replaces an earlier one on the same rung
        rung = 1 if r["kind"] == "code-review" else 3 if r["kind"] == "pentest" else 2
        got[rung] = result(rung, r["id"], r["kind"], r["outcome"], r["confidence"], r.get("standins", 0), proof=bool(r.get("quoted")) and rung == 1, text="The AI review quoted the code path from the source." if r.get("quoted") and rung == 1 else "")
    rungs = [got[k] for k in sorted(got)]
    head = max(rungs, key=lambda r: (RANK[r["strength"]], r["rung"]), default=None)
    if head and head["strength"] == "none":
        head = None  # runs that could not conclude carry no evidence either way
    done = bool(head) and head["verdict"] == "not_confirmed" and head["rung"] >= 2 and head["strength"] in ("moderate", "strong")
    return {"rungs": rungs, "headline": head, "sufficient": done, "next": min(3, head["rung"] + 1) if head else 2 if 2 not in got else 3}


def demo():
    assert verdict("confirmed_exploitable") == "confirmed" and verdict("not_currently_exploitable") == "not_confirmed" and verdict("insufficient_evidence") == "unable"
    assert strength(2, "not_confirmed", "medium", 1) == "weak" and strength(2, "not_confirmed", "high", 0) == "moderate"
    assert strength(1, "confirmed", "high", 0, proof=True) == "strong" and strength(2, "confirmed", "high", 2) == "strong"
    L = build("osv", [{"id": 1, "kind": "code-review", "outcome": "not_currently_exploitable", "confidence": "medium"},
                      {"id": 2, "kind": "exploit", "outcome": "not_currently_exploitable", "confidence": "high", "standins": 0}])
    assert L["headline"]["rung"] == 2 and L["sufficient"] and L["next"] == 3  # sandbox negative with no stand-ins beats the read negative
    L = build("osv", [{"id": 3, "kind": "exploit", "outcome": "not_currently_exploitable", "confidence": "medium", "standins": 2}])
    assert not L["sufficient"] and L["headline"]["strength"] == "weak"  # stand-ins: offer the next rung
    assert build("strix-app", [])["headline"]["strength"] == "strong"
    assert build("osv", [{"id": 4, "kind": "exploit", "outcome": "insufficient_evidence", "confidence": "low"}])["headline"] is None
    pv = build("osv", [{"id": 5, "kind": "exploit", "outcome": "demonstrated_prevented", "confidence": "high", "standins": 0}])["headline"]
    assert risk_state(pv) == "safe" and risk_state(build("strix-app", [])["headline"]) == "exploitable"
    assert risk_state(build("osv", [{"id": 6, "kind": "exploit", "outcome": "not_currently_exploitable", "confidence": "high", "standins": 0}])["headline"]) is None  # Strix found nothing: not proof
    assert risk_state(build("osv", [{"id": 7, "kind": "code-review", "outcome": "demonstrated_prevented", "confidence": "high"}])["headline"]) is None  # a read that quotes nothing never lowers a rating
    assert risk_state(build("osv", [{"id": 7, "kind": "code-review", "outcome": "demonstrated_prevented", "confidence": "high", "quoted": True}])["headline"]) == "safe"
    assert risk_state(build("osv", [{"id": 8, "kind": "code-review", "outcome": "confirmed_exploitable", "confidence": "medium", "quoted": True}])["headline"]) == "exploitable"
    assert risk_state(build("osv", [{"id": 8, "kind": "code-review", "outcome": "confirmed_exploitable", "confidence": "medium"}])["headline"]) is None
    assert risk_state(build("strix-sast", [])["headline"]) is None  # an AI reading's positive is an opinion
    return "ok"


if __name__ == "__main__":
    print(demo())
