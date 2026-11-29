"""CVSS v3.x base score from a vector string. v4 vectors return None (not computed)."""
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
PR = {False: {"N": 0.85, "L": 0.62, "H": 0.27}, True: {"N": 0.85, "L": 0.68, "H": 0.5}}  # keyed by scope changed


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * AV[m["AV"]] * AC[m["AC"]] * PR[changed][m["PR"]] * UI[m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1.0) * (impact + expl), 10))


# Plain-language reading of a CVSS v3 vector. tone: 2 = the worse-for-defender value, 0 = the better one.
_NAMES = {
    "AV": ("Attack vector", {"N": ("Network (remotely exploitable)", 2), "A": ("Adjacent network", 1), "L": ("Local access needed", 1), "P": ("Physical access needed", 0)}),
    "AC": ("Attack complexity", {"L": ("Low (easy to exploit)", 2), "H": ("High", 0)}),
    "PR": ("Privileges required", {"N": ("None (no login needed)", 2), "L": ("Low (any account)", 1), "H": ("High (admin)", 0)}),
    "UI": ("User interaction", {"N": ("None", 2), "R": ("Required (a user must act)", 0)}),
    "S": ("Scope", {"U": ("Unchanged", 0), "C": ("Changed (can affect other components)", 2)}),
    "C": ("Confidentiality impact", {"H": ("High (data exposure)", 2), "L": ("Low", 1), "N": ("None", 0)}),
    "I": ("Integrity impact", {"H": ("High (data can be changed)", 2), "L": ("Low", 1), "N": ("None", 0)}),
    "A": ("Availability impact", {"H": ("High (service can be taken down)", 2), "L": ("Low", 1), "N": ("None", 0)}),
}


def describe(vector: str) -> list[dict]:
    if not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return []
    try:
        m = dict(p.split(":") for p in vector.split("/")[1:])
        return [{"metric": _NAMES[k][0], "value": _NAMES[k][1][m[k]][0], "tone": _NAMES[k][1][m[k]][1]} for k in _NAMES]
    except (KeyError, ValueError):
        return []
