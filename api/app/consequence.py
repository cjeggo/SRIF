"""Plain-language "this leads to" text for a finding, generated from data SRIF already holds. Nobody writes anything.

Inputs are the CVSS v3 vector, CWE ids, the CISA KEV entry and, failing those, the finding kind. Every phrase comes from a fixed
table, so the text is explainable, testable and never invents a consequence. `basis` says which inputs produced the sentence.
Qualitative only: no money and no probabilities (design 10.4).
"""
VERSION = "1"

ACCESS = {"N": "over the network", "A": "from the same network segment", "L": "only from the machine itself", "P": "only with physical access"}
PRIV = {"N": "with no login", "L": "with an ordinary low-privilege account", "H": "only with administrator-level access"}
INTERACT = {"N": ", and no user has to do anything", "R": ", but it needs a user to take an action first (for example open a link or a file)"}
CIA = {"C": {"H": "read all the data the component can reach", "L": "read some of its data"},
       "I": {"H": "change data or take control of its behaviour", "L": "change some of its data"},
       "A": {"H": "knock the service offline", "L": "degrade the service"}}

# CWE -> what an attacker typically achieves. Only well-understood classes; anything else falls back to the vector.
CWE = {
    "CWE-502": "run their own code on the server by sending specially crafted data",
    "CWE-94": "run their own code inside the application", "CWE-95": "run their own code inside the application",
    "CWE-77": "run their own commands on the server", "CWE-78": "run their own commands on the server",
    "CWE-89": "read or change the database by injecting queries", "CWE-79": "run script in another user's browser and act as them",
    "CWE-22": "read or overwrite files outside the intended folder", "CWE-23": "read or overwrite files outside the intended folder",
    "CWE-611": "read files from the server or reach internal systems through crafted XML",
    "CWE-918": "make the server send requests to internal systems it can reach",
    "CWE-287": "bypass authentication", "CWE-306": "use functions that should need a login", "CWE-862": "use functions they are not authorised for",
    "CWE-863": "use functions they are not authorised for", "CWE-798": "log in with credentials that are built into the code",
    "CWE-259": "log in with a password that is built into the code", "CWE-352": "trick a signed-in user's browser into performing actions",
    "CWE-434": "upload a malicious file, which can lead to running code", "CWE-1321": "alter how the application behaves through crafted input",
    "CWE-400": "exhaust the service's resources and take it offline", "CWE-770": "exhaust the service's resources and take it offline",
    "CWE-835": "keep the service busy indefinitely", "CWE-776": "exhaust the service's memory with a small crafted document",
    "CWE-327": "break or bypass the protection the weak cryptography was meant to give", "CWE-326": "break the encryption by brute force",
    "CWE-200": "read information that should not be exposed", "CWE-532": "find sensitive data in log files",
    "CWE-125": "read memory they should not see", "CWE-787": "overwrite memory, which can lead to running code",
    "CWE-601": "redirect users to a malicious site", "CWE-1333": "make the service slow or unresponsive with crafted input",
}
KIND_TEXT = {
    "secret": "Anyone who can read this repository can use the credential until it is revoked, and it stays in the git history even after the file is changed.",
    "misconfig": "The insecure setting weakens the protection around the application or its container. It does not cause harm on its own but makes another weakness easier to use.",
}


def _vector(v: str) -> dict:
    try:
        return dict(p.split(":") for p in v.split("/")[1:]) if v.startswith(("CVSS:3.0/", "CVSS:3.1/")) else {}
    except ValueError:
        return {}


def consequence(vector: str = "", cwes: list[str] | None = None, kev: dict | None = None, kind: str = "dependency", severity: str = "", reported: str = "") -> dict:
    """-> {text, basis[], grounded}. `grounded` is False when SRIF had nothing to derive a consequence from and says so."""
    m, basis, parts = _vector(vector), [], []
    if m.get("AV") in ACCESS and m.get("PR") in PRIV and m.get("UI") in INTERACT:
        hard = " It is hard to exploit reliably." if m.get("AC") == "H" else ""
        parts.append(f"Can be attacked {ACCESS[m['AV']]}, {PRIV[m['PR']]}{INTERACT[m['UI']]}.{hard}")
        basis.append("CVSS vector")
        gains = [CIA[k][m[k]] for k in "CIA" if m.get(k) in ("H", "L")]
        if all(m.get(k) == "H" for k in "CIA"):
            parts.append("An attacker could fully compromise the affected component: read its data, change it and take it offline.")
        elif gains:
            parts.append("An attacker could " + ", ".join(gains[:-1]) + (" and " if len(gains) > 1 else "") + gains[-1] + ".")
        else:
            parts.append("It does not on its own expose data, change it or affect availability.")
        if m.get("S") == "C":
            parts.append("The damage can extend beyond the vulnerable component into other parts of the system.")
    cwes = [c.split(":")[0].strip().upper() for c in cwes or []]  # scanners write "CWE-94: Improper Control..."
    known = [c for c in cwes if c in CWE]
    if known:
        what = list(dict.fromkeys(CWE[c] for c in known))[:1]
        parts.append(("In practice this lets an attacker " if m else "This lets an attacker ") + " or ".join(what) + ".")
        basis.append(", ".join(known[:2]))
    if kind in KIND_TEXT and not m:
        parts.append(KIND_TEXT[kind])
        basis.append(f"{kind} finding type")
    if kev:
        due = f", with a fix due {kev['due']}" if kev.get("due") else ""
        parts.append(f"It is being exploited in the wild now (CISA KEV{due})" + (" and has been used in ransomware campaigns." if kev.get("ransomware") == "Known" else "."))
        basis.append("CISA KEV")
    grounded = bool(m or known or kind in KIND_TEXT)
    if not grounded:
        said = f" The source says: {reported.strip()[:300]}" if reported.strip() else ""
        parts.insert(0, f"SRIF has no standard consequence for this one{f' (rated {severity.lower()} by its scanner)' if severity else ''}.{said}")
    return {"text": " ".join(parts), "basis": basis, "grounded": grounded, "version": VERSION}


def app_context(name: str, exposure: str, sensitivity: str, criticality: str) -> str:
    """Business context for a risk, as one or two sentences. Unknown values are said to be unknown, never assumed."""
    known = [{"internet": "is internet-facing", "internal": "is internal-only"}.get(exposure),
             f"handles {sensitivity}-sensitivity data" if sensitivity in ("high", "medium", "low") else None,
             f"is rated {criticality} for business criticality" if criticality else None]
    unknown = [x for x, ok in (("whether it is internet-facing", exposure in ("internet", "internal")),
                               ("what data it handles", sensitivity in ("high", "medium", "low"))) if not ok]
    known = [k for k in known if k]
    out = [f"{name} " + (", ".join(known[:-1]) + (" and " if len(known) > 1 else "") + known[-1] + ".") if known else ""]
    if unknown:
        out.append(f"SRIF does not know {' or '.join(unknown)}.")
    return " ".join(o for o in out if o)
