"""External DAST results back into SRIF (design: vault note "SRIF - DSARI External Exploitability Design", Decision 41).

A pentest returns free text. This turns it into (a) a found / not found verdict on specific existing findings (rung 3 of the evidence ladder) and
(b) product findings for what matched nothing, each possibly linked to an application. The model reconciles; CODE decides what may stand:
a verdict needs a quote that really is in the stored evidence, a negative needs the run's own statement that it tried, a link needs a tie the
application really owns. Pure functions here; the worker and routes do the database.
"""
import hashlib
import json
import re

MAX_CLAIMS = 20
MAX_DEP_CLAIMS = 5  # a black-box attack rarely reaches a library flaw: the rest of the 20 go to code findings
STATES = {"EXPLOITED": "exploited", "ATTEMPTED-NOT-EXPLOITED": "attempted", "NOT-ATTEMPTED": "not_attempted"}
# Strix's own report answers each claim in prose ("**Claim 1 — title.** Not exploitable here. ..."), usually instead of the CLAIM line asked for: read that too (run 130).
CLAIM_PROSE = re.compile(r"^\W*\*\*Claim\s+(\d+)\b[^*\n]*\*\*\s*(.+)$", re.M | re.I)
CLAIM_LINE = re.compile(r"^\W*CLAIM\s+(\d+)\s*:\s*(EXPLOITED|ATTEMPTED-NOT-EXPLOITED|NOT-ATTEMPTED)\s*[-:–—]*\s*(.*)$", re.M | re.I)


def pick_claims(findings: list[dict]) -> list[dict]:
    """Which open findings a pentest should be asked to try: ones an outsider could plausibly reach (code findings, and dependencies that are known
    exploited or serious), worst first, capped. findings: dicts with id, kind, title, component, location, source_id, cvss_score, kev."""
    def reachable(f):
        sc = f.get("cvss_score")  # a finding with no score is judged by its label, as evidence.wanted does, or the two disagree and a whole batch fails
        return f["kind"] == "code" or f.get("kev") or (sc >= 7 if sc is not None else str(f.get("severity_label") or "").lower() in ("critical", "high"))
    lib = lambda f: f["kind"] != "code" and not f.get("kev")  # a plain dependency flaw: last, and only a few
    ranked, picked, deps = sorted((f for f in findings if reachable(f)), key=lambda f: (lib(f), not f.get("kev"), -(f.get("cvss_score") or 0), f["id"])), [], 0
    for f in ranked:
        if lib(f):
            if deps >= MAX_DEP_CLAIMS:
                continue
            deps += 1
        picked.append(f)
    return [{"n": i + 1, "finding_id": f["id"], "title": f["title"] or f["source_id"], "component": f["component"], "location": f.get("location", ""), "ref": f["source_id"]}
            for i, f in enumerate(picked[:MAX_CLAIMS])]


def claims_text(claims: list[dict]) -> str:
    """Added to the brief. Strix is asked to say what it tried for every claim, because that statement is the only thing that can make a negative evidence."""
    if not claims:
        return ""
    lines = "\n".join(f"{c['n']}. {c['title']} ({c['ref']}; {c['component']}{' ' + c['location'] if c['location'] else ''})" for c in claims)
    return ("After you have mapped and attacked the system blind, ALSO try these specific suspected weaknesses that scanners reported for it. They may not apply to this system.\n"
            f"{lines}\n"
            "THIS IS REQUIRED: your work on these is judged ONLY by the lines below, and a report without them counts as nothing tried. Keep a running list as you go and put the COMPLETE list at the very end of your final report, even if you are short of time (write NOT-ATTEMPTED for any you did not reach). One line per claim, in this form:\n"
            "CLAIM <n>: EXPLOITED | ATTEMPTED-NOT-EXPLOITED | NOT-ATTEMPTED - <what you did, which requests, what came back>\n"
            "Use ATTEMPTED-NOT-EXPLOITED only if you really tried it against this system; say what you tried. If you did not try it, say NOT-ATTEMPTED.")


def parse_claim_lines(texts: list[str]) -> dict[int, dict]:
    """claim number -> {state, said}. Last statement wins; read from the run's own report files, never from the model."""
    out = {}
    for t in texts:
        for m in CLAIM_PROSE.finditer(t or ""):
            said = m.group(2).strip()
            state = "not_attempted" if re.match(r"(not (examined|attempted|tested|reached)|did not|untested)", said, re.I) else \
                    "exploited" if re.match(r"(confirmed|exploited|exploitable|vulnerable)\b", said, re.I) else "attempted"  # an answer that says it traced the claim and found nothing is an attempt
            out[int(m.group(1))] = {"state": state, "said": said}
        for m in CLAIM_LINE.finditer(t or ""):
            out[int(m.group(1))] = {"state": STATES[m.group(2).upper()], "said": m.group(3).strip()}
    return out


def item_key(title: str, endpoint: str, prefix: str = "EXTDAST") -> str:  # the id a person reads: EXTDAST for the deployed system, SBDAST for a sandbox
    slug = re.sub(r"[^a-z0-9]+", "", (title + " " + endpoint).lower()).strip()
    return prefix + "-" + hashlib.sha1(slug.encode()).hexdigest()[:10]


def item_text(it: dict) -> str:
    d = it.get("detail") or {}
    return "\n".join(str(x) for x in (it["title"], d.get("endpoint", ""), d.get("description", ""), d.get("proof_of_concept", ""), d.get("impact", "")) if x)


RECONCILE_SYSTEM = (
    "You reconcile the result of a penetration test with a list of suspected weaknesses (claims) and with the applications of the tested product. You are given the test's reported issues, "
    "its own per-claim statements, the claims, and the applications. Reply with JSON only, no prose, shaped exactly:\n"
    '{"claims":[{"n":1,"verdict":"found|not_found|not_tested","item":null,"confidence":"low|medium|high","quote":""}],'
    '"items":[{"index":0,"claim":null,"app":null,"app_confidence":"low|medium|high","tie":""}]}\n'
    "Rules: 'found' only if a reported issue (give its index in 'item') is the same weakness as the claim; 'not_found' only if the test's own statement says it attempted that claim and it failed; "
    "otherwise 'not_tested'. When a claim has no statement of its own but the report text says in prose that the weakness was traced and is not reachable or not exploitable, answer 'not_found' and make 'quote' one whole sentence copied exactly from that report text. 'quote' is an exact short quote copied from the evidence given that supports your verdict. For each reported issue say which claim it matches (or null) and, if it matches none, "
    "which application owns the affected code or system ('app' is one of the application names given, or null if you cannot tell) with a 'tie': an exact string copied from the issue "
    "(a host, path, repository or component) that also appears in that application's identifiers. Never guess: null is better than a doubtful answer.")


def adopt_prose(said: dict, rec: dict, narrative: str) -> dict:
    """A read's report often says in prose, not in the CLAIM lines it was asked for, that it traced a weakness and found it unreachable (run 167: both claims came back 'not examined').
    The model may point at that sentence, but only a quote that really is in the report counts, so what it says still comes from the run's own text, never from the model."""
    low = (narrative or "").lower()
    for r in rec.get("claims", []):
        q = str(r.get("quote") or "").strip() if isinstance(r, dict) else ""
        if isinstance(r, dict) and isinstance(r.get("n"), int) and r["n"] not in said and r.get("verdict") == "not_found" and len(q) >= 40 and q.lower() in low:
            said[r["n"]] = {"state": "attempted", "said": q}
    return said


def reconcile_user(product: str, claims: list[dict], said: dict[int, dict], items: list[dict], apps: list[dict], narrative: str = "") -> str:
    cl = "\n".join(f"{c['n']}. {c['title']} ({c['ref']}; {c['component']} {c['location']}) | test said: {said.get(c['n'], {}).get('state', 'nothing')}: {said.get(c['n'], {}).get('said', '')[:600]}" for c in claims)
    its = "\n".join(f"[{i}] {item_text(it)[:1200]}" for i, it in enumerate(items))
    ap = "\n".join(f"- {a['name']}: identifiers {', '.join(a['ids'])}" for a in apps)
    return (f"Product: {product}\n\nClaims:\n{cl or '(none)'}\n\nReported issues:\n{its or '(none)'}\n\nApplications:\n{ap or '(none)'}\n"
            + (f"\nThe test's report text (for a claim with no statement of its own):\n{narrative[:8000]}\n" if narrative else ""))


def parse_reconcile(text: str) -> dict | None:
    m = re.search(r"\{.*\}", text or "", re.S)
    try:
        d = json.loads(m.group(0)) if m else None
    except ValueError:
        return None
    return d if isinstance(d, dict) and isinstance(d.get("claims", []), list) and isinstance(d.get("items", []), list) else None


def verdicts(claims: list[dict], said: dict[int, dict], items: list[dict], rec: dict) -> dict[int, dict]:
    """finding_id -> {verdict, outcome, confidence, quote, reasoning}. The model's answer is a proposal; every verdict is re-derived against the evidence."""
    evidence = {i: item_text(it).lower() for i, it in enumerate(items)}
    by_n = {c["n"]: c for c in claims}
    out = {}
    for r in rec.get("claims", []):
        c = by_n.get(r.get("n")) if isinstance(r, dict) else None
        if not c:
            continue
        quote, conf = str(r.get("quote") or "").strip(), r.get("confidence") if r.get("confidence") in ("low", "medium", "high") else "low"
        said_n = said.get(c["n"], {})
        idx = r.get("item")
        proved = isinstance(idx, int) and idx in evidence and len(quote) >= 8 and quote.lower() in evidence[idx]
        if r.get("verdict") == "found" and proved:
            v = dict(verdict="found", outcome="confirmed_exploitable", confidence="high" if said_n.get("state") == "exploited" or conf == "high" else "medium", quote=quote)
        elif r.get("verdict") == "found" and isinstance(idx, int) and idx in evidence:
            v = dict(verdict="possible", outcome="likely_exploitable", confidence="low", quote="")  # claimed without a quote that is really in the evidence
        elif r.get("verdict") == "not_found" and said_n.get("state") == "attempted" and len(said_n.get("said", "")) >= 20:
            deep = len(said_n["said"]) >= 60 and conf == "high"
            v = dict(verdict="not_found", outcome="not_currently_exploitable", confidence="high" if deep else "medium", quote=said_n["said"][:300])
        else:
            v = dict(verdict="not_tested", outcome="insufficient_evidence", confidence="low", quote="")
        out[c["finding_id"]] = {**v, "reasoning": f"claim {c['n']}: {r.get('verdict')} (model), kept as {v['verdict']}"}
    for c in claims:
        out.setdefault(c["finding_id"], dict(verdict="not_tested", outcome="insufficient_evidence", confidence="low", quote="", reasoning=f"claim {c['n']}: the reconcile step gave no answer"))
    return out


def unmatched(items: list[dict], claims: list[dict], rec: dict, verd: dict[int, dict]) -> list[int]:
    """Indexes of reported issues that are NOT the proof of a claim found: those become product findings."""
    taken = {r.get("item") for r in rec.get("claims", []) if isinstance(r, dict) and r.get("item") is not None
             and verd.get(next((c["finding_id"] for c in claims if c["n"] == r.get("n")), None), {}).get("verdict") == "found"}
    return [i for i in range(len(items)) if i not in taken]


def link_for(index: int, items: list[dict], apps: list[dict], rec: dict) -> dict | None:
    """The application a product finding may be linked to, or None. Needs the model at high confidence AND a tie that really is in the issue's text AND
    really is one of that application's identifiers: code, not the model, checks the tie."""
    r = next((x for x in rec.get("items", []) if isinstance(x, dict) and x.get("index") == index), None)
    if not r or r.get("app_confidence") != "high" or not r.get("app"):
        return None
    app = next((a for a in apps if a["name"].lower() == str(r["app"]).lower()), None)
    tie = str(r.get("tie") or "").strip().lower()
    if not app or len(tie) < 4 or tie not in item_text(items[index]).lower() or not any(tie == i.lower() or tie in i.lower() or i.lower() in tie for i in app["ids"] if len(i) >= 4):
        return None
    return {"application_id": app["id"], "reason": f"tie '{tie}' appears in the issue and is an identifier of {app['name']}"}
