"""A model reads public advisories to date a fix that the rules could not (Ubuntu, Alpine, Debian point releases).

The model never decides alone: its answer counts only if its quote appears word for word in the page we fetched, the quote contains
the date as written, and that written date parses to the date it claims. Anything else is stored as "not established", never guessed.
"""
import json
import re
from datetime import date, datetime
from html import unescape

import httpx

from . import deadline, gateway
from .db import SessionLocal
from .models import Finding

MAX_PER_RUN = 100  # ponytail: a cap on model calls per run; the next sync continues
NOT_FOUND = "not established (advisory read)"
FORMATS = ("%Y-%m-%d", "%d %B %Y", "%B %d, %Y", "%B %d %Y", "%d %b %Y", "%b %d, %Y", "%a, %d %b %Y")
SYSTEM = ("You extract one fact from public security pages. Answer with JSON only: "
          '{"date_text": "<the date exactly as written on the page>", "date": "YYYY-MM-DD", "quote": "<the sentence or row, copied word for word, that contains that date>"}. '
          'If the pages do not state when the fix was released for this distribution, answer {"date": null}. Never estimate.')
UA = {"User-Agent": "Mozilla/5.0 (srif-remediation)", "Accept": "text/html,application/json"}


def _text(c: httpx.Client, url: str) -> str:
    try:
        r = c.get(url, headers=UA, follow_redirects=True)
    except httpx.HTTPError:  # a slow or unreachable page is "no evidence from this page", not a failed run
        return ""
    if r.status_code != 200:
        return ""
    t = r.text
    if "json" not in r.headers.get("content-type", ""):
        t = re.sub(r"(?s)<(script|style).*?</\1>", " ", t)
        t = unescape(re.sub(r"<[^>]+>", " ", t))
    return re.sub(r"\s+", " ", t)


def pages(c: httpx.Client, f: Finding) -> dict[str, str]:
    """The public pages that can date the fix for this finding's channel: url -> text."""
    ch, cve = f.rem_channel, f.cve_id or ""
    urls = {"debian": [f"https://security-tracker.debian.org/tracker/{cve}"], "ubuntu": [f"https://ubuntu.com/security/{cve}"],
            "alpine": [f"https://security.alpinelinux.org/vuln/{cve}"]}.get(ch.split(":")[0], [])
    if ch == "alpine":  # the distribution's package repository: its commit titles say when each version landed
        origin = re.sub(r"(-libs|-dev|-doc|\d+)$", "", f.component)
        urls += [f"https://gitlab.alpinelinux.org/api/v4/projects/alpine%2Faports/repository/commits?path={d}/{o}/APKBUILD&per_page=100"
                 for o in dict.fromkeys((f.component, origin)) for d in ("main", "community")]
    out = {}
    for u in urls if cve else []:
        t = _text(c, u)
        if t.startswith("[{"):  # commit list: one "date title" line per commit so the date sits next to the quote
            t = " ".join(f"{x['created_at'][:10]} {x['title']} ." for x in json.loads(t))
        if t:
            out[u] = t[:30000]
    return out


def check(ans: dict, text: str, today: date) -> date | None:
    """The code-side check of a model answer. None = reject."""
    try:
        quote, dt, written = ans["quote"], ans["date_text"], ans["date"]
        norm = re.sub(r"\s+", " ", quote).strip()
        if not (norm and norm in text and re.sub(r"\s+", " ", dt) in norm):
            return None
        for fmt in FORMATS:
            try:
                d = datetime.strptime(dt.strip(), fmt).date()
            except ValueError:
                continue
            return d if d.isoformat() == written and date(2000, 1, 1) <= d <= today else None
    except (KeyError, TypeError, AttributeError):
        pass
    return None


def read(db, e, c: httpx.Client, f: Finding, fv: str) -> tuple[date | None, str, list[str]]:
    docs = pages(c, f)
    if not docs:
        return None, NOT_FOUND, []
    body = "\n\n".join(f"PAGE {u}\n{t}" for u, t in docs.items())
    q = (f"Distribution: {f.rem_channel}. Package: {f.component}. Installed version: {f.version}. Fixed version: {fv}. Vulnerability: {f.cve_id}.\n"
         f"When was the fix ({fv}) released for this distribution? Give the earliest date the page states.\n\n{body}")
    try:
        ans = gateway.complete(db, e, SYSTEM, q, "remediation date", max_tokens=4000)
        m = re.search(r"\{.*\}", ans["text"], re.S)
        data = json.loads(m.group(0)) if m else {}
    except (gateway.GatewayError, ValueError):
        return None, "", []
    d = check(data, " ".join(docs.values()), date.today())
    if not d:
        return None, NOT_FOUND, list(docs)
    src = next((u for u, t in docs.items() if re.sub(r"\s+", " ", data["quote"]).strip() in t), next(iter(docs)))
    return d, f"{e.name} read {src.split('/')[2]}", [src, "“" + data["quote"][:300] + "”"]


def run():
    with SessionLocal() as db:
        e, _ = gateway.check_for(db, "srif_remediation", "findings")
        e = e or gateway.check_for(db, "srif_analyse", "findings")[0]
        if not e:
            return
        todo = db.query(Finding).filter(Finding.state == "open", Finding.rem_state == "fix_available", Finding.fix_released.is_(None),
                                        Finding.fix_basis.in_(("", "unknown")), Finding.rem_channel.op("~")("^(debian|ubuntu|alpine)")).all()
        keys: dict[tuple, list[Finding]] = {}
        for f in todo:
            keys.setdefault((f.rem_channel, f.component, f.version, f.cve_id, deadline.fix_version(f)), []).append(f)
        with httpx.Client(timeout=20) as c:
            for k, fs in list(keys.items())[:MAX_PER_RUN]:
                when, basis, ev = read(db, e, c, fs[0], k[4])
                for f in fs if basis else []:
                    f.fix_released, f.fix_basis = when, basis
                    f.rem_evidence = list(dict.fromkeys([*(f.rem_evidence or []), *ev]))
                db.commit()
