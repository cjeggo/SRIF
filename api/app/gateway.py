"""The one place SRIF calls an AI model (Decision 33, DSARI Phase 3 design section 5).

Rules enforced here, not just recorded:
- only an approved, unexpired entry with a key can be called;
- OpenRouter requests always carry zero data retention, no data collection and an `only` list of the allowed hosting providers (each tagged EU or US);
- every call is recorded (no prompt or reply text) and counts against the per-assessment budget;
- a refusal is an outcome of its own: it is never read as "safe".
"""
import json
import re
from datetime import date

import time

import httpx
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import config
from .models import ModelCall, ModelEntry, now

ROUTES = {"anthropic": "https://api.anthropic.com/v1/messages", "openrouter": "https://openrouter.ai/api/v1", "local": ""}
REGIONS = ("EU", "US")
DATA_CLASSES = ("source", "findings")
# What each part of SRIF asks a model to do. SRIF's own steps and Strix's tiers are chosen separately (Admin > Models).
TASKS = {
    "dsari_exploit": "Strix tests: AI code review and exploitability (brief, Strix, conclusion)",
    "dsari_pentest": "Strix live pentest of a product's running system (no source is sent)",
    "srif_analyse": "SRIF repository analysis before building",
    "srif_remediation": "SRIF remediation research (reads public advisories; falls back to the analysis model)",
    "srif_standard": "SRIF build plans (Standard profile)",
    "srif_advanced": "SRIF test briefs (Advanced profile)",
    "srif_deep": "SRIF conclusions (Deep profile)",
    "strix_quick": "Strix: quick code checks",
    "strix_review": "Strix: deeper code review and vulnerability analysis",
    "strix_full": "Strix: full assessments",
    "strix_reason": "Strix: complex reasoning and assessment",
}
SLUG = re.compile(r"^[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*$")


class GatewayError(Exception):
    pass


def validate(route: str, model_id: str, endpoint: str, hosts: list, data_allowed: list) -> list[str]:
    """Reasons an entry cannot be saved, in plain words."""
    errs = []
    if route not in ROUTES:
        errs.append(f"route must be one of {', '.join(ROUTES)}")
    if not model_id.strip() or len(model_id) > 120:
        errs.append("model id: 1 to 120 characters")
    elif route == "openrouter":
        mid = model_id.strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._:-]*$", mid):
            errs.append("model id: an OpenRouter model id is vendor/model, for example qwen/qwen4-35b-a3b (the host, such as modal/fp8, goes under Allowed hosting providers)")
        elif mid in {str(h.get("slug", "")).strip().lower() for h in hosts}:
            errs.append(f"model id '{mid}' is a hosting provider slug: put it under Allowed hosting providers and enter the model's own id (vendor/model) here")
    if endpoint and not (endpoint.startswith("https://") or (route == "local" and endpoint.startswith("http://"))):
        errs.append("endpoint must be https:// (http:// only for a local model)")
    if route == "local" and not endpoint:
        errs.append("a local model needs its endpoint")
    if any(d not in DATA_CLASSES for d in data_allowed):
        errs.append(f"allowed data must be from: {', '.join(DATA_CLASSES)}")
    if route == "openrouter":
        if not hosts:
            errs.append("OpenRouter needs at least one allowed hosting provider (the only hosts a request may use)")
        for h in hosts:
            slug, region = str(h.get("slug", "")).strip().lower(), str(h.get("region", "")).upper()
            if not SLUG.match(slug) or len(slug) > 80:
                errs.append(f"host '{slug[:40]}' is not a provider slug (e.g. mistral/nvfp4/eu)")
            if region not in REGIONS:
                errs.append(f"host {slug}: region must be EU or US (Decision 33)")
            elif slug.endswith("/eu") and region != "EU" or slug.endswith("/us") and region != "US":
                errs.append(f"host {slug}: its name says {slug.rsplit('/', 1)[1].upper()} but the region is {region}")
    elif hosts:
        errs.append("allowed hosting providers apply to OpenRouter only")
    return errs


def status(e: ModelEntry, today: date | None = None) -> str:
    if not e.approved_by:
        return "not approved"
    if e.review_expires and e.review_expires < (today or date.today()):
        return "review expired"
    return "approved"


def key_of(e: ModelEntry) -> str:
    """The key of the credential this entry uses ('' for none)."""
    return config.decrypt(e.credential.api_key) if e.credential else ''


def check_for(db: Session, task: str, data: str = "source") -> tuple[ModelEntry | None, str]:
    """The model set for a task in Admin > Models, if usable now and approved for this kind of data; otherwise None and the specific reason."""
    label = TASKS.get(task, task)
    try:
        mid = json.loads(config.get("models.uses") or "{}").get(task)
    except ValueError:
        mid = None
    e = db.get(ModelEntry, mid) if mid else None
    if not e:
        return None, f"No model is assigned to the task '{label}'. Assign one in Admin > Models."
    if status(e) != "approved":
        return None, f"{e.name}, assigned to '{label}', is {status(e)}. Approve it in Admin > Models."
    if data not in (e.data_allowed or []):
        return None, f"{e.name}, assigned to '{label}', is not allowed to receive {data} data (allowed: {', '.join(e.data_allowed or []) or 'none'}). Add '{data}' to its allowed data in Admin > Models."
    if e.route != "local" and not key_of(e):
        return None, f"{e.name}, assigned to '{label}', has no API key. Add the credential in Admin > Models."
    return e, ""


def entry_for(db: Session, task: str, data: str = "source") -> ModelEntry | None:
    return check_for(db, task, data)[0]


def require_usable(e: ModelEntry):
    if status(e) != "approved":
        raise GatewayError(f"{e.name} is {status(e)}: only approved entries can be used")
    if e.route != "local" and not key_of(e):
        raise GatewayError(f"{e.name} has no credential with a key")


def extra_body(e: ModelEntry) -> dict:
    """What every OpenRouter request carries. The conditions are fixed here: an entry cannot weaken them."""
    return {"provider": {"only": [h["slug"] for h in e.hosts], "zdr": True, "data_collection": "deny", "allow_fallbacks": False}}


def llm_host(e: ModelEntry) -> str:
    """The hostname Strix's own container must reach for this entry's model provider (not the OpenRouter 'hosting provider'
    slug, which is a routing hint, not a network destination: every OpenRouter call still goes to openrouter.ai)."""
    from urllib.parse import urlparse
    url = e.endpoint or ROUTES.get(e.route, "")
    return urlparse(url).hostname or ""


def strix_env(e: ModelEntry) -> dict:
    """The environment Strix is started with for this entry. LLM_EXTRA_BODY is the same provider block SRIF's own calls use."""
    require_usable(e)
    if e.route == "openrouter":
        return {"STRIX_LLM": f"openrouter/{e.model_id}", "LLM_API_KEY": key_of(e), "LLM_API_BASE": "https://openrouter.ai/api/v1",
                "LLM_EXTRA_BODY": json.dumps(extra_body(e), separators=(",", ":"))}
    if e.route == "local":
        return {"STRIX_LLM": f"openai/{e.model_id}", "LLM_API_KEY": key_of(e) or "none", "LLM_API_BASE": e.endpoint}
    return {"STRIX_LLM": f"anthropic/{e.model_id}", "LLM_API_KEY": key_of(e)}


def build_request(e: ModelEntry, system: str, user: str, max_tokens: int) -> tuple[str, dict, dict]:
    """(url, headers, json body) for one call. Pure, so the enforced settings are testable without a network."""
    if e.route == "anthropic":
        body = {"model": e.model_id, "max_tokens": max_tokens, "messages": [{"role": "user", "content": user}]}
        if system:
            body["system"] = system
        return (e.endpoint or ROUTES["anthropic"]), {"x-api-key": key_of(e), "anthropic-version": "2023-06-01"}, body
    msgs = ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": user}]
    body = {"model": e.model_id, "max_tokens": max_tokens, "messages": msgs}
    if e.route == "openrouter":
        body.update(extra_body(e))
        body["reasoning"] = {"effort": "low"}  # ponytail: SRIF's calls are structured extraction; GLM-5.3 at its default spent 46000 tokens thinking before the answer. Per-model setting if one ever needs more.
        return (e.endpoint or ROUTES["openrouter"]).rstrip("/") + "/chat/completions", {"Authorization": f"Bearer {key_of(e)}"}, body
    return e.endpoint.rstrip("/") + "/chat/completions", ({"Authorization": f"Bearer {key_of(e)}"} if key_of(e) else {}), body


def parse(e: ModelEntry, data: dict) -> dict:
    """{text, tokens_in, tokens_out, host, refused} from a provider's answer."""
    if e.route == "anthropic":
        text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
        u = data.get("usage", {})
        return {"text": text, "tokens_in": u.get("input_tokens", 0), "tokens_out": u.get("output_tokens", 0), "host": "anthropic", "refused": data.get("stop_reason") == "refusal"}
    ch = (data.get("choices") or [{}])[0]
    u = data.get("usage", {})
    return {"text": (ch.get("message") or {}).get("content") or "", "tokens_in": u.get("prompt_tokens", 0), "tokens_out": u.get("completion_tokens", 0),
            "host": str(data.get("provider", "")), "refused": ch.get("finish_reason") == "content_filter"}


def host_matches(e: ModelEntry, host: str) -> bool:
    """OpenRouter names the host that answered ("Mistral"); the allow-list holds slugs ("mistral/nvfp4/eu"). Loose match on the first part."""
    h = re.sub(r"[^a-z0-9]", "", host.lower())
    return not host or any(h.startswith(re.sub(r"[^a-z0-9]", "", s["slug"].split("/")[0])) for s in e.hosts)


def spent(db: Session, assessment_id: int) -> tuple[float, int]:
    usd, tok = db.query(func.coalesce(func.sum(ModelCall.cost_usd), 0), func.coalesce(func.sum(ModelCall.tokens_in + ModelCall.tokens_out), 0)).filter(ModelCall.assessment_id == assessment_id).one()
    return float(usd), int(tok)


def check_budget(db: Session, assessment_id: int | None):
    if assessment_id is None:
        return
    usd, cap = budget_of(db, assessment_id)
    if usd >= cap:
        raise GatewayError(f"model budget for assessment {assessment_id} is used up (${usd:.2f} of ${cap:.2f})")


def budget_of(db: Session, assessment_id: int) -> tuple[float, float]:
    """(spent, cap) in USD. The cap is the Admin budget, plus one extra of the same size if a planner asked for more and it was granted (recorded in the assessment's config)."""
    from .models import Assessment
    a = db.get(Assessment, assessment_id)
    return spent(db, assessment_id)[0], float(config.get("models.budget_usd")) + float((a.config or {}).get("budget_extra_usd", 0) if a else 0)


def budget_notice(db: Session, assessment_id: int | None) -> str:
    """Text added to a call once 80% of the run's budget is used: wrap up, and say so if it cannot finish."""
    if assessment_id is None:
        return ""
    usd, cap = budget_of(db, assessment_id)
    if usd < 0.8 * cap:
        return ""
    return (f"\n\n## Budget\n{usd / cap:.0%} of this run's model budget is used (${usd:.2f} of ${cap:.2f}). Wrap up: be decisive and give your best answer now. "
            'If you truly cannot finish without more budget, add "need_more_budget": "<why, in one sentence>" to your JSON answer (it can be granted once).')


def complete(db: Session, e: ModelEntry, system: str, user: str, purpose: str, assessment_id: int | None = None, max_tokens: int = 1024) -> dict:
    """One call. Returns the parsed answer plus cost; always records a ModelCall. Raises GatewayError for anything refused before sending."""
    require_usable(e)
    check_budget(db, assessment_id)
    url, headers, body = build_request(e, system, user, max_tokens)
    call = ModelCall(entry_id=e.id, model=e.model_id, purpose=purpose[:40], assessment_id=assessment_id)
    db.add(call)
    try:
        for k in range(2):  # a provider that times out or answers 5xx/429 gets one more try; anything else (4xx, bad JSON) is not retried
            try:
                r = httpx.post(url, headers=headers, json=body, timeout=120)
                r.raise_for_status()
                break
            except (httpx.TransportError, httpx.HTTPStatusError) as x:
                code = getattr(getattr(x, "response", None), "status_code", 0)
                if k or (code and code < 500 and code != 429):
                    raise
                time.sleep(5)
        out = parse(e, r.json())
    except Exception as x:  # network, an HTTP error, bad JSON: recorded, and nothing is guessed
        call.outcome, call.note = "error", (getattr(getattr(x, "response", None), "text", "") or str(x) or type(x).__name__)[:200].replace(key_of(e) or "-", "***")
        db.commit()
        raise GatewayError(f"{e.name}: {call.note}")
    call.tokens_in, call.tokens_out, call.host = out["tokens_in"], out["tokens_out"], out["host"][:120]
    call.cost_usd = (out["tokens_in"] * e.price_in + out["tokens_out"] * e.price_out) / 1e6
    call.outcome = "refused" if out["refused"] or not out["text"].strip() else "ok"  # an empty or refused answer is "insufficient evidence", never "safe"
    if call.outcome == "refused" and not out["refused"] and out["tokens_out"] >= max_tokens * 0.95:
        call.note = f"no answer: the model used all {max_tokens} output tokens (thinking) before replying; the limit is too low, not a refusal"
    if e.route == "openrouter" and not host_matches(e, out["host"]):
        call.note = f"answered by '{out['host']}', which is not on this entry's allow-list: check the slugs"
    db.commit()
    return {**out, "cost_usd": call.cost_usd, "outcome": call.outcome, "note": call.note}
