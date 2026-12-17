import json
from datetime import date, timedelta

from app import gateway
from app.models import ModelEntry

OR_HOSTS = [{"slug": "mistral/nvfp4/eu", "region": "EU"}]


def entry(**kw):
    base = dict(id=1, name="x", route="openrouter", model_id="vendor/model", endpoint="", api_key="", hosts=OR_HOSTS, price_in=1.0, price_out=2.0, approved_by="admin", data_allowed=["source"], review_expires=None)
    return ModelEntry(**{**base, **kw})


def test_validation():
    ok = gateway.validate("openrouter", "v/m", "", OR_HOSTS, ["source"])
    assert ok == []
    assert any("at least one" in e for e in gateway.validate("openrouter", "v/m", "", [], []))
    assert any("EU or US" in e for e in gateway.validate("openrouter", "v/m", "", [{"slug": "a/b", "region": "CN"}], []))
    assert any("says EU" in e for e in gateway.validate("openrouter", "v/m", "", [{"slug": "mistral/nvfp4/eu", "region": "US"}], []))
    assert any("not a provider slug" in e for e in gateway.validate("openrouter", "v/m", "", [{"slug": "Bad Slug!", "region": "EU"}], []))
    assert any("OpenRouter only" in e for e in gateway.validate("anthropic", "m", "", OR_HOSTS, []))
    assert any("https" in e for e in gateway.validate("anthropic", "m", "http://x", [], []))
    assert gateway.validate("local", "m", "http://10.0.0.5:8000/v1", [], []) == []
    good = gateway.validate("openrouter", "qwen/qwen4-35b-a3b", "", [{"slug": "modal/fp8", "region": "US"}], ["source"])
    assert good == []
    assert any("vendor/model" in e for e in gateway.validate("openrouter", "fp8", "", [{"slug": "modal/fp8", "region": "US"}], []))  # the mistake made on 2026-12-12
    assert any("hosting provider slug" in e for e in gateway.validate("openrouter", "modal/fp8", "", [{"slug": "modal/fp8", "region": "US"}], []))


def test_status_and_usable():
    assert gateway.status(entry(approved_by="")) == "not approved"
    assert gateway.status(entry(review_expires=date.today() - timedelta(days=1))) == "review expired"
    assert gateway.status(entry(review_expires=date.today() + timedelta(days=1))) == "approved"
    try:
        gateway.require_usable(entry(approved_by=""))
        assert False
    except gateway.GatewayError as e:
        assert "only approved entries" in str(e)


def test_openrouter_request_always_carries_the_conditions():
    e = entry()
    _, _, body = gateway.build_request(e, "sys", "hi", 50)
    assert body["reasoning"] == {"effort": "low"}
    assert body["provider"] == {"only": ["mistral/nvfp4/eu"], "zdr": True, "data_collection": "deny", "allow_fallbacks": False}
    assert body["messages"][0] == {"role": "system", "content": "sys"} and body["max_tokens"] == 50


def test_strix_env_and_anthropic_request(monkeypatch=None):
    e = entry()
    gateway.key_of = lambda _e: "sk-test"  # no database in this test
    env = gateway.strix_env(e)
    assert env["STRIX_LLM"] == "openrouter/vendor/model" and env["LLM_API_KEY"] == "sk-test"
    assert json.loads(env["LLM_EXTRA_BODY"])["provider"]["only"] == ["mistral/nvfp4/eu"] and json.loads(env["LLM_EXTRA_BODY"])["provider"]["zdr"] is True
    a = entry(route="anthropic", model_id="claude-sonnet-5-5", hosts=[])
    url, headers, body = gateway.build_request(a, "", "hi", 10)
    assert url.endswith("/v1/messages") and headers["x-api-key"] == "sk-test" and "system" not in body and "provider" not in body


def test_llm_host():
    assert gateway.llm_host(entry(route="openrouter")) == "openrouter.ai"
    assert gateway.llm_host(entry(route="anthropic", endpoint="")) == "api.anthropic.com"
    assert gateway.llm_host(entry(route="local", endpoint="http://10.0.0.5:8000/v1")) == "10.0.0.5"
    assert gateway.llm_host(entry(route="local", endpoint="")) == ""


def test_parse_and_host_match():
    e = entry()
    out = gateway.parse(e, {"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 5, "completion_tokens": 1}, "provider": "Mistral"})
    assert out == {"text": "ok", "tokens_in": 5, "tokens_out": 1, "host": "Mistral", "refused": False}
    assert gateway.host_matches(e, "Mistral") and not gateway.host_matches(e, "SomeoneElse")
    a = gateway.parse(entry(route="anthropic"), {"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 3, "output_tokens": 1}, "stop_reason": "refusal"})
    assert a["refused"] and a["tokens_in"] == 3


if __name__ == "__main__":
    test_validation(); test_status_and_usable(); test_openrouter_request_always_carries_the_conditions(); test_strix_env_and_anthropic_request(); test_llm_host(); test_parse_and_host_match(); print("ok")


def test_budget_is_usd_with_one_grant_and_a_wrap_up_notice(monkeypatch):
    from app import config as cfg, gateway as g
    from app.db import Base, SessionLocal, engine
    from app.models import Assessment, ModelCall
    Base.metadata.create_all(engine, tables=[Assessment.__table__, ModelCall.__table__])
    cfg_vals = {"models.budget_usd": "1"}
    monkeypatch.setattr(cfg, "get", lambda k: cfg_vals.get(k, ""))
    db = SessionLocal()
    a = Assessment(target="t", environment="repository", profile="scan", status="running", cancel_requested=False, runner="x", initiator="t", justification="j", config={}, log="")
    db.add(a); db.commit()
    db.add(ModelCall(entry_id=0, model="m", purpose="plan", assessment_id=a.id, tokens_in=2_000_000, tokens_out=0, cost_usd=0.5)); db.commit()
    g.check_budget(db, a.id)  # a million tokens do not matter, only dollars
    assert g.budget_notice(db, a.id) == ""
    db.add(ModelCall(entry_id=0, model="m", purpose="plan", assessment_id=a.id, cost_usd=0.35)); db.commit()
    assert "wrap up" in g.budget_notice(db, a.id).lower() and "need_more_budget" in g.budget_notice(db, a.id)
    db.add(ModelCall(entry_id=0, model="m", purpose="plan", assessment_id=a.id, cost_usd=0.2)); db.commit()
    try:
        g.check_budget(db, a.id); assert False
    except g.GatewayError:
        pass
    a.config = {"budget_extra_usd": 1.0}; db.commit()
    g.check_budget(db, a.id)  # the one grant


def test_a_timeout_or_5xx_is_retried_once_but_a_4xx_is_not(monkeypatch):
    import httpx
    from app import gateway as g
    from app.db import Base, SessionLocal, engine
    from app.models import ModelCall
    Base.metadata.create_all(engine, tables=[ModelCall.__table__])
    monkeypatch.setattr(g.time, "sleep", lambda s: None)
    monkeypatch.setattr(g, "require_usable", lambda e: None)
    monkeypatch.setattr(g, "check_budget", lambda db, a: None)
    monkeypatch.setattr(g, "parse", lambda e, d: {"text": "hi", "tokens_in": 1, "tokens_out": 1, "host": "h", "refused": False})
    monkeypatch.setattr(g, "host_matches", lambda e, h: True)
    seen = []

    def post(*a, **k):
        seen.append(1)
        if seen_plan[len(seen) - 1] == "timeout":
            raise httpx.ReadTimeout("The read operation timed out")
        req = httpx.Request("POST", "https://x")
        return httpx.Response(seen_plan[len(seen) - 1], json={}, request=req)
    monkeypatch.setattr(g.httpx, "post", post)
    db = SessionLocal()
    seen_plan = ["timeout", 200]
    assert g.complete(db, entry(), "s", "u", "plan")["outcome"] == "ok" and len(seen) == 2  # timeout, then the retry answers
    seen.clear(); seen_plan = [503, 200]
    assert g.complete(db, entry(), "s", "u", "plan")["outcome"] == "ok" and len(seen) == 2
    seen.clear(); seen_plan = [400, 200]
    try:
        g.complete(db, entry(), "s", "u", "plan"); assert False
    except g.GatewayError:
        pass
    assert len(seen) == 1  # a refusal by the provider is not repeated
    seen.clear(); seen_plan = ["timeout", "timeout"]
    try:
        g.complete(db, entry(), "s", "u", "plan"); assert False
    except g.GatewayError:
        pass
    assert len(seen) == 2  # two tries, then it fails as before
