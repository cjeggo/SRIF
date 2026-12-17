import json
import os

from srif_agent import Limits, Workspace, run

import srif_agent


def tree(tmp_path):
    (tmp_path / "resources").mkdir(exist_ok=True)
    (tmp_path / "resources" / "cfg.json").write_text('{"db": "dme", "password": "hunter2"}')
    (tmp_path / "id_rsa").write_text("PRIVATE KEY")
    (tmp_path / "Dockerfile").write_text("FROM x\n")
    return Workspace({"app": str(tmp_path)}, deny=lambda p: p.endswith("id_rsa"), redact=lambda t: (t.replace("hunter2", "***"), 1))


def scripted(*replies):
    seen = []

    def model(s, u, mt):
        seen.append(u)
        return {"text": replies[min(len(seen) - 1, len(replies) - 1)], "cost_usd": 0.01, "outcome": "ok"}
    return model, seen


def test_reads_then_answers(tmp_path):
    m, seen = scripted(json.dumps({"read": [{"root": "app", "path": "resources/cfg.json"}]}), json.dumps({"final": {"app": 1}}))
    r = run("sys", "user", m, tree(tmp_path))
    assert r.stopped == "final" and json.loads(r.final) == {"app": 1} and r.cost_usd == 0.02
    assert '"db": "dme"' in seen[1] and "hunter2" not in seen[1] and "***" in seen[1]  # redacted before the model sees it


def test_refuses_what_it_should(tmp_path):
    ws = tree(tmp_path)
    for rel in ("../x", "/etc/passwd", "id_rsa"):
        try:
            ws.read("app", rel, 100)
            assert False, rel
        except ValueError:
            pass
    assert "id_rsa" not in ws.list("app", ".")
    os.symlink("/etc", tmp_path / "link")
    try:
        ws.list("app", "link")
        assert False
    except ValueError:
        pass


def test_non_protocol_reply_is_the_answer_and_limits_hold(tmp_path):
    m, _ = scripted('{"app": {"port": 1}}')
    assert run("s", "u", m, tree(tmp_path)).final == '{"app": {"port": 1}}'
    ask = json.dumps({"grep": [{"root": "app", "pattern": "db"}]})
    m, seen = scripted(ask)  # never stops asking
    r = run("s", "u", m, tree(tmp_path), Limits(steps=3))
    assert len(seen) == 3 and r.stopped == "steps"


def test_model_error_stops(tmp_path):
    r = run("s", "u", lambda s, u, mt: {"text": "", "cost_usd": 0, "outcome": "error", "note": "503"}, tree(tmp_path))
    assert r.stopped == "model_error" and r.final == ""


def test_package_does_not_import_srif():
    d = os.path.dirname(srif_agent.__file__)
    for f in os.listdir(d):
        if f.endswith(".py"):
            assert "from app" not in open(os.path.join(d, f)).read() and "import app" not in open(os.path.join(d, f)).read()


def test_line_ranges_dedupe_and_turn_allowance(tmp_path):
    (tmp_path / "big.txt").write_text("\n".join(f"line {i}" for i in range(1, 501)))
    ws = Workspace({"app": str(tmp_path)})
    out = ws.read("app", "big.txt", 200, 10, 3)
    assert out.startswith("line 10\nline 11\nline 12") and "from_line=13" in out
    assert "line 50:" not in ws.grep("app", "line 50$", "big.txt", 10, 1) and "big.txt:49-" in ws.grep("app", "line 50$", "big.txt", 10, 1)
    ask = json.dumps({"read": [{"root": "app", "path": "big.txt", "lines": 400}, {"root": "app", "path": "big.txt", "lines": 400}, {"root": "app", "path": "big.txt", "lines": 399}]})
    m, seen = scripted(ask, json.dumps({"final": 1}))
    run("s", "u", m, ws, Limits(read_step=300, read_file=300))
    assert "(already shown above)" in seen[1] and "allowance is used" in seen[1] and "Reading budget left" in seen[1]


def test_a_sentence_before_the_json_does_not_hide_a_lookup_request():
    from srif_agent.core import _json
    from app.agent_link import _is_request
    t = 'I need to see the log first. {"read": [{"root": "evidence", "path": "a.txt"}], "grep": []} Thanks.'
    assert _json(t)["read"][0]["path"] == "a.txt" and _is_request(t)
    assert _json('```json\n{"final": "x"}\n```') == {"final": "x"} and not _is_request('Cause found. {"service": "db", "cause": "c"}')
    assert _json("no json here") is None and _json('{"broken": ') is None
