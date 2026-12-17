import json
import os
import re
from dataclasses import dataclass, field
from typing import Callable

PROTOCOL = """
You may look at the repositories before you answer. To look, reply with ONE JSON object only:
{"list": [{"root": "<root>", "path": "<dir>"}], "read": [{"root": "<root>", "path": "<file>", "from_line": 1, "lines": 120, "why": "<what you need from it>"}], "grep": [{"root": "<root>", "pattern": "<regex>", "path": "<dir or file, optional>", "context": 0, "why": "<what you need>"}]}
You then receive what was found and may look again. Roots you may use: %s.
Be specific. A search (grep) finds the place cheaply; then read only those lines with from_line and lines. Read a whole large file only when you truly need all of it: a file is cut at a limit and says so, and a file you have already seen is not sent again. Every turn tells you how much reading budget is left. You have at most %d turns.
When you have what you need, reply with {"final": <your answer>} where <your answer> is the JSON object you were asked for, or simply with that object itself.
"""


@dataclass
class Limits:
    steps: int = 10
    read_total: int = 100_000  # over the whole run
    read_step: int = 24_000  # in one turn: forces specific requests
    read_file: int = 8_000  # one read, unless it asks for fewer lines
    calls_per_step: int = 8
    grep_hits: int = 40


@dataclass
class Workspace:
    """Named read-only roots {name: directory}. `deny(rel_path) -> bool` hides files (keys, credentials); `redact(text) -> (text, n)` cleans what is shown."""
    roots: dict
    deny: Callable[[str], bool] = lambda p: False
    redact: Callable[[str], tuple] = lambda t: (t, 0)

    def _path(self, root: str, rel: str) -> str:
        base = self.roots.get(root)
        if not base:
            raise ValueError(f"no root '{root}'")
        rel = (rel or ".").strip()
        if os.path.isabs(rel) or ".." in rel.split("/"):
            raise ValueError("path must be inside the repository")
        full = os.path.normpath(os.path.join(base, rel))
        if os.path.commonpath([os.path.realpath(full), os.path.realpath(base)]) != os.path.realpath(base) or any(
                os.path.islink(os.path.join(base, *rel.split("/")[:i + 1])) for i in range(len(rel.split("/")))):
            raise ValueError("path must be inside the repository")
        return full

    def list(self, root: str, rel: str) -> str:
        d = self._path(root, rel)
        if not os.path.isdir(d):
            raise ValueError("not a directory")
        out = []
        for n in sorted(os.listdir(d))[:200]:
            p = os.path.join(d, n)
            r = os.path.relpath(p, self.roots[root])
            if os.path.islink(p) or self.deny(r):
                continue
            out.append(n + ("/" if os.path.isdir(p) else ""))
        return "\n".join(out) or "(empty)"

    def read(self, root: str, rel: str, cap: int, from_line: int = 1, lines: int = 0) -> str:
        f = self._path(root, rel)
        r = os.path.relpath(f, self.roots[root])
        if not os.path.isfile(f) or self.deny(r):
            raise ValueError("no such file (or not available)")
        with open(f, errors="replace") as fh:
            all_ = fh.read(400_000).splitlines()
        if any("PRIVATE KEY-----" in x for x in all_):
            raise ValueError("no such file (or not available)")
        a = max(1, from_line) - 1
        chunk = all_[a:a + lines] if lines > 0 else all_[a:]
        text, used = "", 0
        for i, line in enumerate(chunk):
            if len(text) + len(line) + 1 > cap:
                break
            text, used = text + line + "\n", i + 1
        more = len(all_) - (a + used)
        note = f"\n[{r}: showed lines {a + 1}-{a + used} of {len(all_)}; {more} more lines: ask again with from_line={a + used + 1}]" if more > 0 else ""
        return self.redact(text)[0] + note

    def grep(self, root: str, pattern: str, rel: str, hits: int, context: int = 0) -> str:
        rx = re.compile(pattern)
        start = self._path(root, rel or ".")
        files = [start] if os.path.isfile(start) else [os.path.join(d, f) for d, ds, fs in os.walk(start) if not any(x in d.split(os.sep) for x in (".git", "node_modules")) for f in sorted(fs)]
        out = []
        for f in files:
            r = os.path.relpath(f, self.roots[root])
            if os.path.islink(f) or self.deny(r):
                continue
            try:
                with open(f, errors="replace") as fh:
                    ls = fh.read(300_000).splitlines()[:4000]
                for i, line in enumerate(ls):
                    if rx.search(line):
                        for j in range(max(0, i - context), min(len(ls), i + context + 1)):
                            out.append(f"{r}:{j + 1}{':' if j == i else '-'} {self.redact(ls[j].strip()[:200])[0]}")
                        if len(out) >= hits:
                            return "\n".join(out[:hits])
            except OSError:
                continue
        return "\n".join(out) or "(no match)"


@dataclass
class Result:
    final: str = ""
    steps: list = field(default_factory=list)  # every request and what it returned (sizes, not the text)
    cost_usd: float = 0.0
    stopped: str = ""  # final | steps | read_budget | model_error


def _int(v, default: int) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return default


def _json(text: str):
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    try:
        v = json.loads(t)
    except ValueError:  # a model often writes a sentence before its JSON ("I need to see X. {...}"): take the first complete object, ignore the prose around it
        a = t.find("{")
        try:
            v, _ = json.JSONDecoder().raw_decode(t[a:]) if a >= 0 else (None, 0)
        except ValueError:
            return None
    return v if isinstance(v, dict) else None


def run(system: str, user: str, model: Callable, ws: Workspace, limits: Limits = Limits(), max_tokens: int = 48000) -> Result:
    """model(system, user, max_tokens) -> {"text", "cost_usd", "outcome"}. The whole conversation is rebuilt into `user` each turn, so any one-call model works."""
    res = Result()
    sysmsg = system + PROTOCOL % (", ".join(ws.roots), limits.steps)
    seen, budget, shown = [], limits.read_total, set()
    for step in range(limits.steps):
        last = step == limits.steps - 1 or budget <= 0  # out of turns or of reading budget: this turn must answer
        left = f"\n\nReading budget left: {max(budget, 0)} of {limits.read_total} characters (at most {limits.read_step} per turn); turns left after this one: {limits.steps - step - 1}."
        prompt = user + ("\n\n## What you looked at so far\n" + "\n\n".join(seen) if seen else "") + (left if seen else "") + ("\n\nYou can look no further: give the final answer now." if last else "")
        reply = model(sysmsg, prompt, max_tokens)
        res.cost_usd += reply.get("cost_usd", 0) or 0
        if reply.get("outcome") != "ok":
            res.stopped = "model_error"
            res.steps.append({"step": step, "error": reply.get("note") or reply.get("outcome")})
            return res
        text = reply["text"]
        obj = _json(text)
        asks = {k: obj[k] for k in ("list", "read", "grep") if obj and isinstance(obj.get(k), list)}
        if not asks or last:  # no request (or no more looking allowed): this reply is the answer
            res.final = json.dumps(obj["final"]) if obj and "final" in obj and not isinstance(obj["final"], str) else (obj["final"] if obj and isinstance(obj.get("final"), str) else text)
            res.stopped = "final" if not asks else ("read_budget" if budget <= 0 else "steps")  # asks while forced: the caller sees a non-plan and sends it back
            res.steps.append({"step": step, "final": True})
            return res
        got, rec, turn = [], [], limits.read_step
        for kind, items in asks.items():
            for it in items[:limits.calls_per_step]:
                if not isinstance(it, dict):
                    continue
                root, path = str(it.get("root", "")), str(it.get("path", ""))
                key = (kind, root, path, str(it.get("pattern", "")), str(it.get("from_line", "")), str(it.get("lines", "")))
                if key in shown:
                    out = "(already shown above)"
                elif turn <= 0 and kind != "list":
                    out = "(not read: this turn's reading allowance is used; ask again next turn, more specifically)"
                else:
                    shown.add(key)
                    try:
                        if kind == "list":
                            out = ws.list(root, path)
                        elif kind == "read":
                            out = ws.read(root, path, min(limits.read_file, budget, turn), _int(it.get("from_line"), 1), _int(it.get("lines"), 0))
                        else:
                            out = ws.grep(root, str(it.get("pattern", "")), path, limits.grep_hits, min(_int(it.get("context"), 0), 3))
                    except (ValueError, re.error) as e:
                        out = f"(error: {e})"
                if kind != "list":
                    budget -= len(out)
                    turn -= len(out)
                got.append(f"### {kind} {root}:{path}{' /' + str(it.get('pattern')) + '/' if kind == 'grep' else ''}\n{out}")
                rec.append({"kind": kind, "root": root, "path": path, "chars": len(out), "why": str(it.get("why", ""))[:200]})
        seen.extend(got)
        res.steps.append({"step": step, "asks": rec})
    res.stopped = "steps"
    return res
