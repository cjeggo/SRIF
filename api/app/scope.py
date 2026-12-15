"""The scope statement every DSARI result carries (Decision 28): what was real, what was a stand-in, what was absent, and what a result does and does not mean.

Built only from what the run recorded, never from what the model claims, so it can be relied on when a conclusion is read later.
"""
import re


def _commit(path_or_sha: str) -> str:
    """A 12-character commit from a checkout folder name ('<project>-<branch>-<sha>') or a bare sha; '' if there is none."""
    last = (path_or_sha or "").rstrip("/").rsplit("/", 1)[-1].rsplit("-", 1)[-1]
    return last[:12] if re.fullmatch(r"[0-9a-f]{40}", last) or re.fullmatch(r"[0-9a-f]{7,40}", path_or_sha or "") else ""


def statement(target: str, sha: str, plan: dict, analysis: dict | None, sibling_paths: dict, planner: str, attempt: int, attempts: int, unknowns: int, results: list) -> str:
    sibs = plan.get("siblings") or []
    svcs = plan.get("services") or []
    external = (analysis or {}).get("needs", {}).get("external") or []
    built = [f"{s['name']} ({s['repository']}" + (f" at {_commit(sibling_paths.get(s['repository'], ''))}" if _commit(sibling_paths.get(s['repository'], '')) else "") + ")" for s in sibs]
    passed = sum(1 for r in results if r.get("passed"))
    lines = [
        f"Tested: {target} at commit {sha[:12] or 'unknown'}, built from source and run in a disposable sandbox with synthetic configuration. No live system was touched.",
        "Real in the sandbox: the application itself" + (f"; sibling services built from source from their own repositories: {', '.join(built)}" if built else "; no other repository of the application was built") + ".",
        "Stand-ins: " + (", ".join(f"{s['name']} ({s['image']})" for s in svcs) + ", all with made-up credentials and no real data" if svcs else "none") + ".",
        "Not present: " + ("; ".join(external) + ". Anything that needs them was not exercised or will have failed" if external else "no missing system was identified by the analysis") + ".",
        f"Plan: {'prepared by ' + planner + (f', attempt {attempt} of {attempts}' if attempts > 1 else '') if planner else 'worked out by SRIF without a model'}; {unknowns} assumption{'s' if unknowns != 1 else ''} recorded in the plan (see the run log).",
        f"Result: {passed} of {len(results)} probes passed. A pass shows the application started and answered those probes here; it says nothing about the systems around it.",
        "Not assessed: protection by a WAF, API gateway or authentication in front of the application; network segmentation; other services that validate or filter input first; production configuration or versions that differ from this sandbox.",
        "Reading a conclusion: 'confirmed' or 'demonstrated prevented' in this sandbox is strong for the application itself; 'not reproduced' is weak and is never proof of safety.",
    ]
    return "\n".join(lines)


def exploit_statement(repository: str, commit: str, outcome: str, confidence: str, scan_mode: str, finished: bool) -> str:
    """The scope statement for a targeted exploitability test (v1: Strix against a source checkout, no live deployment).
    Built only from what the run recorded, never from the conclusion's own wording."""
    lines = [
        f"Tested: {repository} at commit {_commit(commit) or 'unknown'}, a source checkout examined by Strix in a disposable sandbox. No live system was touched, and this version does not deploy or run the application: it is a source-level test.",
        f"Strix scan mode: {scan_mode}. Run " + ("finished normally." if finished else "did not finish (stopped early, timed out, or over budget): treat the conclusion as weaker than usual."),
        f"Result: {outcome.replace('_', ' ')} (confidence {confidence}).",
        "Not assessed: whether the vulnerable code path is reachable once the application is actually running and deployed; protection by a WAF, gateway, authentication or network segmentation; production configuration or versions that differ from this checkout.",
        "Reading this: 'confirmed exploitable' or 'demonstrated prevented' is strong for the code itself; 'not currently exploitable' and 'insufficient evidence' are weak and are never proof of safety.",
    ]
    return "\n".join(lines)


def exploit_live_statement(repository: str, commit: str, outcome: str, confidence: str, scan_mode: str, finished: bool, url: str, standins: list | None = None) -> str:
    """Scope statement for a DSARI exploitability test: Strix against the application built from the repository and run in a sandbox.
    Built only from what the run recorded. The dynamic run's own statement (what was real, what was a stand-in) follows it."""
    return "\n".join(([standins_text(standins), ""] if standins else []) + [
        f"Tested: {repository} at commit {_commit(commit) or 'unknown'}, built and run in a disposable sandbox with no way out; Strix attacked the running application at {url} and could also read its source. No live system was touched.",
        f"Strix scan mode: {scan_mode}. Run " + ("finished normally." if finished else "did not finish (stopped early, timed out, or over budget): treat the conclusion as weaker than usual."),
        f"Result: {outcome.replace('_', ' ')} (confidence {confidence}).",
        "Not assessed: the real production configuration, data and versions; protection by a WAF, gateway, authentication or network segmentation that exists only outside this sandbox; any supporting service that was a stand-in (see below).",
        "Reading this: 'confirmed exploitable' rests on a request to the running application; 'demonstrated prevented' on a real attempt the application itself blocked. 'Not currently exploitable' and 'insufficient evidence' are weak and are never proof of safety.",
    ])


def standins_text(standins: list[dict]) -> str:
    """Plain words for every stand-in a model put into the sandbox, so a result never reads as if it ran on the real thing. Empty when there are none."""
    if not standins:
        return ""
    lines = ["STAND-INS: this sandbox is NOT the application's real build or runtime:"]
    for s in standins:
        if s.get("kind") == "base_image":
            lines.append(f"- Base image {s['from']} was replaced by {s['to']} (chosen by {s.get('by', 'the model')}): {s.get('reason', '')}")
        elif s.get("kind") == "runtime":
            lines.append(f"- Runtime difference: {s.get('what', '')} ({s.get('by', 'the model')})")
        else:
            lines.append(f"- {s.get('what', 'a build component was replaced')} ({s.get('by', 'the model')})")
    if any(s.get("kind") in ("base_image", "runtime") for s in standins):
        lines.append("What that means: findings about the base image, operating system or runtime version are not assessed, and a 'not exploitable' result may not hold on the real runtime, so it is capped at low confidence.")
    return "\n".join(lines)


def pentest_statement(target: str, host: str, model: str, scan_mode: str, max_budget: float, minutes: int, finished: bool, reported: int, environment: str, denied: list | None = None) -> str:
    """Scope of a live pentest, from what the run recorded. A negative is never a statement of safety (ladder rule)."""
    return "\n".join([
        f"Tested: {target} (host {host}, {environment}), a LIVE system, over the internet by Strix with {model}, black box: no source, no credentials supplied.",
        f"Limits: scan mode {scan_mode}, budget ${max_budget:.2f}, {minutes} minutes; " + ("it finished inside them." if finished else "it did NOT finish (stopped by a limit or an error), so coverage is partial."),
        f"Network: the run could reach only its model provider and {host}, through the execution VM's proxy" + (f"; refused attempts to reach: {', '.join(denied)}." if denied else "; nothing else was attempted."),
        f"Result: {reported} issue{'s' if reported != 1 else ''} reported with proof.",
        "Reading it: a reported issue is evidence from the real system. Nothing reported means THIS attacker, THIS budget and THIS access found nothing; it does not mean the system is safe. Not assessed: anything behind login the run could not get past, internal-only systems, WAF or rate-limit effects over time.",
    ])
