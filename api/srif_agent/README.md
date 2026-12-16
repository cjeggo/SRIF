# srif_agent

A bounded, read-only agent loop for SRIF's sandbox planner. Stdlib only. It knows nothing about SRIF: the model, the redaction and the file deny-list are passed in.

    from srif_agent import run, Workspace, Limits
    res = run(system, user, model, Workspace(roots={"app": "/work/src"}, deny=..., redact=...), Limits())

- `model(system, user, max_tokens) -> {"text", "cost_usd", "outcome"}` (outcome `"ok"` or anything else)
- The model asks with plain JSON (`list`, `read`, `grep`) and finishes with `{"final": ...}` or any reply that is not a request. No provider tool-calling needed.
- Limits: turns, total characters read, characters per file, requests per turn.
- `Result.steps` records every request (sizes, not content) for audit.

To extract: move this folder to its own repository and add it to SRIF's `requirements.txt`. `tests/test_agent.py` checks it never imports `app`.
