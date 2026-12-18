"""Repository scanners (Semgrep SAST, Trivy secrets/misconfiguration): output parsing and ingestion into findings.

Parsers are pure so they can be tested against saved tool output. Secret values are never read into SRIF: only the rule,
the file and the line are kept (Trivy's `Match` and `Code` fields are ignored on purpose).
"""
from .models import Finding, now

KINDS = {
    "strix": {"label": "Pentest", "target": "url", "active": True, "source": "strix",
              "description": "AI-driven penetration test against a running application. Active: it sends attack traffic and spends an LLM budget."},
    "sast": {"label": "Static code analysis (Semgrep)", "target": "repository", "active": False, "source": "semgrep",
             "description": "Scans a repository's source code for insecure patterns. Read-only: the code is cloned, scanned and deleted."},
    "repo-scan": {"label": "Secrets and misconfiguration (Trivy)", "target": "repository", "active": False, "source": "trivy",
                  "description": "Scans a repository for committed secrets and Dockerfile/Terraform/Kubernetes misconfiguration. Read-only."},
    "ai-sast": {"label": "Intelligent SAST", "target": "repository", "active": False, "source": "strix-sast",
                "description": "Searches a whole repository's source for NEW weaknesses and adds what it finds as findings (the application is never built or run). It does not judge findings already on the list: for one of those, run a code review from the finding. Findings a later scan no longer reports become no longer detected. Read-only; spends an LLM budget."},
    "app-test": {"label": "Full application test (sandbox)", "target": "repository", "active": False, "source": "strix-app",
                 "description": "Builds everything of one application in the disposable sandbox and lets Strix attack it black box (URLs only, no source). Touches no live system. What it proves becomes findings. Spends an LLM budget."},
    "sandbox-dast": {"label": "Sandbox DAST", "target": "repository", "active": False, "source": "strix-sandbox",
                     "description": "Builds the application, with the supporting repositories (database scripts and so on) set on it, in a disposable sandbox and lets Strix attack it black box. Touches no live system and writes no findings: the run, its evidence and what Strix reported stay on the run."},
    "dynamic": {"label": "Dynamic assessment (sandbox)", "target": "repository", "active": False, "source": "sandbox",
                "description": "Builds the repository and runs it in a disposable sandbox on the execution VM, probes it, keeps the evidence and destroys the sandbox. "
                               "Touches no live system. The plan comes from the repository's Dockerfile or .srif/plan.json; no AI model is used yet."},
}
SEMGREP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
TRIVY = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}


def _list(v) -> list:
    return v if isinstance(v, list) else ([v] if v else [])


def _clean(d: dict) -> dict:
    return {k: v for k, v in d.items() if v not in (None, "", [])}


def parse_semgrep(data: dict) -> list[dict]:
    out = []
    for r in data.get("results", []):
        x = r.get("extra", {})
        md = x.get("metadata") or {}
        line = r.get("start", {}).get("line", 0)
        out.append({"source_id": r["check_id"], "kind": "code", "ecosystem": "code", "component": r["path"], "version": f"L{line}",
                    "title": (x.get("message") or r["check_id"]).strip().splitlines()[0][:300],
                    "severity_label": SEMGREP.get(x.get("severity", ""), ""), "location": f"{r['path']}:{line}",
                    "detail": _clean({"description": (x.get("message") or "").strip(), "cwe": _list(md.get("cwe")), "owasp": _list(md.get("owasp")),
                                      "references": _list(md.get("references")), "impact": md.get("impact"), "likelihood": md.get("likelihood"),
                                      "confidence": md.get("confidence"), "fix": x.get("fix")})})
    return out


def parse_trivy(data: dict) -> list[dict]:
    out = []
    for res in data.get("Results") or []:
        path = res.get("Target", "")
        for s in res.get("Secrets") or []:  # never read s["Match"] / s["Code"]: they contain the secret
            line = s.get("StartLine", 0)
            out.append({"source_id": s["RuleID"], "kind": "secret", "ecosystem": "secret", "component": path, "version": f"L{line}",
                        "title": f"Secret committed to the repository: {s.get('Title', s['RuleID'])}",
                        "severity_label": TRIVY.get(s.get("Severity", ""), ""), "location": f"{path}:{line}",
                        "detail": {"description": "A credential-like value matching this rule was found in the file. The value is deliberately not stored by SRIF.",
                                   "fix": "Revoke and rotate the credential, remove it from the repository, and clean it from git history. Move it to a secret store."}})
        for m in res.get("Misconfigurations") or []:
            line = (m.get("CauseMetadata") or {}).get("StartLine", 0)
            out.append({"source_id": m.get("AVDID") or m["ID"], "kind": "misconfig", "ecosystem": "iac", "component": path, "version": f"L{line}",
                        "title": (m.get("Title") or m["ID"]) + (f": {m['Message']}" if m.get("Message") else ""),
                        "severity_label": TRIVY.get(m.get("Severity", ""), ""), "location": f"{path}:{line}",
                        "detail": _clean({"description": m.get("Description"), "message": m.get("Message"), "fix": m.get("Resolution"),
                                          "references": ([m["PrimaryURL"]] if m.get("PrimaryURL") else []) + [u for u in (m.get("References") or []) if u != m.get("PrimaryURL")]})})
    return out


LIMITS = {"source_id": 200, "component": 256, "version": 64, "location": 300, "severity_label": 16}


def ingest(db, application_id: int, source: str, repo: str, sha: str, items: list[dict]) -> dict:
    """Idempotent per (source, rule, file, line). Findings of this source and repo not seen in this completed scan become no_longer_detected."""
    existing = {(f.source_id, f.ecosystem, f.component, f.version): f
                for f in db.query(Finding).filter_by(application_id=application_id, source=source, repository=repo)}
    seen, created, updated = set(), 0, 0
    t = now()
    for it in items:
        it = {k: (v[: LIMITS[k]] if k in LIMITS else v) for k, v in it.items()}  # a long tool value must never fail the whole scan
        key = (it["source_id"], it["ecosystem"], it["component"], it["version"])
        if key in seen:
            continue
        seen.add(key)
        f = existing.get(key)
        if f is not None and f.state == "false_positive":  # a person judged it: a scan never reopens it or gives it a rating again
            continue
        if f is None:
            db.add(Finding(application_id=application_id, source=source, repository=repo, commit_sha=sha, manifest_paths=it.get("manifest_paths") or [it["component"]],
                           first_seen=t, last_seen=t, observed_at=t, **{k: it[k] for k in ("source_id", "kind", "ecosystem", "component", "version", "title", "severity_label", "location")},
                           detail=it.get("detail", {}), **it.get("extra", {})))
            created += 1
        else:
            f.last_seen, f.observed_at, f.commit_sha, f.state, f.title, f.detail = t, t, sha, "open", it["title"], it.get("detail", {})
            for k, v in {**it.get("extra", {}), "severity_label": it["severity_label"], "location": it["location"]}.items():
                setattr(f, k, v)  # a source may re-rate or move a finding; scanner ingests pass no extras
            updated += 1
    gone = 0
    for key, f in existing.items():
        if key not in seen and f.state == "open":
            f.state = "no_longer_detected"
            gone += 1
    db.commit()
    return {"created": created, "updated": updated, "no_longer_detected": gone, "total": len(seen)}
