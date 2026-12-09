# SRIF

Security risk and findings platform. It pulls vulnerability data from GitLab, runs scanners (Trivy, Semgrep) and Strix assessments through a worker, tracks findings against remediation deadlines, and raises Jira tickets and risk-register entries.

## Stack

- `api/`: FastAPI and SQLAlchemy on Postgres. Served under `/api`.
- `api/Dockerfile.worker`: background worker image. Scanners (Trivy, Semgrep) live only here.
- `web/`: React 18, TypeScript and Vite, served by nginx, which proxies `/api` to the API.
- `docker-compose.yml`: `db`, `api`, `worker`, `web`. The web UI is on port 8080.
- `docker-compose.executor.yml`: the executor, for a **separate execution VM only**. It mounts that VM's Docker socket and runs dynamic assessments in disposable sandboxes (`api/app/executor.py`).

## Run

```sh
cp .env.example .env     # set POSTGRES_PASSWORD, SECRET_KEY, DEMO_PASSWORD
docker compose up -d --build
```

Open http://localhost:8080. On an empty database, one demo user per role is seeded with `DEMO_PASSWORD`. Roles: `admin`, `security`, `cto_ciso`, `product_owner`, `eng_manager`.

## Configuration

Integrations and policy are set by an admin in the UI (Admin page). The order of precedence is UI, then environment variable, then default.

- GitLab: URL and read-only token (`GITLAB_URL`, `GITLAB_TOKEN`).
- Jira: base URL, email, token, default project, issue type, risk-register project.
- Remediation policy: days to fix by severity, for PCI-scope and other applications.
- Dynamic assessment: executor URL and token (same value as `EXEC_TOKEN` on the execution VM), and the internet package registries builds may reach (the GitLab host is always allowed).
- Strix: LLM model and key, concurrency, and budget and time caps per profile.

Secret settings are encrypted at rest with a key derived from `SECRET_KEY`. Rotating `SECRET_KEY` makes stored secrets unreadable, so they must be re-entered.

## Tests

```sh
cd api && pip install -r requirements.txt && pytest
```

The tests also ship in the worker image.
