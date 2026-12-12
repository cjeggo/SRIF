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

- Automatic sync: on by default. Once a day the worker syncs each application with GitLab (inventory, GitLab findings, OSV refresh), one application at a time and at least 10 minutes apart, in a window starting at 01:00 UTC (6 hours). Start hour, window length and on/off are in Admin.

Secret settings are encrypted at rest with a key derived from `SECRET_KEY`. Rotating `SECRET_KEY` makes stored secrets unreadable, so they must be re-entered.

## Keys and secrets

Values live only in `.env` files (mode 600, never committed, never rsynced) and in Admin > Settings.

| Key | Where | Generate |
|---|---|---|
| `SECRET_KEY` | SRIF VM `.env` | `openssl rand -hex 32` (32+ chars). Signs login tokens and derives the key that encrypts Admin secrets. Keep it with DB backups; changing it makes stored secrets unreadable |
| `POSTGRES_PASSWORD` | SRIF VM `.env` | `openssl rand -hex 24`. Set before the first start; the DB volume keeps the old value |
| `DEMO_PASSWORD` | SRIF VM `.env` | `openssl rand -base64 18` (10+ chars). Shared password for the seeded demo users |
| `EXEC_TOKEN` | Execution VM `.env` **and** Admin > Settings > Dynamic assessment | `openssl rand -hex 32` (32+ chars). Bearer token for the executor on port 8090; compose refuses to start without it |
| SSH key | Admin Mac `~/.ssh/srif_vm`; public half in `authorized_keys` on both VMs | `ssh-keygen -t ed25519 -C srif-claude -f ~/.ssh/srif_vm -N ""`, then `ssh-copy-id -i ~/.ssh/srif_vm.pub srif@<vm-ip>` for each VM. Passphrase-less so deploys run unattended |
| GitLab token | Admin > Settings only | Fine-grained, read-only, created in GitLab |

Rotate `EXEC_TOKEN` by updating the execution VM `.env`, restarting the executor and pasting the new value in Admin. Do not copy `.env` between the two VMs. Full detail is in the vault note `SRIF - VM Runbook`, section "Keys and secrets".

## Tests

```sh
cd api && pip install -r requirements.txt && pytest
```

The tests also ship in the worker image.
