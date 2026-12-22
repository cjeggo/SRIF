# SRIF

**Security Risk and Findings platform.** SRIF collects vulnerability findings for a company's applications, works out which ones matter, and gathers evidence on whether each one can actually be exploited, so people fix the right things first and can show why.

> **Status: working prototype (MVP).** It runs end to end against real GitLab data and has been used on real applications, but it is not a hardened production service. See [Status and limits](#status-and-limits).

## What it does

1. **Collects findings** for each application from GitLab (inventory and its security findings), its own dependency check (OSV, with the CISA known-exploited list), and scanners it runs itself (Trivy for secrets and configuration, Semgrep for code). Duplicates across sources are tagged and can be hidden.
2. **Tracks them against remediation deadlines.** Days to fix depend on severity and on whether the application is in PCI scope. SRIF also works out when a vendor fix was released and whether a fix exists for what you consume.
3. **Groups them into a risk register**, with owners, decisions, controls and Jira tickets.
4. **Gathers evidence of exploitability**, in steps of increasing cost and strength (the *evidence ladder*, below). The Findings page shows the strongest evidence each finding has, and says plainly when a result is only "read, not confirmed".
5. **Keeps everything auditable**: who marked a false positive and why, which model said what, which run produced which evidence.

## How it works

### The evidence ladder

A scanner claims a finding. SRIF then tries to back it up or knock it down, cheapest step first, and stops as soon as the evidence is strong:

| Step | UI name | What happens | What it can say |
|---|---|---|---|
| 0 | the scanner | The claim | "A scanner reported this" |
| 1 | **Intelligent SAST** (whole repository) and **Targeted Intelligent SAST** (aimed at one finding) | A model reads the source, with the finding in hand, and must quote the code path it relied on. No build | An attack path exists or does not, in the code as it is. Reading cannot prove safety |
| 2 | **Sandbox DAST** | The application is built from source in a disposable sandbox with its supporting services, then attacked black box | The weakness behaves this way in an equivalent build |
| 3 | **External DAST** | A penetration test of the deployed system. Always started by a person | It worked, or did not, against the real system |

The headline for a finding is the result with the **most evidence**, not simply the highest step. A negative result is never shown as "safe". With *automatic evidence* switched on (Admin), new critical, high and known-exploited findings are queued and walked up the ladder on their own; step 3 is only ever suggested.

### Models

All model calls go through one gateway (`api/app/gateway.py`). Admins register model entries, approve each one for the kind of data it may see, choose which model does which task, and set per-assessment budgets (Admin > Models). Nothing is sent to a model that is not approved. See [Which model for which task](#which-model-for-which-task-suggested-kept-up-to-date-as-runs-accrue).

### Dynamic tests run on a separate machine

Building and attacking untrusted code never happens on the SRIF server. A separate **execution VM** runs an *executor* that builds the application in Docker, on a network with no route out, behind a proxy that only allows listed hosts. The SRIF side sends a plan (data, checked twice) and gets results and evidence back. Details are in [Dynamic assessment (DSARI)](#dynamic-assessment-dsari).

## Architecture

```
 browser ──► web (nginx, React) ──/api──► api (FastAPI) ──► db (Postgres)
                                           │
                    ┌──────────────────────┴───────────────┐
                    ▼                                      ▼
   workers: build lane, read lanes (x3),        GitLab, Jira, model providers
   tick (starts evidence runs; one process)     (via the gateway)
                    │  plan + source tarball, token-protected
                    ▼
   execution VM: executor ──► disposable sandboxes (no way out) ──► evidence
```

## Quick start (local, without dynamic tests)

You need Docker with Compose.

```sh
cp .env.example .env     # set POSTGRES_PASSWORD, SECRET_KEY, DEMO_PASSWORD (see "Keys and secrets")
docker compose up -d --build
```

Open http://localhost:8080 and sign in as one of the seeded demo users. The username is the role name (`admin`, `security`, `cto_ciso`, `product_owner`, `eng_manager`) and the password is `DEMO_PASSWORD`.

First steps, as `admin`:

1. **Admin > Settings:** enter the GitLab URL and a read-only token (see [GitLab tokens](#gitlab-tokens-four-kinds)). Jira is optional.
2. **Applications:** add a product and an application under it (name, criticality, exposure, data sensitivity) with its GitLab repository paths. SRIF reads the inventory and findings; a daily sync repeats this.
3. **Findings:** browse, filter and open a finding. The card shows the evidence ladder. **Risk register:** group findings into risks.
4. **Testing:** start Intelligent SAST, Sandbox DAST or External DAST runs by hand and read their logs and evidence. They need an approved model entry (Admin > Models), and Sandbox DAST and External DAST also need the execution VM below.

The pages: *Dashboard* (counts, false-positive rate by source), *Applications*, *Relationships* (graph), *Inventory*, *CVE impact*, *Findings*, *Risk register*, *Testing* (runs by kind, with logs and evidence), *Admin* (settings, users, models, registries).

## Deploying with the execution VM

Dynamic tests need two machines: the SRIF VM (this stack) and a separate execution VM.

- SRIF VM: `docker compose up -d --build`.
- Execution VM: copy `api/` and `docker-compose.executor.yml`, set `EXEC_TOKEN` in its `.env`, then `docker compose -f docker-compose.executor.yml up -d --build`. The executor mounts that machine's Docker socket, so run it **only** on a machine dedicated to this. Never run it on the SRIF VM.
- In Admin > Settings > Dynamic assessment, enter the executor's URL and the same `EXEC_TOKEN`.
- Changes to `executor.py` or `plan.py` take effect only after the execution VM is redeployed. Do that when the executor reports no running environments (`curl localhost:8090/health`).

Restarting the `worker` (build lane) kills runs it is executing; check Testing first.

## Making an application testable

Sandbox DAST works out how to build and start an application with a model, but it does much better with help. Add `.srif/plan.json` and a "Running locally" section to the repository, and list repositories that hold your local stack (compose files, database scripts) as supporting repositories on the application. If a repository has no database scripts, SRIF can generate a schema from JPA entities. See [docs/srif-plan-guide.md](docs/srif-plan-guide.md).

## Status and limits

- Builds are the weak point. Applications with private build dependencies, legacy toolchains or many services may not build in a sandbox, and evidence for them stops at reading the source.
- Evidence coverage is partial: on the last count about one in five findings that SRIF wants evidence for had any.
- Not built yet: remediation validation (testing a fix against a vulnerable baseline), GitLab merge-request integration, evidence export and retention policy, hard delete of applications (they are soft-deleted).
- Secrets live in `.env` and encrypted Admin settings. Models see source code only through approved entries and the allowed-hosts list.

## Repository layout

| Path | What is there |
|---|---|
| `api/app/` | FastAPI and SQLAlchemy. `worker.py` (job runner and lanes), `evidence.py` (evidence queue and the ladder's steps), `ladder.py` (verdicts), `executor.py` (runs on the execution VM), `plan.py` (plan format and controller), `gateway.py` (models), `schemainfer.py` (schema from JPA entities) |
| `api/srif_agent/` | Read-only agent loop used by planning helpers |
| `api/tests/` | Tests |
| `web/src/` | React 18, TypeScript, Vite |
| `docker-compose.yml` | `db`, `api`, `web`, and the workers (build lane, three read lanes, tick) |
| `docker-compose.executor.yml` | The executor, for the execution VM only |
| `docs/` | Guides for application teams |

## Dynamic assessment (DSARI)

The DSARI tab builds a repository on a separate execution VM, starts it with its supporting services in a disposable sandbox that has no way out, probes it, keeps the evidence and destroys it. Packages and images come from GitLab (private packages, a Maven proxy for public libraries, the container registry) through the executor's proxy; nothing is fetched from the internet directly. Before building, a model set in Admin > Models analyses the repository (what it needs, whether it can start alone) and writes the plan, which is checked by a deterministic controller and revised from the real failure up to three times. Other repositories of the same application are built beside it when needed. Every result carries a scope statement saying what was real and what was not. Setup: execution VM and executor (`docker-compose.executor.yml`, token in `EXEC_TOKEN`), registry connections in Admin > Registries, models in Admin > Models. Details: the vault notes `SRIF - Architecture (As Built)` section 8.1 and `SRIF - VM Runbook`.

## Configuration

Integrations and policy are set by an admin in the UI (Admin page). The order of precedence is UI, then environment variable, then default.

- GitLab: URL and read-only token (`GITLAB_URL`, `GITLAB_TOKEN`).
- Jira: base URL, email, token, default project, issue type, risk-register project.
- Remediation policy: days to fix by severity, for PCI-scope and other applications.
- Dynamic assessment: executor URL and token (same value as `EXEC_TOKEN` on the execution VM), and the internet package registries builds may reach (the GitLab host is always allowed).
- Models: credentials (one key per provider account), model entries with their approval, which model does which task, and the per-assessment budget (Admin > Models). Strix concurrency and its budget and time caps are at the bottom of that tab.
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
| GitLab token | Admin > Settings only | A group service account's access token (since 2026-12-18; personal tokens were retired), read-only, created in GitLab |

### Model API keys (Admin > Models)

| Key | Who creates it | Notes |
|---|---|---|
| **Claude API key** (SRIF's own steps; add it once as a credential, then pick it on the model) | Whoever administers the company's Anthropic Console organisation | Must be an API key from a Console organisation under commercial terms; an Enterprise seat alone does not give an API key. Ask the account team about zero data retention for that organisation. Entry: route *Claude API*, model `claude-sonnet-5-5` |
| **OpenRouter API key** (Strix and vulnerability work; one credential shared by all the OpenRouter models) | Whoever owns the company OpenRouter account | Set a spend limit on the key. In the account's privacy settings choose **ZDR only**, otherwise OpenRouter may still use its "Safety Retention" endpoints (CTO and CISO sign-off is conditional on zero data retention). One entry per model; list the hosting providers allowed for it (slug and EU or US), for example `mistral/nvfp4/eu` |

SRIF adds zero data retention, no data collection and the allowed-hosts list to every OpenRouter request itself, and passes the same block to Strix as `LLM_EXTRA_BODY`. An entry must be approved (who signed it off, which data it may receive) before anything can use it; changing its model or hosts cancels the approval.

### Which model for which task (suggested, kept up to date as runs accrue)

Setting: Admin > Models, "which model does which task". Numbers are from SRIF's own call log (2026-12-18, `model_calls`; cost is what the provider charged, "not ok" = refused, empty or timed out). They measure cost, volume and reliability of the call, **not** the quality of the answer: quality is judged by whether the plan builds or the claim is confirmed, and no model has had enough runs for that yet. Update this table when a model is swapped or a run settles a question.

| Task | Used now | Calls, cost, not ok | What we know | Suggestion |
|---|---|---|---|---|
| Sandbox plan (first plan and revisions) | GLM-5.3 (`srif_standard`) | GLM 228 calls $1.09, 3 not ok; Kimi 164 calls $6.70, 5 not ok; Claude 43 calls $3.19; Qwen 18 calls $0.09 | Kimi plan calls took 5 to 12 minutes and timed out, which is why GLM replaced it. Qwen's plans were very long (about 11k tokens out) and were not used after the early runs. GLM is about 1/8 of Kimi's cost per call. No model has yet produced a reliably building plan on its own: the layered failures (config, schema, ports) dominate | GLM-5.3. Retest Kimi only if plan quality, not speed, becomes the limit |
| Diagnostician (reads a failed attempt and the repository) | GLM-5.3 | GLM 195 calls $0.22; Kimi 83 calls $1.36, 1 not ok each | Both find the next layer of failure; GLM is far cheaper and faster, so attempts stay near 1.5 minutes of model time | GLM-5.3 |
| Analysis (can it start alone, what it needs) | GLM-5.3 (`srif_analyse`) | GLM 29 calls $0.06, 2 not ok; Kimi 17 calls $0.23, 4 not ok; Claude 22 calls $0.94; Qwen 9 calls $0.01 | Short JSON answer, any model can do it. Kimi refused or timed out most often. The answer differed between runs (run 134 vs 129): replaying the retained plan matters more than the model | GLM-5.3, or Qwen for cost |
| Config scout (reads support repos) | GLM-5.3 | GLM 120 calls $0.16; Kimi 7 calls $0.15 | No difference seen | GLM-5.3 |
| Attack and reasoning (Strix: quick, reason, review; External DAST; Sandbox DAST) | Qwen 4-35B | Strix cost is per run, not in the call log; runs record `config.model` since 2026-12-14 | Cheap, and fine for the code reviews so far (10 of 11 completed). Not yet compared against another model on the same target | Qwen. Try one run each with GLM and Kimi on a target with a known finding before changing |
| Exploit brief and conclusion, remediation dates, claim reconcile | Qwen / GLM | Qwen 320 remediation-date calls $0.06; Qwen exploit brief 11 and conclusion 8; GLM reconcile 12 | Short, structured, low stakes (code validates the quotes) | Qwen: cheapest that works |
| SRIF steps needing the strongest reading (reserve) | Claude Sonnet 5.5 | 65 calls $4.13 across plan and analyse | Highest cost per call; needs CISO cover for the data path on OpenRouter models, but Claude has its own approved route | Keep as the fallback when a provider limits or refuses |

Rule of thumb so far: the structured, repeated steps (diagnose, scout, analyse, reconcile, dates) do not need an expensive model, since the controller and code checks catch mistakes; the places a stronger model might pay off are the plan and the attack, and those are the two still unmeasured. To compare fairly, change one task's model at a time and note the run ids here.

### GitLab tokens (four kinds)

SRIF needs these from GitLab. Create each as described; all are read-only. Tokens go into SRIF's Admin screens (stored encrypted), never into `.env`, the repository or chat.

| Token | Who creates it | Needs | Scope | Where it goes in SRIF |
|---|---|---|---|---|
| **SRIF API token** (inventory, findings, repository download) | An Owner of the top group (`my-org`), who creates a **service account** there and a token for it, then adds the account as a member | Group service account token, scopes `read_api`, `read_repository`, `read_registry`; expires (the 2026-12-18 one on 2027-02-28: rotate before, paste the new value in Admin > Settings). The account must be a member of every group SRIF covers: **Developer** to read the vulnerability report (Reporter reads code and the API but sees **no vulnerabilities**: a sync would then mark every GitLab finding no longer detected), Reporter is enough for everything else | Admin > Settings > GitLab. URL is the raw `https://gitlab.com` |
| **Package deploy token, one per product** (private Maven and other packages for sandbox builds) | An Owner or Maintainer of the product's top group, e.g. `my-org/product-a`, `my-org/product-b` | A **group deploy token** (Group > Settings > Repository > Deploy tokens) | **`read_package_registry` only**. Set an expiry (90 days suggested) | Admin > Registries > Add registry: kind gitlab, product, used for *packages*, URL `https://gitlab.com/api/v4/groups/<group id>/-/packages/maven/`, user name and token from GitLab |
| **Image deploy token, one per product** (base images from the GitLab container registry) | Same people, same place | A second group deploy token (scopes cannot be edited after creation) | **`read_registry` only** | Admin > Registries > Add registry: kind gitlab, product, used for *images*, URL `https://registry.gitlab.com`. Then add the image path (for example `registry.gitlab.com/my-org/product-a/*`) to "Base images builds may start from" |
| **Virtual registry deploy token** (public Maven and Gradle libraries, cached by GitLab) | An Owner or Maintainer of the **top-level group** that owns the virtual registry (`my-org`) | A group deploy token on `my-org` itself (subgroup tokens get 404 there) | **`read_virtual_registry` only** | Admin > Registries > Add registry: kind gitlab, product blank (shared), used for *packages*, URL `https://gitlab.com/api/v4/virtual_registries/packages/maven/2000586/` (the *Maven Proxy*, upstream Maven Central). The container dependency proxy refused this token (403, tested 2026-12-12), so official base images come straight from Docker Hub |

Notes
- Press **Check** on a connection after saving: it asks the execution VM, the path builds really use. *connected* means the credentials are accepted.
- Use one token per product, not one for everything: a build's code can read any credential it is given, so a token should only reach that product's own packages and images.
- The GitLab group id is on the group's overview page ("Group ID"). A deploy token's user name is generated by GitLab (`gitlab+deploy-token-NNN`); the token value is shown once.
- Rotation: create the new token, edit the connection in Admin > Registries (the token field is blank to keep, or paste the new value), press Check, then revoke the old token in GitLab. Expiry is the usual reason a connection turns to *auth failed*.
- Where each is used: the package token goes to Gradle build stages as `gitlabToken` (the project's own internal packages); the image token is used by the executor for image pulls; the virtual registry token routes public Maven and Gradle libraries through GitLab's Maven Proxy instead of straight to Maven Central. Tokens are never given to the running application, only to build stages and pulls.

Rotate `EXEC_TOKEN` by updating the execution VM `.env`, restarting the executor and pasting the new value in Admin. Do not copy `.env` between the two VMs. Full detail is in the vault note `SRIF - VM Runbook`, section "Keys and secrets".

## Tests

```sh
cd api && pip install -r requirements.txt && pytest
```

The tests also ship in the worker image.
