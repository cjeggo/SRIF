# Making your application testable by SRIF: `.srif/plan.json` and the README

SRIF can build your application in a disposable sandbox (no way out, nothing live touched), start it with the services it needs, and have an AI tester attack it. A model tried to work out *how* to start real applications and could not do it reliably (more than a dozen runs on one application, each failing on something only the team knows). **You know how your application starts. Write it down once and SRIF uses it exactly.** A plan in the repository always wins over anything SRIF guesses.

## 1. The two files

1. **`.srif/plan.json`** in the repository root: what to build, what it needs, how to know it is up.
2. **A README section "Running locally"**: for people, and for SRIF's analysis when there is no plan. Answer these five questions:
   - How do I build it, **from source**, with only the repository (no CI-built jar copied in, no `./gradlew` or `./mvnw` download)?
   - Which services does it need to start (database, identity provider, message broker), and which versions?
   - Which environment variables does it need to start, with working values for a throwaway environment?
   - What must exist before it starts (database schema, identity realm and client, topics, seed users)?
   - Which URL answers when it is healthy, and which port does it listen on?

## 1a. The easiest path: a working `docker-compose.yml` in a supporting repository

If your team already has a local-development stack (a `docker-compose.yml` that starts the database, identity provider and broker), **add that repository to the application as a supporting repository** (Applications > supporting repositories). SRIF reads the compose file and uses *your* definitions for every supporting service it needs: image, environment, command, entrypoint, user, healthcheck, `depends_on`, the files you mount from the same repository, and one-shot init containers (they become setup steps). The AI planner then only decides which of those the application needs and writes the application's own build; it does not rewrite what you wrote. Keep the compose file self-contained and the init scripts in the same repository (a bind mount from outside the repository is ignored).

**Test accounts.** If the supporting repository also holds your identity provider's realm export (`*.json` or `*.json.template`, for example Keycloak realms with users and clients), SRIF gives the attacker those test users and clients, so it can log in and test the authenticated routes, tenant by tenant and role by role. Use throwaway dev passwords written literally in the file; a value that is a `${PLACEHOLDER}` is not given to anyone. The passwords are held in memory for the run and are masked out of the saved evidence.

## 2. Plan format

A plan is data, not commands. Anything not listed is rejected.

```json
{
  "app": {
    "build": {"dockerfile": "Dockerfile"},
    "port": 8080,
    "health_path": "/actuator/health",
    "env": {"SPRING_DATASOURCE_URL": "jdbc:postgresql://db:5432/app", "SPRING_DATASOURCE_USERNAME": "app", "SPRING_DATASOURCE_PASSWORD": "srif-db-password"},
    "depends_on": ["db", "keycloak"]
  },
  "services": [
    {"name": "db", "image": "postgres:16", "env": {"POSTGRES_USER": "app", "POSTGRES_PASSWORD": "srif-db-password", "POSTGRES_DB": "app"}, "healthcheck": ["pg_isready", "-U", "app"]},
    {"name": "keycloak", "image": "quay.io/keycloak/keycloak:26.0", "command": ["start-dev"], "healthcheck": ["bash", "-c", "exec 3<>/dev/tcp/localhost/8080"]}
  ],
  "setup": [
    {"service": "db", "command": ["psql", "-U", "app", "-d", "app", "-c", "CREATE SCHEMA IF NOT EXISTS read_model"]}
  ],
  "tests": [{"name": "health", "method": "GET", "path": "/actuator/health", "expect_status": 200}],
  "unknowns": ["Seed users are not created, so authenticated paths return 401."]
}
```

- **`siblings`**: other repositories of the same application (a backend behind a frontend). `{"name", "repository": "group/project", "build": {"dockerfile"}, "port", "env", "health_path", "depends_on"}`; at most 5.
- **`setup`**: runs once a supporting service is healthy, **before the application and siblings start**. Put schema, realm, client, topic and seed-user creation here.
- **Supporting service fields**: `name`, `image`, `env`, `healthcheck`, `command`, `entrypoint`, `user`, `depends_on` (other services of the plan only; a cycle is refused), and `files`: `[{"from": "<supporting repo>/<path>", "to": "/abs/path"}]`, copied INTO the service before it starts (never mounted from the host; `to` cannot be under /proc, /sys, /dev or a Docker socket; `from` must be inside a supporting repository you set on the application). A service that takes files is started once and its copied files survive.
- **Limits** (a plan over any is refused): siblings 5, services 10, files 20, setup 30, tests 30, env 50 per service.
- **Images**: supporting services come from an allow-list (Postgres, MySQL, MariaDB, Mongo, Redis, RabbitMQ, Kafka, Pulsar, SQL Server, MinIO, Keycloak). Base images and registries are allowed in Admin.

## 3. Rules that decided every failed run

- **Build from source in your Dockerfile.** A Dockerfile that only `COPY`s a jar built by CI cannot work here. Use a multi-stage build with the `gradle` or `maven` image; do not call `./gradlew` or `./mvnw` (the wrapper downloads from a host the sandbox cannot reach).
- **Healthchecks must be trivial**: `pg_isready`, `redis-cli ping`, a port check. Never log in, call `kcadm.sh` or seed data in a healthcheck; do that in `setup`.
- **A missing schema is a `setup` step**, not a datasource workaround.
- **Make start-up errors visible.** An application that exits with no output (no logback appender, only tracing spans) cannot be fixed by anyone. Log to the console; if you ship a `logback.xml`, make sure it has a console appender.
- **Seed a user.** Without a test account in the identity provider, almost every API path answers 401 and the test proves little. Create a realm, a client and one or two users in `setup`.
- **Throwaway secrets only.** Plans hold made-up passwords for a disposable sandbox. Never put a real credential in a plan. Private package registries are supplied to builds by SRIF.
- **Kafka**: use `apache/kafka` (single-node KRaft). The `bitnami/kafka` tags are gone.

- **A sibling SRIF cannot use** (it cannot be downloaded, has no build recipe, or its Dockerfile starts from a base image that is not allowed) is reported back to the planner, which drops or fixes it; a person is only asked when the attempts run out.

## 4. What SRIF does with the result

Issues the tester proves are kept per run (Findings > Sandbox DAST issues, ids `SBDAST-…`) with Strix's whole report, and linked to the application that owns the attacked service. The tester is also asked to try the application's existing open findings; what it says about each is code-checked and shown as the **Sandbox** rung of that finding's evidence ladder. A proven exploit raises the finding's own rating by one level.

Everything found is tagged as found against a **sandbox stand-in** (a made-up identity realm is not your real one), and "nothing found" is never "safe": it means this tester, this budget and this build found nothing.

Ask the security team if you want a worked example for your application; they will build the first plan with you.
