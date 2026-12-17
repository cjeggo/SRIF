import os

from app import composeseed
from app.plan import validate

COMPOSE = """
services:
  pulsar:
    image: apachepulsar/pulsar:4.1.1
    platform: linux/amd64
    container_name: pulsar
    command: >
      /bin/bash -c "bin/apply-config-from-env.py conf/standalone.conf && bin/pulsar standalone"
    ports: ["6650:6650"]
    healthcheck:
      test: ["CMD-SHELL", "curl -fsS http://localhost:8080/admin/v2/brokers/standalone >/dev/null || exit 1"]
    environment:
      - PULSAR_EXTRA_OPTS=-Xms512m -Xmx512m
      - advertisedAddress=${PULSAR_HOST:-pulsar}
    volumes:
      - pulsar-data:/pulsar/data
  pulsar-init:
    image: apachepulsar/pulsar:4.1.1
    restart: "no"
    depends_on:
      pulsar: {condition: service_healthy}
    environment: {PULSAR_ADMIN_URL: "http://pulsar:8080"}
    volumes: ["./init-scripts/pulsar:/init-scripts:ro"]
    entrypoint: ["/bin/bash", "/init-scripts/create-namespaces.sh"]
  postgres:
    image: postgres:16
    environment: {KC_HEALTH_ENABLED: true, POSTGRES_DB: shop_portal, POSTGRES_USER: dev, POSTGRES_PASSWORD: devpass}
    volumes: ["pg-data:/var/lib/postgresql/data", "./init-scripts/postgres:/docker-entrypoint-initdb.d:ro", "../other-repo/x:/x", "/etc/passwd:/p"]
    healthcheck: {test: ["CMD-SHELL", "pg_isready -U dev -d shop_portal"]}
  keycloak:
    image: quay.io/keycloak/keycloak:26.8.2
    depends_on:
      postgres: {condition: service_healthy}
    user: root
    entrypoint: ["/keycloak-init/keycloak-entrypoint.sh"]
    command: start --import-realm --http-enabled=true
    volumes: ["./init-scripts/keycloak/config:/keycloak-init:ro"]
  backend:
    image: backend:local
    build: {context: ../backend}
    environment:
      SPRING_DATASOURCE_URL: jdbc:postgresql://postgres:5432/shop_portal
      DECISION_ENGINE_BASE_URL: ${DECISION_ENGINE_BASE_URL:-https://host.docker.internal:3005/api}
"""


def seed(tmp_path):
    os.makedirs(tmp_path / "local")
    (tmp_path / "local" / "docker-compose.yml").write_text(COMPOSE)
    return composeseed.load(str(tmp_path))


def test_the_team_compose_becomes_plan_services_and_setup(tmp_path):
    s = seed(tmp_path)
    assert set(s["services"]) == {"pulsar", "postgres", "keycloak"}  # the one-shot initialiser and the built backend are not services
    pu = s["services"]["pulsar"]
    assert pu["command"][:2] == ["/bin/bash", "-c"] and pu["env"]["advertisedAddress"] == "pulsar" and pu["healthcheck"][:2] == ["/bin/sh", "-c"]
    assert pu["files"] == [{"from": "local/init-scripts/pulsar", "to": "/init-scripts"}]  # the initialiser's files go to the service its script runs in
    assert s["setup"] == [{"service": "pulsar", "command": ["env", "PULSAR_ADMIN_URL=http://pulsar:8080", "/bin/bash", "/init-scripts/create-namespaces.sh"]}]
    assert s["services"]["postgres"]["env"]["KC_HEALTH_ENABLED"] == "true"  # a YAML boolean is the word compose passes, not Python's True
    assert s["services"]["postgres"]["files"] == [{"from": "local/init-scripts/postgres", "to": "/docker-entrypoint-initdb.d"}]  # named volume, other repo and host path dropped
    kc = s["services"]["keycloak"]
    assert kc["depends_on"] == ["postgres"] and kc["user"] == "root" and kc["entrypoint"] == ["/keycloak-init/keycloak-entrypoint.sh"] and kc["command"] == ["start", "--import-realm", "--http-enabled=true"]
    assert s["builds"]["backend"]["DECISION_ENGINE_BASE_URL"] == "https://host.docker.internal:3005/api"
    assert "pulsar" in composeseed.text_for(s) and "SPRING_DATASOURCE_URL" in composeseed.text_for(s)


def test_pin_replaces_the_models_version_of_a_team_service_and_its_setup(tmp_path):
    s = seed(tmp_path)
    model = {"app": {"build": {"dockerfile": "Dockerfile"}, "port": 8082, "depends_on": ["pulsar", "mine"]},
             "services": [{"name": "pulsar", "image": "apachepulsar/pulsar:latest", "command": []}, {"name": "mine", "image": "postgres:16"}],
             "setup": [{"service": "pulsar", "command": ["bin/pulsar-admin", "namespaces", "create", "x"]}, {"service": "mine", "command": ["psql", "-c", "select 1"]}]}
    out, notes = composeseed.pin(model, s)
    assert out["services"][0]["image"] == "apachepulsar/pulsar:4.1.1" and out["services"][1] == model["services"][1] and len(notes) == 1
    assert [st["service"] for st in out["setup"]] == ["mine", "pulsar"] and "bin/pulsar-admin" not in str(out["setup"])
    assert model["services"][0]["image"].endswith("latest")  # the model's plan itself is not changed
    p, errs = validate(out)
    assert errs == [], errs  # what the translator makes is accepted by the controller's own rules
    assert composeseed.pin({"services": [{"name": "other", "image": "postgres:16"}]}, s)[1] == [] and composeseed.pin(model, {})[1] == []


def test_not_a_compose_file_is_ignored(tmp_path):
    os.makedirs(tmp_path / "docs")
    (tmp_path / "docs" / "docker-compose.yml").write_text("just: text")
    assert composeseed.load(str(tmp_path)) == {} and composeseed.load(str(tmp_path / "nothing")) == {}


def test_pin_adds_what_a_team_service_waits_for(tmp_path):
    s = seed(tmp_path)
    out, notes = composeseed.pin({"services": [{"name": "keycloak", "image": "quay.io/keycloak/keycloak:26"}], "setup": []}, s)
    assert [x["name"] for x in out["services"]] == ["keycloak", "postgres"] and out["services"][1]["image"] == s["services"]["postgres"]["image"]
    assert any("postgres added" in n for n in notes)
