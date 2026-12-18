import os
import tempfile

import base64
import json

from app.executor import Env, gradle_init, maven_in_last_stage, maven_settings, mirror_credential, proxy_credential, proxy_ref, gradle_in_last_stage, gradle_properties, image_login, inject_gradle, package_credential
from app.prepare import cannot_build, prepare
from app.plan import dockerfile_images

CI_JAR_DF = """ARG RUNTIME_BASE_IMAGE=docker.io/library/eclipse-temurin:21-jre-alpine
# The jar is built by the CI job and copied in, so nothing here needs Gradle or a JDK.
FROM ${RUNTIME_BASE_IMAGE}
COPY build/libs/app-0.0.1-SNAPSHOT.jar app.jar
ENTRYPOINT ["java","-jar","app.jar"]
"""


def repo(files: dict) -> str:
    d = tempfile.mkdtemp()
    for name, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
        with open(os.path.join(d, name), "w") as fh:
            fh.write(text)
    return d


def test_comment_naming_gradle_is_not_a_gradle_build():
    assert "copies in a jar built elsewhere" in cannot_build(CI_JAR_DF, ["docker.io/library/*"])
    assert cannot_build("FROM gradle:8\nRUN gradle build\nCOPY build/libs/a.jar /a.jar\n", None) == ""


def test_generated_for_spring_boot_gradle_project():
    d = repo({"Dockerfile": CI_JAR_DF, "settings.gradle.kts": 'rootProject.name = "x"\n',
              "build.gradle.kts": 'plugins { id("org.springframework.boot") version "3.5.16"; java }\njava { sourceCompatibility = JavaVersion.VERSION_21 }\n',
              "gradle/wrapper/gradle-wrapper.properties": "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.14.3-bin.zip\n",
              "src/main/resources/application.yml": "server:\n  port: 9090\n"})
    plan, basis = prepare(d, ["docker.io/library/*"])
    text = open(os.path.join(d, plan["app"]["build"]["dockerfile"])).read()
    assert "Gradle project" in basis and plan["app"]["port"] == 9090
    assert dockerfile_images(text) == (["gradle:8.14.3-jdk21", "eclipse-temurin:21-jre"], [])
    assert "gradle --no-daemon -q bootJar -x test" in text and "services.gradle.org" not in text


def test_multi_project_is_left_alone():
    d = repo({"Dockerfile": CI_JAR_DF, "settings.gradle.kts": 'include("api", "worker")\n', "build.gradle.kts": "plugins { java }\n"})
    plan, _ = prepare(d, ["docker.io/library/*"])
    assert plan["app"]["build"]["dockerfile"] == "Dockerfile" and any("cannot be built" in u for u in plan["unknowns"])


def test_inject_into_gradle_stages_only():
    df = "FROM gradle:8-jdk21 AS build\nRUN gradle build\nFROM eclipse-temurin:21-jre\nCOPY --from=build /a.jar /a.jar\n"
    out, n = inject_gradle(df)
    assert n == 1 and out.startswith("FROM gradle:8-jdk21 AS build\nENV GRADLE_USER_HOME=/srif-gradle\nCOPY .srif-gradle.properties /srif-gradle/gradle.properties\nRUN gradle")
    assert out.count("GRADLE_USER_HOME") == 1
    assert inject_gradle("FROM gradle:8\nCOPY . .\n")[1] == 0  # the image name alone is not a Gradle build
    assert inject_gradle("FROM eclipse-temurin:21\nRUN ./gradlew bootJar\n")[1] == 1


def test_properties():
    p = gradle_properties("172.17.0.1", 3128, "e1", "s3cret")
    assert "systemProp.https.proxyHost=172.17.0.1" in p and "systemProp.https.proxyPassword=s3cret" in p and "systemProp.http.proxyPort=3128" in p


def test_credentials_stay_out_of_the_running_image():
    two = "FROM gradle:8 AS build\nRUN gradle build\nFROM eclipse-temurin:21-jre\nCOPY --from=build /a.jar /a.jar\n"
    one = "FROM gradle:8\nRUN gradle build\nENTRYPOINT [\"java\"]\n"
    assert not gradle_in_last_stage(two) and gradle_in_last_stage(one)
    assert "gitlabToken=glpat-x" in gradle_properties("h", 1, "u", "s", "glpat-x") and "gitlabToken" not in gradle_properties("h", 1, "u", "s")


def test_credential_choice_and_image_login():
    pkg = {"name": "ProductB packages", "kind": "gitlab", "host": "gitlab.com", "purpose": "packages", "username": "u1", "token": "tok-p"}
    img = {"name": "ProductB Images", "kind": "gitlab", "host": "registry.gitlab.com", "purpose": "images", "username": "u2", "token": "tok-i"}
    e = Env(id="x", label="", plan={}, credentials=[img, pkg])
    assert package_credential(e) == pkg
    assert image_login(Env(id="y", label="", plan={}, credentials=[pkg]), "registry.gitlab.com/my-org/a:1") is None  # the package token is not an image login
    assert image_login(Env(id="z", label="", plan={}, credentials=[img]), "eclipse-temurin:21-jre") is None  # Docker Hub: no credential, none sent
    e.say("token is tok-i and tok-p")
    assert "tok-" not in e.log and e.log.count("***") == 2


def test_dependency_proxy_routing():
    px = "gitlab.com/my-org/dependency_proxy/containers"
    assert proxy_ref("eclipse-temurin:21-jre", px) == px + "/eclipse-temurin:21-jre"
    assert proxy_ref("docker.io/library/node", px) == px + "/node:latest"
    assert proxy_ref("bitnami/kafka:3.7", px + "/") == px + "/bitnami/kafka:3.7"
    assert proxy_ref("node@sha256:abc", px) == px + "/node@sha256:abc"
    assert proxy_ref("registry.gitlab.com/my-org/product-a/app:1", px) is None  # only Docker Hub goes through the proxy
    conn = {"name": "GitLab dependency proxy", "kind": "gitlab", "host": "gitlab.com", "purpose": "images", "url": "https://" + px, "username": "u", "token": "t"}
    other = {"name": "Product-A Images", "kind": "gitlab", "host": "registry.gitlab.com", "purpose": "images", "url": "https://registry.gitlab.com", "username": "u", "token": "t2"}
    assert proxy_credential(Env(id="a", label="", plan={}, credentials=[other, conn])) == conn and proxy_credential(Env(id="b", label="", plan={}, credentials=[other])) is None


def test_public_libraries_through_the_gitlab_maven_proxy():
    mirror = {"name": "Maven Proxy", "kind": "gitlab", "host": "gitlab.com", "purpose": "packages", "url": "https://gitlab.com/api/v4/virtual_registries/packages/maven/2000586/", "username": "u", "token": "tok-m"}
    internal = {"name": "ProductB packages", "kind": "gitlab", "host": "gitlab.com", "purpose": "packages", "url": "https://gitlab.com/api/v4/groups/1/-/packages/maven/", "username": "u", "token": "tok-p"}
    e = Env(id="m", label="", plan={}, credentials=[internal, mirror])
    assert mirror_credential(e) == mirror and package_credential(e) == internal  # two different jobs: public libraries, and the product's own packages
    init = gradle_init(mirror["url"], "tok'm")
    assert "virtual_registries/packages/maven/2000586/" in init and "Deploy-Token" in init and "gradlePluginPortal()" in init and "tok\\'m" in init
    assert "repo.maven.apache.org" in init and "beforeSettings" in init
    out, n = inject_gradle("FROM gradle:8 AS b\nRUN gradle build\nFROM eclipse-temurin:21\n", init=True)
    assert n == 1 and "COPY .srif-gradle-init.gradle /srif-gradle/init.d/srif.gradle" in out
    assert ".srif-gradle-init" not in inject_gradle("FROM gradle:8 AS b\nRUN gradle build\n")[0]
    s = maven_settings("h", 1, "u", "p", (mirror["url"], "t<k"))
    assert "<mirrorOf>central</mirrorOf>" in s and "<name>Deploy-Token</name><value>t&lt;k</value>" in s and "<mirror>" not in maven_settings("h", 1, "u", "p")
    assert maven_in_last_stage("FROM maven:3\nRUN mvn package\n") and not maven_in_last_stage("FROM maven:3 AS b\nRUN mvn package\nFROM eclipse-temurin:21\n")


if __name__ == "__main__":
    test_comment_naming_gradle_is_not_a_gradle_build(); test_generated_for_spring_boot_gradle_project(); test_multi_project_is_left_alone()
    test_inject_into_gradle_stages_only(); test_properties(); test_credentials_stay_out_of_the_running_image(); test_credential_choice_and_image_login(); test_dependency_proxy_routing(); test_public_libraries_through_the_gitlab_maven_proxy(); print("ok")


def test_init_gives_project_declared_gitlab_repo_its_own_token():
    init = gradle_init("https://gitlab.com/api/v4/virtual_registries/packages/maven/1/", "m", [("https://gitlab.com/api/v4/projects/77117738/packages/maven/", "own")])
    assert "['https://gitlab.com/api/v4/projects/77117738/packages/maven/', 'own']" in init and "own[1]" in init
