import os
import tempfile

from app.executor import gradle_properties, inject_gradle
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


if __name__ == "__main__":
    test_comment_naming_gradle_is_not_a_gradle_build(); test_generated_for_spring_boot_gradle_project(); test_multi_project_is_left_alone()
    test_inject_into_gradle_stages_only(); test_properties(); print("ok")
