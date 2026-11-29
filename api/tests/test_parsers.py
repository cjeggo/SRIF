"""Run: python -m tests.test_parsers"""
from app.parsers import parse_package_lock, parse_pom, parse_requirements

POM = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.7.0</version></parent>
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
  </dependencies>
</project>"""


def test_pom():
    comps, unresolved = parse_pom(POM)
    assert ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") in comps
    assert ("Maven", "org.springframework.boot:spring-boot-starter-parent", "2.7.0") in comps
    assert unresolved == 1  # BOM-managed dep: not recorded


PARENT = """<project><groupId>com.x</groupId><artifactId>parent</artifactId><version>1</version>
  <properties><guava.version>18.0</guava.version><jackson.version>2.3.1</jackson.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>${guava.version}</version></dependency>
    <dependency><groupId>com.x</groupId><artifactId>bom</artifactId><version>9</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement></project>"""
BOM = """<project><properties><v>2.14.1</v></properties><dependencyManagement><dependencies>
  <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${v}</version></dependency>
</dependencies></dependencyManagement></project>"""
CHILD = """<project><parent><groupId>com.x</groupId><artifactId>parent</artifactId><version>1</version></parent>
  <properties><guava.version>19.0</guava.version></properties>
  <dependencies>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId></dependency>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId></dependency>
    <dependency><groupId>no.where</groupId><artifactId>missing</artifactId></dependency>
  </dependencies></project>"""


def test_parent_and_bom_resolution():
    def lookup(path, gav):  # path None = Central/BOM; otherwise in-repo relativePath
        return {("parent", None): (PARENT, None), ("bom", None): (BOM, None), ("parent", "child/pom.xml"): (PARENT, "pom.xml")}.get((gav["artifactId"], path))
    comps, unresolved = parse_pom(CHILD, "child/pom.xml", lookup)
    assert ("Maven", "com.google.guava:guava", "19.0") in comps  # child property overrides parent's
    assert ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") in comps  # from imported BOM
    assert unresolved == 1


def test_requirements():
    comps, unresolved = parse_requirements("requests==2.31.0\nflask>=2\n# c\nPyYAML[x]==5.3.1 ; python_version>'3'\n")
    assert comps == [("PyPI", "requests", "2.31.0"), ("PyPI", "PyYAML", "5.3.1")] and unresolved == 1


def test_lock():
    comps, _ = parse_package_lock('{"packages":{"":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"3.0.0"}}}')
    assert comps == [("npm", "@s/b", "3.0.0")]


def test_runtimes():
    from app.parsers import parse_runtimes as rt
    assert rt("Dockerfile", "FROM maven:3.9-eclipse-temurin-17 AS b\nFROM b\nFROM scratch") == [("Container image", "maven", "3.9-eclipse-temurin-17"), ("Runtime", "Java", "17")]
    assert rt("Dockerfile", "FROM registry.x.com/team/node:20-slim") == [("Container image", "team/node", "20-slim")]
    assert rt("Dockerfile", "FROM my-org/java6jdk\nFROM java:7") == [("Container image", "my-org/java6jdk", "latest"), ("Runtime", "Java", "6"), ("Container image", "java", "7"), ("Runtime", "Java", "7")]
    assert rt("pom.xml", "<project><properties><java.version>1.8</java.version></properties></project>") == [("Runtime", "Java", "8")]
    assert rt(".tool-versions", "java temurin-21.0.1\nnodejs 20.1.0") == [("Runtime", "Java", "21"), ("Runtime", "Node.js", "20.1.0")]
    assert rt(".gitlab-ci.yml", "j:\n  image: python:3.12") == [("Container image", "python", "3.12"), ("Runtime", "Python", "3.12")]


def test_eol():
    from app.eol import runtime_status as s
    assert s("Java", "6") == "end_of_life" and s("Java", "17") == "supported" and s("Java", "99") == "unknown" and s("Python", "3.9.1") == "end_of_life"


if __name__ == "__main__":
    test_eol();
    test_runtimes(); test_pom(); test_parent_and_bom_resolution(); test_requirements(); test_lock()
    print("ok")
