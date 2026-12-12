from app.gitlab_vulns import merge, to_item

DEP = {"id": "gid://gitlab/Vulnerability/1", "title": "Deserialization of Untrusted Data", "description": "d", "solution": "Upgrade to 1.4.16", "severity": "CRITICAL",
       "reportType": "DEPENDENCY_SCANNING", "webUrl": "https://gitlab.com/x/-/security/vulnerabilities/1", "scanner": {"name": "gemnasium-maven"},
       "project": {"fullPath": "g/p"}, "identifiers": [{"externalType": "ghsa", "externalId": "GHSA-x"}, {"externalType": "cve", "externalId": "CVE-2021-21344"}, {"externalType": "gemnasium", "externalId": "uuid"}],
       "location": {"file": "pom.xml", "dependency": {"package": {"name": "com.thoughtworks.xstream/xstream"}, "version": "1.3.1"}}}


def test_dependency():
    it = to_item(DEP)
    assert (it["kind"], it["source_id"], it["ecosystem"], it["component"], it["version"]) == ("dependency", "CVE-2021-21344", "Maven", "com.thoughtworks.xstream:xstream", "1.3.1")
    assert it["extra"] == {"cve_id": "CVE-2021-21344", "vuln_ids": ["GHSA-x", "CVE-2021-21344"]} and it["manifest_paths"] == ["pom.xml"] and it["severity_label"] == "CRITICAL"
    assert it["detail"]["fix"] == "Upgrade to 1.4.16"


def test_code_container_and_unknown():
    sast = {**DEP, "reportType": "SAST", "severity": "UNKNOWN", "identifiers": [{"externalType": "semgrep_id", "externalId": "rules.java.x"}], "location": {"file": "a/B.java", "startLine": 7}}
    it = to_item(sast)
    assert (it["kind"], it["source_id"], it["location"], it["version"], it["severity_label"]) == ("code", "rules.java.x", "a/B.java:7", "L7", "")
    ctr = {**DEP, "reportType": "CONTAINER_SCANNING", "location": {"image": "reg/app:1", "dependency": {"package": {"name": "openssl"}, "version": "3.0"}}}
    c = to_item(ctr)
    assert (c["kind"], c["ecosystem"], c["component"], c["location"], c["manifest_paths"]) == ("container", "container", "openssl", "reg/app:1", [])
    assert to_item({**DEP, "reportType": "COVERAGE_FUZZING"}) is None


def test_merge_same_cve_in_two_manifests():
    a, b = to_item(DEP), to_item({**DEP, "id": "gid://gitlab/Vulnerability/2", "location": {"file": "sub/pom.xml", "dependency": {"package": {"name": "com.thoughtworks.xstream/xstream"}, "version": "1.3.1"}}})
    m = merge([a, b])
    assert len(m) == 1 and m[0]["manifest_paths"] == ["pom.xml", "sub/pom.xml"] and m[0]["location"] == "pom.xml, sub/pom.xml"


def test_ecosystem_from_manifest():
    gradle = {**DEP, "scanner": {"name": "GitLab SBoM Vulnerability Scanner"}, "location": {"file": "build.gradle.kts", "dependency": {"package": {"name": "io.netty/netty-handler"}, "version": "4.1.138.Final"}}}
    it = to_item(gradle)
    assert (it["ecosystem"], it["component"]) == ("Maven", "io.netty:netty-handler")  # same key as the pom.xml and SRIF's own match
    pnpm = {**DEP, "scanner": {"name": "Gemnasium"}, "location": {"file": "pnpm-lock.yaml", "dependency": {"package": {"name": "@scope/pkg"}, "version": "1"}}}
    assert (to_item(pnpm)["ecosystem"], to_item(pnpm)["component"]) == ("npm", "@scope/pkg")  # the slash in an npm scope is not a Maven group separator
    assert to_item({**gradle, "location": {"file": "weird.lock", "dependency": {"package": {"name": "a"}, "version": "1"}}})["ecosystem"] == "dependency"


if __name__ == "__main__":
    test_dependency(); test_code_container_and_unknown(); test_merge_same_cve_in_two_manifests(); test_ecosystem_from_manifest(); print("ok")
