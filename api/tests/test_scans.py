from app.scans import parse_semgrep, parse_trivy


def test_semgrep():
    d = {"results": [{"check_id": "java.lang.security.audit.xxe", "path": "src/A.java", "start": {"line": 12},
                      "extra": {"message": "XXE risk\nmore", "severity": "ERROR"}}]}
    f = parse_semgrep(d)[0]
    assert f["severity_label"] == "HIGH" and f["location"] == "src/A.java:12" and f["title"] == "XXE risk" and f["kind"] == "code"


def test_trivy_never_keeps_secret_value():
    d = {"Results": [{"Target": "config/app.properties", "Secrets": [{"RuleID": "aws-access-key-id", "Title": "AWS Access Key ID", "Severity": "CRITICAL",
                                                                      "StartLine": 3, "Match": "key=AKIAIOSFODNN7EXAMPLE", "Code": {"Lines": []}}]},
                      {"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS002", "AVDID": "AVD-DS-0002", "Title": "Image user should not be root",
                                                                       "Message": "Specify USER", "Severity": "HIGH", "CauseMetadata": {"StartLine": 1}}]}]}
    a, b = parse_trivy(d)
    assert "AKIA" not in str(a) and a["kind"] == "secret" and a["location"] == "config/app.properties:3"
    assert b["source_id"] == "AVD-DS-0002" and b["ecosystem"] == "iac" and b["severity_label"] == "HIGH"
    assert parse_trivy({"Results": None}) == []


if __name__ == "__main__":
    test_semgrep(); test_trivy_never_keeps_secret_value(); print("ok")
