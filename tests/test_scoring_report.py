import json

from secretscan.report import render
from secretscan.scanner import Scanner
from secretscan.scoring import grade

AWS = "AKIA" + "QYLPMN5HHWXKZ7RT"


def test_scoring_context(tmp_path):
    s = Scanner()
    prod = s.scan_text(f'k = "{AWS}"', "src/app.py")[0]
    test = s.scan_text(f'k = "{AWS}"', "tests/test_app.py")[0]
    from secretscan.scoring import score_finding
    assert score_finding(prod) > score_finding(test)
    assert grade(0) == "A" and grade(95) == "F"


def test_reports_render_and_escape():
    from secretscan.models import ScanResult
    s = Scanner()
    r = ScanResult(target="<script>x</script>", kind="path", findings=s.scan_text(f'k = "{AWS}"', "a.py")).finish()
    assert "<script>x" not in render(r, "html")
    assert json.loads(render(r, "json"))["summary"]["total"] == 1
    sarif = json.loads(render(r, "sarif"))
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"][0]["ruleId"] == "aws-access-key-id"
    assert "Remediation plan" in render(r, "md")
