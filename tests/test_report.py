import json

from vibeaudit.report import Finding, render_sarif


def test_sarif_structure_and_levels():
    findings = [
        Finding(category="secret", severity="high", file="src/app.py", message="AWS key", line=12),
        Finding(category="hallucinated-package", severity="low", file="requirements.txt", message="unknown pkg"),
    ]
    doc = json.loads(render_sarif(findings))

    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "vibeaudit"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert sorted(rule_ids) == ["hallucinated-package", "secret"]

    assert len(run["results"]) == 2
    for r in run["results"]:
        assert rule_ids[r["ruleIndex"]] == r["ruleId"]
    results = {r["ruleId"]: r for r in run["results"]}

    high = results["secret"]
    assert high["level"] == "error"
    assert high["message"]["text"] == "AWS key"
    loc = high["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/app.py"
    assert loc["region"]["startLine"] == 12

    low = results["hallucinated-package"]
    assert low["level"] == "note"
    assert "region" not in low["locations"][0]["physicalLocation"]


def test_sarif_empty():
    doc = json.loads(render_sarif([]))
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []
