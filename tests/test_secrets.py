from pathlib import Path

from vibeaudit.checks import secrets

FIXTURES = Path(__file__).parent.parent / "vibeaudit" / "fixtures"


def test_bad_commit_flags_hardcoded_aws_key():
    findings = secrets.check(FIXTURES / "demo_bad_commit")
    assert len(findings) == 1
    assert findings[0].category == "secret"
    assert findings[0].file == "app.py"
    assert "aws access key id" in findings[0].message


_FAKE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4" * 5  # dummy, built at runtime


def test_ignore_marker_suppresses_secret(tmp_path):
    (tmp_path / "a.py").write_text(f'TOKEN = "{_FAKE_GITHUB_TOKEN}"  # vibeaudit:ignore\n')
    assert secrets.check(tmp_path) == []
    assert secrets.suppressed_count == 1


def test_secret_without_marker_still_flagged(tmp_path):
    (tmp_path / "a.py").write_text(f'TOKEN = "{_FAKE_GITHUB_TOKEN}"\n')
    findings = secrets.check(tmp_path)
    assert [f.severity for f in findings] == ["high"]
    assert secrets.suppressed_count == 0


def test_clean_commit_has_no_findings():
    findings = secrets.check(FIXTURES / "demo_clean_commit")
    assert findings == []
