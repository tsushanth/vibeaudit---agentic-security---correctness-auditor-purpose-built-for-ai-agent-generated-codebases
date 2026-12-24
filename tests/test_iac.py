from pathlib import Path

from vibeaudit.checks import iac

FIXTURES = Path(__file__).parent.parent / "vibeaudit" / "fixtures"


def test_bad_commit_flags_open_sg_and_root_container():
    findings = iac.check(FIXTURES / "demo_bad_commit")
    messages = " ".join(f.message for f in findings)

    assert "0.0.0.0/0" in messages
    assert "public-read" in messages
    assert "runAsUser: 0" in messages
    assert "privileged mode" in messages
    assert len(findings) == 4


def test_ignore_marker_suppresses_iac_finding(tmp_path):
    line = 'cidr_blocks = ["0.0.0.0/0"]'
    (tmp_path / "a.tf").write_text(line + "  # vibeaudit:ignore\n")
    assert iac.check(tmp_path) == []
    assert iac.suppressed_count == 1

    (tmp_path / "a.tf").write_text(line + "\n")
    assert len(iac.check(tmp_path)) == 1
    assert iac.suppressed_count == 0


def test_vendored_and_binary_iac_files_are_skipped(tmp_path):
    line = 'cidr_blocks = ["0.0.0.0/0"]\n'
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "a.tf").write_text(line)
    (tmp_path / "b.tf").write_bytes(b"\0" + line.encode())
    (tmp_path / "c.tf").write_text(line)
    assert [f.file for f in iac.check(tmp_path)] == ["c.tf"]


def test_clean_commit_has_no_findings():
    findings = iac.check(FIXTURES / "demo_clean_commit")
    assert findings == []
