from pathlib import Path

import pytest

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


# (file name, insecure line, safe line, expected message fragment)
_NEW_RULES = [
    ("a.tf", 'ipv6_cidr_blocks = ["::/0"]', 'ipv6_cidr_blocks = ["2001:db8::/32"]', "::/0"),
    ("a.tf", "publicly_accessible = true", "publicly_accessible = false", "publicly accessible"),
    ("p.yaml", "  hostNetwork: true", "  hostNetwork: false", "hostNetwork"),
    ("p.yaml", "  hostPID: true", "  hostPID: false", "hostPID"),
    ("p.yaml", "  allowPrivilegeEscalation: true", "  allowPrivilegeEscalation: false",
     "privilege escalation"),
]


def _write(tmp_path, name, line):
    prefix = "kind: Pod\nspec:\n" if name.endswith(".yaml") else 'resource "x" "y" {\n'
    (tmp_path / name).write_text(prefix + line + "\n")
    return prefix.count("\n") + 1


@pytest.mark.parametrize("name,bad,good,needle", _NEW_RULES)
def test_new_rule_flags_insecure_line(tmp_path, name, bad, good, needle):
    lineno = _write(tmp_path, name, bad)
    findings = iac.check(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert (f.category, f.severity, f.file, f.line) == ("iac", "high", name, lineno)
    assert needle in f.message


@pytest.mark.parametrize("name,bad,good,needle", _NEW_RULES)
def test_new_rule_skips_safe_line(tmp_path, name, bad, good, needle):
    _write(tmp_path, name, good)
    assert iac.check(tmp_path) == []


@pytest.mark.parametrize("name,bad,good,needle", _NEW_RULES)
def test_new_rule_respects_ignore_marker(tmp_path, name, bad, good, needle):
    _write(tmp_path, name, bad + "  # vibeaudit:ignore")
    assert iac.check(tmp_path) == []
    assert iac.suppressed_count == 1
