import pytest

from vibeaudit import cli, git_utils, report
from vibeaudit.checks import iac, intent, packages, secrets


def _stub(monkeypatch, calls):
    for mod in (packages, secrets, iac):
        monkeypatch.setattr(mod, "check", lambda path: [])
    for mod in (secrets, iac):
        monkeypatch.setattr(mod, "suppressed_count", 0)
    monkeypatch.setattr(git_utils, "is_git_repo", lambda path: True)
    monkeypatch.setattr(git_utils, "get_staged_diff", lambda path: "STAGED DIFF")
    monkeypatch.setattr(git_utils, "get_commit_message", lambda c, p: "commit msg")
    monkeypatch.setattr(git_utils, "get_commit_diff", lambda c, p: "COMMIT DIFF")
    monkeypatch.setattr(intent, "check", lambda m, d: calls.append((m, d)) or [])


def test_staged_passes_staged_diff_to_intent(monkeypatch):
    calls = []
    _stub(monkeypatch, calls)
    assert cli.main(["scan", "--staged", "--message", "x"]) == 0
    assert calls == [("x", "STAGED DIFF")]


def test_staged_without_message_skips_intent(monkeypatch, capsys):
    calls = []
    _stub(monkeypatch, calls)
    assert cli.main(["scan", "--staged"]) == 0
    assert calls == []
    assert "skipping intent check" in capsys.readouterr().err


def test_suppressed_findings_reported_on_stderr(monkeypatch, capsys):
    _stub(monkeypatch, [])
    monkeypatch.setattr(secrets, "suppressed_count", 2)
    monkeypatch.setattr(iac, "suppressed_count", 1)
    assert cli.main(["scan"]) == 0
    assert "3 finding(s) suppressed by vibeaudit:ignore" in capsys.readouterr().err


def test_default_uses_commit(monkeypatch):
    calls = []
    _stub(monkeypatch, calls)
    assert cli.main(["scan"]) == 0
    assert calls == [("commit msg", "COMMIT DIFF")]


def _with_finding(monkeypatch, severity):
    _stub(monkeypatch, [])
    finding = report.Finding(category="secret", severity=severity, file="a.py", message="entropy match", line=1)
    monkeypatch.setattr(secrets, "check", lambda path: [finding])


def test_fail_on_high_ignores_medium_but_still_prints(monkeypatch, capsys):
    _with_finding(monkeypatch, "medium")
    assert cli.main(["scan", "--fail-on", "high"]) == 0
    assert "entropy match" in capsys.readouterr().out


def test_default_fails_on_any_finding(monkeypatch):
    _with_finding(monkeypatch, "medium")
    assert cli.main(["scan"]) == 1


def test_fail_on_high_fails_on_high(monkeypatch):
    _with_finding(monkeypatch, "high")
    assert cli.main(["scan", "--fail-on", "high"]) == 1


@pytest.mark.parametrize("fmt", ["text", "json"])
@pytest.mark.parametrize("name", ["missing", "file.py"])
def test_path_not_a_directory_exits_2(tmp_path, capsys, name, fmt):
    (tmp_path / "file.py").write_text("x = 1\n")
    path = str(tmp_path / name)
    assert cli.main(["scan", "--path", path, "--format", fmt]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert path in captured.err


def test_empty_directory_reports_no_findings(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(git_utils, "is_git_repo", lambda path: False)
    assert cli.main(["scan", "--path", str(tmp_path)]) == 0
    assert "No findings." in capsys.readouterr().out
