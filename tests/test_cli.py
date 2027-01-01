import subprocess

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


def _git(repo, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
         "-c", "core.hooksPath=/dev/null", *args],
        cwd=repo, check=True, capture_output=True,
    )


def _commit(repo, name):
    (repo / name).write_text(name + "\n")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", f"add {name}")


def _branch_repo(repo):
    """`trunk` and `feature` diverge after one commit; feature has two commits of its own."""
    _git(repo, "init")
    _git(repo, "checkout", "-b", "trunk")
    _commit(repo, "root.txt")
    _git(repo, "checkout", "-b", "feature")
    _commit(repo, "one.txt")
    _commit(repo, "two.txt")
    _git(repo, "checkout", "trunk")
    _commit(repo, "trunk.txt")
    _git(repo, "checkout", "feature")


def _stub_keeping_git(monkeypatch, calls):
    """Like _stub, but with the real git helpers."""
    names = ("is_git_repo", "get_staged_diff", "get_commit_message", "get_commit_diff")
    real = {name: getattr(git_utils, name) for name in names}
    _stub(monkeypatch, calls)
    for name, func in real.items():
        monkeypatch.setattr(git_utils, name, func)


def test_base_covers_whole_branch(monkeypatch, tmp_path):
    calls = []
    _stub_keeping_git(monkeypatch, calls)
    _branch_repo(tmp_path)
    assert cli.main(["scan", "--path", str(tmp_path), "--base", "trunk"]) == 0
    [(message, diff)] = calls
    assert message.split("\n\n") == ["add one.txt", "add two.txt"]
    assert "+one.txt" in diff and "+two.txt" in diff
    assert "root.txt" not in diff and "trunk.txt" not in diff


def test_clean_merge_warns_without_base_and_is_covered_with_it(monkeypatch, tmp_path, capsys):
    calls = []
    _stub_keeping_git(monkeypatch, calls)
    _branch_repo(tmp_path)
    _git(tmp_path, "checkout", "trunk")
    _git(tmp_path, "merge", "--no-ff", "-m", "merge feature", "feature")
    assert cli.main(["scan", "--path", str(tmp_path)]) == 0
    assert "nothing to review" in capsys.readouterr().err
    calls.clear()
    assert cli.main(["scan", "--path", str(tmp_path), "--base", "HEAD^1"]) == 0
    assert "nothing to review" not in capsys.readouterr().err
    assert "merge feature" not in calls[0][0]
    assert "+one.txt" in calls[0][1] and "+two.txt" in calls[0][1]


@pytest.mark.parametrize("base", ["--base=no-such-ref", "--base=--output=pwned", "--base="])
def test_bad_base_skips_intent_but_static_checks_run(monkeypatch, tmp_path, capsys, base):
    calls = []
    _stub_keeping_git(monkeypatch, calls)
    _branch_repo(tmp_path)
    finding = report.Finding(category="secret", severity="high", file="a.py", message="entropy match", line=1)
    monkeypatch.setattr(secrets, "check", lambda path: [finding])
    assert cli.main(["scan", "--path", str(tmp_path), base]) == 1
    captured = capsys.readouterr()
    assert calls == []
    assert "skipping intent check" in captured.err
    assert "entropy match" in captured.out
    assert not list(tmp_path.glob("pwned*"))


def test_base_and_staged_are_mutually_exclusive(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["scan", "--base", "main", "--staged"])
    assert e.value.code == 2
    assert "not allowed with" in capsys.readouterr().err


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
