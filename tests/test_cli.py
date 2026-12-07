from vibeaudit import cli, git_utils
from vibeaudit.checks import iac, intent, packages, secrets


def _stub(monkeypatch, calls):
    for mod in (packages, secrets, iac):
        monkeypatch.setattr(mod, "check", lambda path: [])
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


def test_default_uses_commit(monkeypatch):
    calls = []
    _stub(monkeypatch, calls)
    assert cli.main(["scan"]) == 0
    assert calls == [("commit msg", "COMMIT DIFF")]
