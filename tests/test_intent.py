import sys
import types
from argparse import Namespace

import pytest

from vibeaudit import cli, git_utils
from vibeaudit.checks import intent

ITEM = '[{"file": "a.py", "line": 3, "message": "off by one"}]'


def test_plain_json():
    assert intent._parse_response(ITEM) == [
        {"file": "a.py", "line": 3, "message": "off by one"}
    ]


def test_empty_list_is_a_pass():
    assert intent._parse_response("[]") == []


@pytest.mark.parametrize("reply", [
    f"```json\n{ITEM}\n```",
    f"```\n{ITEM}\n```",
    f"Here are the issues I found:\n{ITEM}\nLet me know if you need more.",
    f"Sure [see below]:\n```json\n{ITEM}\n```",
])
def test_fenced_and_prose_wrapped(reply):
    items = intent._parse_response(reply)
    assert len(items) == 1
    assert items[0]["file"] == "a.py"


@pytest.mark.parametrize("reply", [
    "",
    "I could not find any problems.",
    "[not json",
    '{"file": "a.py"}',
    '["just a string"]',
])
def test_garbage_raises_skipped(reply):
    with pytest.raises(intent.IntentCheckSkipped):
        intent._parse_response(reply)


def _fake_anthropic(monkeypatch, reply):
    block = types.SimpleNamespace(type="text", text=reply)

    class FakeClient:
        def __init__(self, api_key):
            self.messages = self

        def create(self, **kwargs):
            return types.SimpleNamespace(content=[block])

    monkeypatch.setitem(sys.modules, "anthropic", types.SimpleNamespace(Anthropic=FakeClient))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")


def test_check_fenced_reply_yields_one_finding(monkeypatch):
    _fake_anthropic(monkeypatch, f"```json\n{ITEM}\n```")
    findings = intent.check("fix bug", "diff --git a/a.py b/a.py\n+x")
    assert len(findings) == 1
    assert findings[0].category == "intent"
    assert findings[0].file == "a.py"


def test_cli_warns_on_unparseable_reply(monkeypatch, tmp_path, capsys):
    _fake_anthropic(monkeypatch, "Looks fine to me!")
    monkeypatch.setattr(git_utils, "is_git_repo", lambda path: True)
    monkeypatch.setattr(git_utils, "get_commit_message", lambda c, p: "fix bug")
    monkeypatch.setattr(git_utils, "get_commit_diff", lambda c, p: "+x")

    cli.run_scan(Namespace(path=str(tmp_path), commit="HEAD", format="text", staged=False, message=None, base=None))
    assert "skipping intent check" in capsys.readouterr().err


class FakeAPIError(Exception):
    pass


class FakeRateLimitError(FakeAPIError):
    status_code = 429


def _failing_anthropic(monkeypatch, key):
    class FakeClient:
        def __init__(self, api_key):
            self.messages = self

        def create(self, **kwargs):
            raise FakeRateLimitError(f"rate limited for key {key}")

    monkeypatch.setitem(
        sys.modules, "anthropic",
        types.SimpleNamespace(Anthropic=FakeClient, APIError=FakeAPIError),
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)


def test_api_error_raises_skipped(monkeypatch):
    _failing_anthropic(monkeypatch, "test-key")
    with pytest.raises(intent.IntentCheckSkipped) as exc:
        intent.check("fix bug", "+x")
    assert "FakeRateLimitError" in str(exc.value)
    assert "429" in str(exc.value)


def test_cli_keeps_static_findings_on_api_error(monkeypatch, tmp_path, capsys):
    from vibeaudit.checks import iac, packages, secrets
    from vibeaudit.report import Finding

    key = "sk-" + "z" * 24
    _failing_anthropic(monkeypatch, key)
    static = Finding(category="secret", severity="high", file="a.py", line=1, message="leaked token")
    monkeypatch.setattr(packages, "check", lambda path: [])
    monkeypatch.setattr(secrets, "check", lambda path: [static])
    monkeypatch.setattr(iac, "check", lambda path: [])
    monkeypatch.setattr(secrets, "suppressed_count", 0)
    monkeypatch.setattr(iac, "suppressed_count", 0)
    monkeypatch.setattr(git_utils, "is_git_repo", lambda path: True)
    monkeypatch.setattr(git_utils, "get_commit_message", lambda c, p: "fix bug")
    monkeypatch.setattr(git_utils, "get_commit_diff", lambda c, p: "+x")

    code = cli.main(["scan", "--path", str(tmp_path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert "leaked token" in out
    assert "skipping intent check" in err
    assert "FakeRateLimitError" in err
    assert key not in err and key not in out
