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

    cli.run_scan(Namespace(path=str(tmp_path), commit="HEAD", format="text", staged=False, message=None))
    assert "skipping intent check" in capsys.readouterr().err
