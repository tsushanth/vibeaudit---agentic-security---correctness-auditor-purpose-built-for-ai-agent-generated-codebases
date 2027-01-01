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


def test_vendored_dirs_are_not_traversed(tmp_path, monkeypatch):
    for vendored in ("node_modules", ".venv"):
        (tmp_path / vendored / "pkg").mkdir(parents=True)
        (tmp_path / vendored / "pkg" / "a.py").write_text(f'T = "{_FAKE_GITHUB_TOKEN}"\n')
    (tmp_path / "app.py").write_text(f'T = "{_FAKE_GITHUB_TOKEN}"\n')

    walked = []
    real_walk = secrets.os.walk

    def recording_walk(top):
        for dirpath, dirnames, files in real_walk(top):
            walked.append(Path(dirpath))
            yield dirpath, dirnames, files

    monkeypatch.setattr(secrets.os, "walk", recording_walk)
    findings = secrets.check(tmp_path)
    assert [f.file for f in findings] == ["app.py"]
    assert walked == [tmp_path]


def test_binary_file_is_skipped(tmp_path):
    (tmp_path / "blob.bin").write_bytes(b"\0\1\2" + f'T = "{_FAKE_GITHUB_TOKEN}"\n'.encode())
    assert secrets.check(tmp_path) == []


def test_oversized_file_is_skipped(tmp_path):
    line = f'T = "{_FAKE_GITHUB_TOKEN}"\n'
    (tmp_path / "big.js").write_text(line + "x" * (secrets.MAX_FILE_BYTES + 1))
    (tmp_path / "small.js").write_text(line)
    assert [f.file for f in secrets.check(tmp_path)] == ["small.js"]


def test_clean_commit_has_no_findings():
    findings = secrets.check(FIXTURES / "demo_clean_commit")
    assert findings == []


# Dummy high-entropy value built at runtime so secret scanners don't flag it.
_FAKE_VALUE = "sk" + "A1b2C3d4E5f6" * 2


def test_prefixed_quoted_assignment_flagged(tmp_path):
    (tmp_path / "a.py").write_text(f'OPENAI_API_KEY = "{_FAKE_VALUE}"\nDB_PASSWORD="{_FAKE_VALUE}"\n')
    findings = secrets.check(tmp_path)
    assert [(f.line, f.severity) for f in findings] == [(1, "medium"), (2, "medium")]


def test_unquoted_env_line_flagged_only_in_env_files():
    line = f"SECRET_KEY={_FAKE_VALUE}"
    assert [f.severity for f in secrets._scan_line(line, ".env", 1, env_file=True)] == ["medium"]
    assert secrets._scan_line(line, "settings.py", 1, env_file=False) == []


def test_env_file_detection():
    for name in (".env", ".env.local", ".env.production"):
        assert secrets._is_env_file(Path(name))
    for name in (".env.example", ".env.sample", "settings.py", "env.txt"):
        assert not secrets._is_env_file(Path(name))


def test_names_describing_secrets_not_flagged():
    lines = [
        'TOKEN_URL = "https://oauth2.googleapis.com/token"',
        'PASSWORD_RESET_PATH = "/account/password/reset/confirm"',
        'SECRET_NAME = "prod-db-credentials-v2"',
        f'API_KEY_HEADER = "{_FAKE_VALUE}"',
    ]
    for line in lines:
        assert secrets._scan_line(line, "a.py", 1) == []
    assert secrets._scan_line(f"TOKEN_URL={_FAKE_VALUE}", ".env", 1, env_file=True) == []


def test_known_secret_suffix_still_flagged():
    line = f'CLIENT_SECRET_TOKEN = "{_FAKE_VALUE}"'
    assert [f.severity for f in secrets._scan_line(line, "a.py", 1)] == ["medium"]


def test_placeholder_values_ignored():
    assert secrets._scan_line("OPENAI_API_KEY=your_api_key_here_please", ".env", 1, env_file=True) == []
    assert secrets._scan_line('STRIPE_SECRET_KEY = "your_stripe_secret_key"', "a.py", 1) == []
