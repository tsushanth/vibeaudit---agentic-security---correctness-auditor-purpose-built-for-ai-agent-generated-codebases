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
