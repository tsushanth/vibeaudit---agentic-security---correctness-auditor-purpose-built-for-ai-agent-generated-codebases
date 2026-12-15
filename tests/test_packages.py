import json
from pathlib import Path

from vibeaudit.checks import packages

FIXTURES = Path(__file__).parent.parent / "vibeaudit" / "fixtures"


def fake_npm_exists(name):
    return "fake" not in name


def fake_pypi_exists(name):
    return "fake" not in name


def test_bad_commit_flags_hallucinated_packages():
    findings = packages.check(
        FIXTURES / "demo_bad_commit",
        npm_exists=fake_npm_exists,
        pypi_exists=fake_pypi_exists,
    )
    categories = {f.category for f in findings}
    assert categories == {"hallucinated-package"}

    messages = " ".join(f.message for f in findings)
    assert "vibeaudit-fake-pkg-3f9a21c8" in messages
    assert "vibeaudit-fake-pypkg-3f9a21c8" in messages
    assert len(findings) == 2


def test_clean_commit_has_no_findings():
    findings = packages.check(
        FIXTURES / "demo_clean_commit",
        npm_exists=fake_npm_exists,
        pypi_exists=fake_pypi_exists,
    )
    assert findings == []


def _check_package_json(tmp_path, deps):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": deps}))
    looked_up = []

    def npm_exists(name):
        looked_up.append(name)
        return False  # every lookup is a 404

    findings = packages.check(tmp_path, npm_exists=npm_exists)
    return looked_up, findings


def test_non_registry_specs_are_not_looked_up(tmp_path):
    looked_up, findings = _check_package_json(tmp_path, {
        "ws-pkg": "workspace:*",
        "local": "file:../local",
        "linked": "link:../linked",
        "gitdep": "git+https://example.com/org/repo.git",
        "ghdep": "github:org/repo",
        "shorthand": "org/repo#main",
        "tarball": "https://example.com/pkg.tgz",
    })
    assert looked_up == []
    assert findings == []


def test_npm_alias_looks_up_real_target(tmp_path):
    looked_up, findings = _check_package_json(tmp_path, {
        "foo": "npm:lodash@4",
        "bar": "npm:@scope/real@^1.0.0",
    })
    assert looked_up == ["lodash", "@scope/real"]
    assert len(findings) == 2


def test_semver_dependency_still_flagged_on_404(tmp_path):
    looked_up, findings = _check_package_json(tmp_path, {"made-up-pkg": "^1.2.3"})
    assert looked_up == ["made-up-pkg"]
    assert len(findings) == 1
    assert "made-up-pkg" in findings[0].message


def test_inconclusive_lookups_warn_without_findings(tmp_path, capsys):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "^1", "b": "^2"}}))
    (tmp_path / "requirements.txt").write_text("requests\n")
    findings = packages.check(
        tmp_path,
        npm_exists=lambda name: None,
        pypi_exists=lambda name: None,
    )
    assert findings == []
    err = capsys.readouterr().err
    assert err.count("warning:") == 1
    assert "could not verify 3 dependencies" in err
    assert "2 on npm" in err
    assert "1 on PyPI" in err


def test_no_warning_when_lookups_succeed(capsys):
    packages.check(
        FIXTURES / "demo_bad_commit",
        npm_exists=fake_npm_exists,
        pypi_exists=fake_pypi_exists,
    )
    assert capsys.readouterr().err == ""
