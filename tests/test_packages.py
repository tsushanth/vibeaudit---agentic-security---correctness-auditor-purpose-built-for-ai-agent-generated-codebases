import json
from pathlib import Path

import pytest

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


def test_nested_manifests_are_checked_and_node_modules_skipped(tmp_path):
    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text(
        json.dumps({"dependencies": {"vibeaudit-fake-front": "^1.0.0"}})
    )
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "requirements.txt").write_text("vibeaudit-fake-back==1.0\n")
    vendored = tmp_path / "frontend" / "node_modules" / "dep"
    vendored.mkdir(parents=True)
    (vendored / "package.json").write_text(
        json.dumps({"dependencies": {"vibeaudit-fake-vendored": "^1.0.0"}})
    )
    npm_looked_up, pypi_looked_up = [], []

    def npm_exists(name):
        npm_looked_up.append(name)
        return fake_npm_exists(name)

    def pypi_exists(name):
        pypi_looked_up.append(name)
        return fake_pypi_exists(name)

    findings = packages.check(tmp_path, npm_exists=npm_exists, pypi_exists=pypi_exists)

    assert npm_looked_up == ["vibeaudit-fake-front"]
    assert pypi_looked_up == ["vibeaudit-fake-back"]
    assert sorted(f.file for f in findings) == ["backend/requirements.txt", "frontend/package.json"]


def test_manifest_walk_prunes_skipped_dirs_before_descending(tmp_path, monkeypatch):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "package.json").write_text("{}")
    (tmp_path / "app" / "requirements.txt").write_text("")
    for skipped in ("node_modules", ".venv", ".git"):
        (tmp_path / "app" / skipped / "deep").mkdir(parents=True)
        (tmp_path / "app" / skipped / "deep" / "package.json").write_text("{}")
    visited = []
    real_walk = packages.os.walk

    def recording_walk(top, *args, **kwargs):
        for entry in real_walk(top, *args, **kwargs):
            visited.append(Path(entry[0]).relative_to(tmp_path).as_posix())
            yield entry

    monkeypatch.setattr(packages.os, "walk", recording_walk)
    manifests = packages._find_manifests(tmp_path, ("package.json", "requirements.txt"))

    assert sorted(visited) == [".", "app"]  # one pass, skipped dirs never entered
    assert [rel for _, rel in manifests["package.json"]] == ["app/package.json"]
    assert [rel for _, rel in manifests["requirements.txt"]] == ["app/requirements.txt"]


def test_duplicate_names_looked_up_once_and_findings_keep_manifest_order(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"zeta": "^1", "alpha": "^1", "dup-alias": "npm:zeta@1"},
        "devDependencies": {"mid": "^1", "alpha": "^2"},
    }))
    (tmp_path / "requirements.txt").write_text("zz\naa\nzz==1.0\n")
    npm_calls, pypi_calls = [], []

    def npm_exists(name):
        npm_calls.append(name)
        return False

    def pypi_exists(name):
        pypi_calls.append(name)
        return False

    findings = packages.check(tmp_path, npm_exists=npm_exists, pypi_exists=pypi_exists)
    assert npm_calls == ["zeta", "alpha", "mid"]
    assert pypi_calls == ["zz", "aa"]
    assert [f.message.split('"')[1] for f in findings] == ["zeta", "alpha", "mid", "zz", "aa"]


def test_peer_and_optional_dependencies_are_checked_once(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"real": "^1", "shared-ghost": "^1"},
        "peerDependencies": {"peer-ghost": "*", "shared-ghost": "^1"},
        "optionalDependencies": {"optional-ghost": "^2", "local": "file:../local"},
    }))
    npm_calls = []

    def npm_exists(name):
        npm_calls.append(name)
        return name == "real"

    findings = packages.check(tmp_path, npm_exists=npm_exists, pypi_exists=lambda n: True)
    assert npm_calls == ["real", "shared-ghost", "peer-ghost", "optional-ghost"]
    missing = [f for f in findings if f.category == "hallucinated-package"]
    assert [f.message.split('"')[1] for f in missing] == [
        "shared-ghost", "peer-ghost", "optional-ghost",
    ]


def test_pooled_lookups_run_concurrently_and_keep_input_order():
    import threading

    barrier = threading.Barrier(3, timeout=5)  # only passes if 3 lookups overlap

    def exists(name):
        barrier.wait()
        return name != "b"

    assert packages._missing(["a", "b", "c", "b"], exists, max_workers=8) == ["b"]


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


def _typosquat_findings(tmp_path, pkg_deps=None, requirements=None):
    if pkg_deps is not None:
        (tmp_path / "package.json").write_text(json.dumps({"dependencies": pkg_deps}))
    if requirements is not None:
        (tmp_path / "requirements.txt").write_text(requirements)
    findings = packages.check(
        tmp_path, npm_exists=lambda n: True, pypi_exists=lambda n: True
    )
    return [f for f in findings if f.category == "typosquat-suspect"]


def test_typosquat_flags_near_miss_pypi_name(tmp_path):
    findings = _typosquat_findings(tmp_path, requirements="reqeusts==2.31.0\n")
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].file == "requirements.txt"
    assert '"requests"' in findings[0].message


def test_typosquat_flags_near_miss_npm_name(tmp_path):
    findings = _typosquat_findings(tmp_path, pkg_deps={"expresss": "^4.0.0"})
    assert len(findings) == 1
    assert findings[0].file == "package.json"
    assert '"express"' in findings[0].message


def test_typosquat_ignores_exact_and_unrelated_names(tmp_path):
    findings = _typosquat_findings(
        tmp_path,
        pkg_deps={"express": "^4.0.0", "lodash": "^4.0.0", "zod": "^3.0.0"},
        requirements="requests\nflask\nPyYAML\nmy-internal-tool\n",
    )
    assert findings == []


def test_typosquat_allows_known_legitimate_near_neighbours(tmp_path):
    findings = _typosquat_findings(
        tmp_path,
        pkg_deps={"preact": "^10.0.0", "color": "^4.0.0", "tslint": "^6.0.0"},
        requirements="psycopg[binary]>=3.1\nJinja==1.2\nscapy\n",
    )
    assert findings == []


def test_typosquat_skips_short_names(tmp_path):
    # "vuex" is one edit from "vue" but too short to flag reliably.
    assert _typosquat_findings(tmp_path, pkg_deps={"vuex": "^4.0.0"}) == []


def test_pyproject_missing_packages_are_flagged(tmp_path):
    pytest.importorskip("tomllib")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\n'
        'dependencies = ["requests>=2", "fake-core-pkg ; python_version>\'3.8\'"]\n'
        "[project.optional-dependencies]\n"
        'dev = ["pytest", "fake_dev_pkg[extra]==1.0"]\n'
    )
    looked_up = []

    def pypi(name):
        looked_up.append(name)
        return fake_pypi_exists(name)

    findings = packages.check(tmp_path, npm_exists=fake_npm_exists, pypi_exists=pypi)
    assert looked_up == ["requests", "fake-core-pkg", "pytest", "fake_dev_pkg"]
    assert [(f.category, f.severity, f.file) for f in findings] == [
        ("hallucinated-package", "high", "pyproject.toml"),
        ("hallucinated-package", "high", "pyproject.toml"),
    ]
    assert '"fake-core-pkg"' in findings[0].message
    assert '"fake_dev_pkg"' in findings[1].message


def test_malformed_pyproject_is_ignored(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project\ndependencies = ["fake-pkg"\n')
    looked_up = []

    def pypi(name):
        looked_up.append(name)
        return False

    assert packages.check(tmp_path, npm_exists=fake_npm_exists, pypi_exists=pypi) == []
    assert looked_up == []


@pytest.mark.parametrize("manifest", ["requirements.txt", "pyproject.toml"])
def test_python_direct_references_are_not_looked_up(tmp_path, manifest):
    specs = [
        "git+https://example.com/acme/tool.git@main#egg=tool",
        "https://example.com/tool-1.0.tar.gz",
        "file:///opt/tool",
        "./libs/foo",
        "../foo",
        "/opt/foo",
        "libs/foo",
        "foo-1.0-py3-none-any.whl",
        "foo-1.0.tar.gz ; python_version > '3.8'",
        "mylib @ git+https://example.com/acme/mylib.git",
        "mylib[extra] @ https://example.com/mylib.zip ; python_version > '3.8'",
        "mylib@https://example.com/mylib.zip",
        # Similar-looking registry requirements are still checked.
        "requests[socks]>=2 ; python_version > '3.8'",
        "zope.interface~=6.0",
        "fake-pkg==1.0  # see https://example.com/a @ b.whl",
    ]
    if manifest == "pyproject.toml":
        pytest.importorskip("tomllib")
        # A JSON list of these strings is also a valid TOML array.
        text = f"[project]\ndependencies = {json.dumps(specs)}\n"
    else:
        text = "\n".join(specs) + "\n"
    (tmp_path / manifest).write_text(text)
    looked_up = []

    def pypi(name):
        looked_up.append(name)
        return name != "fake-pkg"

    findings = packages.check(tmp_path, npm_exists=fake_npm_exists, pypi_exists=pypi)
    assert looked_up == ["requests", "zope.interface", "fake-pkg"]
    assert [f.message for f in findings] == [
        'PyPI package "fake-pkg" does not exist on PyPI'
    ]
