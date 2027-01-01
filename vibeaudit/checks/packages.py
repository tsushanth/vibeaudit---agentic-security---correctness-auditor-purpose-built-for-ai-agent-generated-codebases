"""Slopsquatting check: flags dependencies that don't exist on their registry.

AI coding agents sometimes hallucinate plausible-sounding package names.
This check reads every package.json / requirements.txt / pyproject.toml
([project] dependencies and optional-dependencies) under --path
(skipping node_modules, .git, virtualenvs and __pycache__) and confirms
every dependency actually exists on npm / PyPI. It also flags names one typo
away from a very popular package (possible typosquats), without any network
call.
"""

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..report import Finding
from .secrets import _SKIP_DIRS

NPM_REGISTRY = "https://registry.npmjs.org/{name}"
PYPI_REGISTRY = "https://pypi.org/pypi/{name}/json"
_MAX_WORKERS = 8  # caps concurrent registry requests to stay clear of rate limits

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")


# Lookup helpers return True/False for a definite answer and None when the
# registry couldn't be reached or gave an inconclusive response.
def _npm_exists(name):
    url = NPM_REGISTRY.format(name=urllib.parse.quote(name))
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return None  # inconclusive response
    except Exception:
        return None  # network unavailable


def _pypi_exists(name):
    url = PYPI_REGISTRY.format(name=urllib.parse.quote(name))
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return None
    except Exception:
        return None


POPULAR_NPM = (
    "react", "react-dom", "express", "lodash", "axios", "moment", "chalk",
    "commander", "debug", "dotenv", "typescript", "webpack", "babel-core",
    "eslint", "prettier", "jest", "mocha", "chai", "vue", "angular", "next",
    "nuxt", "svelte", "jquery", "underscore", "async", "request", "uuid",
    "yargs", "glob", "rimraf", "mkdirp", "minimist", "semver", "colors",
    "body-parser", "cors", "mongoose", "redux", "react-redux", "react-router",
    "socket.io", "node-fetch", "cross-env", "nodemon", "inquirer", "bluebird",
    "rxjs", "classnames", "styled-components", "tailwindcss", "vite",
)

POPULAR_PYPI = (
    "requests", "numpy", "pandas", "django", "flask", "scipy", "matplotlib",
    "boto3", "botocore", "urllib3", "setuptools", "certifi", "idna", "six",
    "python-dateutil", "pyyaml", "cryptography", "pytest", "jinja2", "click",
    "pillow", "sqlalchemy", "fastapi", "pydantic", "uvicorn", "aiohttp",
    "httpx", "beautifulsoup4", "lxml", "scikit-learn", "tensorflow", "torch",
    "keras", "selenium", "pymongo", "psycopg2", "redis", "celery", "gunicorn",
    "werkzeug", "openai", "anthropic", "transformers", "tqdm", "colorama",
    "packaging", "attrs", "protobuf", "grpcio", "paramiko", "simplejson",
)

_TYPOSQUAT_MIN_LEN = 5  # short names collide with legitimate packages too often

# Real, widely used packages that happen to sit one edit away from a popular
# name. They are never flagged as typosquats. Keep entries normalized.
KNOWN_LEGIT_NPM = frozenset({
    "preact",   # react
    "color",    # colors
    "tslint",   # eslint
})

KNOWN_LEGIT_PYPI = frozenset({
    "psycopg",  # psycopg2 (psycopg 3)
    "jinja",    # jinja2
    "scapy",    # scipy
})


def _normalize(name):
    return name.lower().replace("_", "-")


def _edit_distance(a, b):
    """Damerau-Levenshtein (optimal string alignment) distance."""
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[len(b)]


def _typosquat_finding(name, popular, file, registry, known_legit=frozenset()):
    """Return a Finding if `name` is one edit away from a popular package."""
    norm = _normalize(name)
    normalized = [_normalize(p) for p in popular]
    if len(norm) < _TYPOSQUAT_MIN_LEN or norm in normalized or norm in known_legit:
        return None
    for target, candidate in zip(popular, normalized):
        if abs(len(candidate) - len(norm)) <= 1 and _edit_distance(norm, candidate) == 1:
            return Finding(
                category="typosquat-suspect",
                severity="medium",
                file=file,
                message=f'{registry} package "{name}" is one typo away from popular '
                        f'package "{target}"; possible typosquat',
            )
    return None


# Specs that resolve outside the npm registry, so a registry 404 means nothing.
_NON_REGISTRY_PREFIXES = (
    "file:", "link:", "workspace:", "portal:",
    "git+", "git:", "github:", "gitlab:", "bitbucket:", "gist:",
    "http://", "https://",
    "./", "../", "~/", "/",
)


def _npm_target_name(name, spec):
    """Return the registry name to look up for a dependency, or None to skip it."""
    if not isinstance(spec, str):
        return name
    spec = spec.strip()
    if spec.startswith("npm:"):
        target = spec[4:]
        at = target.find("@", 1)  # index 1 skips the leading "@" of a scoped name
        return target[:at] if at != -1 else target
    if spec.startswith(_NON_REGISTRY_PREFIXES):
        return None
    if "/" in spec:  # owner/repo GitHub shorthand; semver ranges never contain "/"
        return None
    return name


def _parse_package_json(path):
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return []
    names = []
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, spec in (data.get(key) or {}).items():
            target = _npm_target_name(name, spec)
            if target:
                names.append(target)
    return names


# Python requirements that pip fetches from somewhere other than PyPI.
_NON_PYPI_RE = re.compile(
    r"""\s*(?:
        [A-Za-z][A-Za-z0-9+.\-]*:                # git+https:, file:, C: drive
      | [./~\\]                                  # ./path, ../path, /path, ~/path
      | [A-Za-z0-9_.\-]+/                        # libs/foo
      | [A-Za-z0-9_.\-]+\s*(?:\[[^\]]*\])?\s*@   # name @ url, name[extra] @ url
      | \S+\.(?:whl|zip|tgz|tar(?:\.\w+)?)(?:\[|\s|$)  # local wheel or archive
    )""",
    re.VERBOSE | re.IGNORECASE,
)


def _pypi_target_name(spec):
    """Return the PyPI name to look up for a requirement, or None to skip it."""
    spec = spec.split(";", 1)[0]  # drop environment markers
    if _NON_PYPI_RE.match(spec):
        return None
    match = _REQ_LINE_RE.match(spec)
    return match.group(1) if match else None


def _parse_requirements_txt(path):
    names = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        name = _pypi_target_name(line)
        if name:
            names.append(name)
    return names


def _parse_pyproject(path):
    """Return names from [project] dependencies and optional-dependencies.

    Needs the stdlib tomllib (Python 3.11+); returns [] without it or when
    the file is unreadable or malformed. [tool.poetry] tables are ignored.
    """
    try:
        import tomllib
    except ImportError:
        return []
    try:
        data = tomllib.loads(path.read_text())
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    project = data.get("project")
    if not isinstance(project, dict):
        return []
    specs = []
    deps = project.get("dependencies")
    if isinstance(deps, list):
        specs.extend(deps)
    optional = project.get("optional-dependencies")
    if isinstance(optional, dict):
        for group in optional.values():
            if isinstance(group, list):
                specs.extend(group)
    names = []
    for spec in specs:
        name = _pypi_target_name(spec) if isinstance(spec, str) else None
        if name:
            names.append(name)
    return names


def _find_manifests(root, filenames):
    """Return {filename: [(path, relative posix path), ...]} in sorted path order.

    Walks the tree once and prunes vendored dirs (_SKIP_DIRS) before
    descending, so node_modules/.venv/.git contents are never listed.
    """
    found = {name: [] for name in filenames}
    for dirpath, dirnames, files in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for name in filenames:
            if name in files:
                file_path = Path(dirpath) / name
                if file_path.is_file():
                    found[name].append(file_path)
    return {
        name: [(p, p.relative_to(root).as_posix()) for p in sorted(paths)]
        for name, paths in found.items()
    }


def _lookup(names, exists, max_workers):
    """Return (name, result) pairs for the deduplicated names, in first-seen order."""
    unique = list(dict.fromkeys(names))
    if max_workers > 1 and len(unique) > 1:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(unique))) as pool:
            results = list(pool.map(exists, unique))  # map keeps input order
    else:
        results = [exists(name) for name in unique]
    return list(zip(unique, results))


def _missing(names, exists, max_workers):
    """Return the names `exists` definitively rejects (False, not None), deduplicated."""
    return [name for name, ok in _lookup(names, exists, max_workers) if ok is False]


def check(path, npm_exists=None, pypi_exists=None):
    # Built-in registry lookups run concurrently; injected callables (tests)
    # run sequentially in order, so they need not be thread-safe.
    npm_workers = 1 if npm_exists else _MAX_WORKERS
    pypi_workers = 1 if pypi_exists else _MAX_WORKERS
    npm_exists = npm_exists or _npm_exists
    pypi_exists = pypi_exists or _pypi_exists
    root = Path(path)
    findings = []
    unverified = {}
    manifests = _find_manifests(
        root, ("package.json", "requirements.txt", "pyproject.toml")
    )

    for pkg_json, rel in manifests["package.json"]:
        for name, exists in _lookup(_parse_package_json(pkg_json), npm_exists, npm_workers):
            suspect = _typosquat_finding(
                name, POPULAR_NPM, rel, "npm", KNOWN_LEGIT_NPM
            )
            if suspect:
                findings.append(suspect)
            if exists is None:
                unverified["npm"] = unverified.get("npm", 0) + 1
            elif not exists:
                findings.append(Finding(
                    category="hallucinated-package",
                    severity="high",
                    file=rel,
                    message=f'npm package "{name}" does not exist on the npm registry',
                ))

    python_manifests = [
        (_parse_requirements_txt, entry) for entry in manifests["requirements.txt"]
    ] + [(_parse_pyproject, entry) for entry in manifests["pyproject.toml"]]
    for parse, (manifest, rel) in python_manifests:
        names = parse(manifest)
        for name, exists in _lookup(names, pypi_exists, pypi_workers):
            suspect = _typosquat_finding(
                name, POPULAR_PYPI, rel, "PyPI", KNOWN_LEGIT_PYPI
            )
            if suspect:
                findings.append(suspect)
            if exists is None:
                unverified["PyPI"] = unverified.get("PyPI", 0) + 1
            elif not exists:
                findings.append(Finding(
                    category="hallucinated-package",
                    severity="high",
                    file=rel,
                    message=f'PyPI package "{name}" does not exist on PyPI',
                ))

    if unverified:
        total = sum(unverified.values())
        detail = ", ".join(f"{n} on {registry}" for registry, n in unverified.items())
        noun = "dependency" if total == 1 else "dependencies"
        print(
            f"warning: could not verify {total} {noun} ({detail}); registry lookup "
            "failed, so the hallucinated-package check is incomplete",
            file=sys.stderr,
        )

    return findings
