"""Slopsquatting check: flags dependencies that don't exist on their registry.

AI coding agents sometimes hallucinate plausible-sounding package names.
This check reads package.json / requirements.txt and confirms every
dependency actually exists on npm / PyPI.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..report import Finding

NPM_REGISTRY = "https://registry.npmjs.org/{name}"
PYPI_REGISTRY = "https://pypi.org/pypi/{name}/json"
_MAX_WORKERS = 8  # caps concurrent registry requests to stay clear of rate limits

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")


def _npm_exists(name):
    url = NPM_REGISTRY.format(name=urllib.parse.quote(name))
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return True  # inconclusive response, don't report a false positive
    except Exception:
        return True  # network unavailable, don't report a false positive


def _pypi_exists(name):
    url = PYPI_REGISTRY.format(name=urllib.parse.quote(name))
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        return True
    except Exception:
        return True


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
    for key in ("dependencies", "devDependencies"):
        for name, spec in (data.get(key) or {}).items():
            target = _npm_target_name(name, spec)
            if target:
                names.append(target)
    return names


def _parse_requirements_txt(path):
    names = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = _REQ_LINE_RE.match(line)
        if match:
            names.append(match.group(1))
    return names


def _missing(names, exists, max_workers):
    """Return the names `exists` rejects, deduplicated, in first-seen order."""
    unique = list(dict.fromkeys(names))
    if max_workers > 1 and len(unique) > 1:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(unique))) as pool:
            results = list(pool.map(exists, unique))  # map keeps input order
    else:
        results = [exists(name) for name in unique]
    return [name for name, ok in zip(unique, results) if not ok]


def check(path, npm_exists=None, pypi_exists=None):
    # Built-in registry lookups run concurrently; injected callables (tests)
    # run sequentially in order, so they need not be thread-safe.
    npm_workers = 1 if npm_exists else _MAX_WORKERS
    pypi_workers = 1 if pypi_exists else _MAX_WORKERS
    npm_exists = npm_exists or _npm_exists
    pypi_exists = pypi_exists or _pypi_exists
    root = Path(path)
    findings = []

    pkg_json = root / "package.json"
    if pkg_json.is_file():
        for name in _missing(_parse_package_json(pkg_json), npm_exists, npm_workers):
            findings.append(Finding(
                category="hallucinated-package",
                severity="high",
                file="package.json",
                message=f'npm package "{name}" does not exist on the npm registry',
            ))

    requirements_txt = root / "requirements.txt"
    if requirements_txt.is_file():
        names = _parse_requirements_txt(requirements_txt)
        for name in _missing(names, pypi_exists, pypi_workers):
            findings.append(Finding(
                category="hallucinated-package",
                severity="high",
                file="requirements.txt",
                message=f'PyPI package "{name}" does not exist on PyPI',
            ))

    return findings
