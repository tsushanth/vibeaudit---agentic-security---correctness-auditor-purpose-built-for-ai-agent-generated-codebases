"""Slopsquatting check: flags dependencies that don't exist on their registry.

AI coding agents sometimes hallucinate plausible-sounding package names.
This check reads every package.json / requirements.txt under --path
(skipping node_modules, .git, virtualenvs and __pycache__) and confirms
every dependency actually exists on npm / PyPI.
"""

import json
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


def _find_manifests(root, filename):
    """Yield (path, relative posix path) for each manifest, skipping vendored dirs."""
    for file_path in sorted(root.rglob(filename)):
        rel = file_path.relative_to(root)
        if any(part in _SKIP_DIRS for part in rel.parts):
            continue
        if file_path.is_file():
            yield file_path, rel.as_posix()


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

    for pkg_json, rel in _find_manifests(root, "package.json"):
        for name, exists in _lookup(_parse_package_json(pkg_json), npm_exists, npm_workers):
            if exists is None:
                unverified["npm"] = unverified.get("npm", 0) + 1
            elif not exists:
                findings.append(Finding(
                    category="hallucinated-package",
                    severity="high",
                    file=rel,
                    message=f'npm package "{name}" does not exist on the npm registry',
                ))

    for requirements_txt, rel in _find_manifests(root, "requirements.txt"):
        names = _parse_requirements_txt(requirements_txt)
        for name, exists in _lookup(names, pypi_exists, pypi_workers):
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
