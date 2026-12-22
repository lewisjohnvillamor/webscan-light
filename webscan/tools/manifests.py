"""Parse dependency manifests into (ecosystem, name, version) tuples for OSV."""
from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from itertools import islice
from pathlib import Path

SKIP_DIRS = {"node_modules", ".git", "vendor", "venv", ".venv", "dist", "build", "__pycache__"}


def read_text(path: Path, max_bytes: int = 2_000_000) -> str | None:
    """Decoded file contents, or None if unreadable, binary or larger than ``max_bytes``."""
    try:
        if path.stat().st_size > max_bytes:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):  # PowerShell's "pip freeze > requirements.txt"
        return raw.decode("utf-16", "replace")
    if b"\x00" in raw[:1024]:
        return None
    return raw.decode("utf-8-sig", "replace")


def walk_files(base: Path) -> Iterator[Path]:
    """Files below ``base``, not descending into dependency and build directories."""
    for folder, dirs, names in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder, name)
            if path.is_file():
                yield path


def _json_dict(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _dict_items(value) -> list[tuple[str, dict]]:
    """The entries of a JSON object that are themselves objects."""
    return [(k, v) for k, v in value.items() if isinstance(v, dict)] if isinstance(value, dict) else []


def _pypi_req(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        # Extras are allowed; "==1.*" is a range, not a pinned version.
        m = re.match(r"^([\w.-]+)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([\w.+!-]+)(?![\w.*])", line, re.A)
        if m:
            out.append({"ecosystem": "PyPI", "name": m.group(1), "version": m.group(2)})
    return out


def _pipfile_lock(text: str) -> list[dict]:
    out = []
    data = _json_dict(text)
    for group in ("default", "develop"):
        for name, meta in _dict_items(data.get(group)):
            version = str(meta.get("version") or "").lstrip("=")
            if version:
                out.append({"ecosystem": "PyPI", "name": name, "version": version})
    return out


def _poetry_lock(text: str) -> list[dict]:
    out = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'name\s*=\s*"([^"]+)"', block)
        version = re.search(r'version\s*=\s*"([^"]+)"', block)
        if name and version:
            out.append({"ecosystem": "PyPI", "name": name.group(1), "version": version.group(1)})
    return out


def _npm_lock(text: str) -> list[dict]:
    out = []
    data = _json_dict(text)

    def add(name: str, version) -> None:
        # An alias is recorded as "npm:lodash@4.17.20"; git and file sources have no release version.
        alias = re.match(r"npm:(@?[^@]+)@(.+)$", str(version or ""))
        name, version = alias.groups() if alias else (name, str(version or ""))
        if name and version[:1].isdigit():
            out.append({"ecosystem": "npm", "name": name, "version": version})

    if isinstance(data.get("packages"), dict):  # lockfile v2/v3
        for path, meta in _dict_items(data["packages"]):
            if "node_modules/" in path and not meta.get("link"):  # the rest is the project's own code
                add(str(meta.get("name") or path.split("node_modules/")[-1]), meta.get("version"))
    else:  # v1
        def walk(deps) -> None:
            for name, meta in _dict_items(deps):
                add(name, meta.get("version"))
                walk(meta.get("dependencies"))
        walk(data.get("dependencies"))
    return out


def _yarn_lock(text: str) -> list[dict]:
    out = []
    current = None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            # name@range, with an optional alias: foo@npm:lodash@^4.0.0
            m = re.match(r'"?(@?[^@"]+)@(?:npm:(@?[^@",]+)@)?([^",]*)', line)
            local = m and m.group(3).startswith(("workspace:", "link:", "portal:", "file:"))
            current = (m.group(2) or m.group(1)) if m and not local else None
        elif current and re.match(r"\s+version\b", line):
            m = re.search(r'"?([0-9][^"\s]*)"?', line.split("version", 1)[1])
            if m:
                out.append({"ecosystem": "npm", "name": current, "version": m.group(1)})
                current = None
    return out


def _go_mod(text: str) -> list[dict]:
    required: list[tuple[str, str]] = []
    replaced: dict[str, tuple[str, tuple[str, str] | None]] = {}
    block = ""
    for line in text.splitlines():
        line = line.split("//")[0].replace('"', "").strip()
        opening = re.match(r"(\w+)\s*\($", line)
        if opening:
            block = opening.group(1)
            continue
        if line == ")":
            block = ""
            continue
        directive, _, rest = (block, "", line) if block else line.partition(" ")
        if directive == "require":
            m = re.match(r"(\S+)\s+v(\d\S*)$", rest.strip())
            if m:
                required.append((m.group(1), m.group(2)))
        elif directive == "replace":
            m = re.match(r"(\S+)(?:\s+v(\S+))?\s*=>\s*(\S+)(?:\s+v(\d\S*))?$", rest.strip())
            if m:
                old, old_version, new, new_version = m.groups()
                # Without a version the replacement is a local directory.
                replaced[old] = (old_version or "", (new, new_version) if new_version else None)
    out = []
    for name, version in required:
        only_version, target = replaced.get(name, ("", (name, version)))
        if only_version in ("", version):
            if target is None:
                continue
            name, version = target
        out.append({"ecosystem": "Go", "name": name, "version": version})
    return out


def _cargo_lock(text: str) -> list[dict]:
    out = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'name\s*=\s*"([^"]+)"', block)
        version = re.search(r'version\s*=\s*"([^"]+)"', block)
        if name and version:
            out.append({"ecosystem": "crates.io", "name": name.group(1), "version": version.group(1)})
    return out


def _composer_lock(text: str) -> list[dict]:
    out = []
    data = _json_dict(text)
    for group in ("packages", "packages-dev"):
        packages = data.get(group)
        for pkg in packages if isinstance(packages, list) else []:
            if not isinstance(pkg, dict):
                continue
            version = str(pkg.get("version") or "").lstrip("v")
            if pkg.get("name") and version:
                out.append({"ecosystem": "Packagist", "name": str(pkg["name"]), "version": version})
    return out


def _gemfile_lock(text: str) -> list[dict]:
    out = []
    # A dash starts the platform of a prebuilt gem: nokogiri (1.13.0-x86_64-linux).
    for m in re.finditer(r"^\s{4}([a-zA-Z0-9._-]+) \(([0-9][^)-]*)[^)]*\)", text, re.M):
        out.append({"ecosystem": "RubyGems", "name": m.group(1), "version": m.group(2)})
    return out


_PARSERS = {
    "requirements.txt": _pypi_req, "requirements-dev.txt": _pypi_req,
    "Pipfile.lock": _pipfile_lock, "poetry.lock": _poetry_lock,
    "package-lock.json": _npm_lock, "yarn.lock": _yarn_lock,
    "go.mod": _go_mod, "Cargo.lock": _cargo_lock,
    "composer.lock": _composer_lock, "Gemfile.lock": _gemfile_lock,
}


def _parser_for(path: Path):
    parser = _PARSERS.get(path.name)
    # Any *.txt that reads like pip requirements is fair game.
    if not parser and path.suffix == ".txt" and (
            "requirement" in path.name.lower() or path.parent.name == "requirements"):
        parser = _pypi_req
    return parser


def parse_file(path: Path) -> list[dict]:
    parser = _parser_for(path)
    text = read_text(path, max_bytes=50_000_000) if parser else None
    if not text:
        return []
    deps = parser(text)
    for dep in deps:
        dep["source"] = path.name
    return deps


def find_and_parse(root: str, max_files: int = 50) -> list[dict]:
    """Walk ``root`` (dir or file), parse every recognised manifest."""
    base = Path(root)
    files = [base] if base.is_file() else islice((p for p in walk_files(base) if _parser_for(p)), max_files)
    deps: list[dict] = []
    seen: set[tuple] = set()
    for path in files:
        for dep in parse_file(path):
            key = (dep["ecosystem"], dep["name"], dep["version"])
            if key not in seen:
                seen.add(key)
                deps.append(dep)
    return deps
