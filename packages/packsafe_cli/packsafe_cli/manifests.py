"""Manifest discovery for `audit`: what a project declares, honestly reported.

Scope (Phase 6 v1 + 6b lockfiles):
* Lockfiles take precedence in a directory: `uv.lock`, else `poetry.lock`,
  else `Pipfile.lock` — every registry package in the lock (direct AND
  transitive, exact resolved versions, multi-version aware) is analyzed.
  Non-registry sources (workspace/editable/git/file) become skipped entries.
  A corrupt lockfile (or one yielding zero registry packages) falls back
  to declarations below. Explicitly naming a lockfile audits just it.
* Otherwise `pyproject.toml` → `[project].dependencies` only, plus
  `requirements.txt`. Optional-dependencies and PEP 735 dependency-groups
  are NOT scanned — extra surfaces with their own semantics.
* `requirements.txt` → plain requirement lines, including recursive `-r`
  includes. Editable installs, direct URLs, and unparseable lines become
  *skipped* entries with reasons — never silently dropped, because a
  skipped dependency the user can't see looks exactly like a clean audit.

Version semantics: an exact `==x.y.z` pin analyzes that version. Anything
else analyzes the latest release and is *labeled* as such by the caller;
whether the analyzed version satisfies the declared specifier is checked
after analysis (see commands/audit.py) and flagged in the report. A proper
latest-satisfying resolver is a documented future enhancement, not faked here.
"""

from __future__ import annotations

import json
import logging
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DeclaredDependency:
    """One analyzable requirement as declared (name as written, spec as written)."""

    name: str
    canonical_name: str
    specifier: str  # "" when unpinned/any
    pinned_version: str | None  # exact ==x.y.z only (wildcards don't count)
    source: str  # manifest path as displayed to the user


@dataclass(frozen=True)
class SkippedDependency:
    """A declared requirement audit cannot analyze from the index — with why."""

    raw: str
    reason: str
    source: str


@dataclass
class DiscoveryResult:
    dependencies: list[DeclaredDependency] = field(default_factory=list)
    skipped: list[SkippedDependency] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # parse-level, fatal if nothing found
    manifests_found: list[Path] = field(default_factory=list)


def _pinned_version(specifier) -> str | None:
    """The exact version iff the specifier is a single non-wildcard `==`."""
    specs = list(specifier)
    if len(specs) != 1:
        return None
    spec = specs[0]
    if spec.operator == "==" and "*" not in spec.version:
        return spec.version
    return None


def _declared_from_requirement(
    req: Requirement, raw: str, source: str, result: DiscoveryResult
) -> None:
    """Classifies one parsed requirement into dependencies or skipped."""
    if req.url:
        result.skipped.append(
            SkippedDependency(
                raw=raw,
                reason="direct URL requirement — not an index package",
                source=source,
            )
        )
        return
    result.dependencies.append(
        DeclaredDependency(
            # Extras (`requests[security]`) are stripped by using req.name:
            # the base distribution is what gets analyzed.
            name=req.name,
            canonical_name=canonicalize_name(req.name),
            specifier=str(req.specifier),
            pinned_version=_pinned_version(req.specifier),
            source=source,
        )
    )


def _parse_requirement_line(
    line: str, source: str, result: DiscoveryResult
) -> None:
    raw = line.strip()
    if not raw:
        return
    # Strip pip hash continuations (`--hash=sha256:...` tokens) and trailing
    # comments. Hashes pin files, not versions — irrelevant to analysis.
    tokens = [tok for tok in raw.split() if not tok.startswith("--hash=")]
    cleaned = " ".join(tokens).split(" #", 1)[0].strip()
    if not cleaned:
        return
    try:
        req = Requirement(cleaned)
    except InvalidRequirement as e:
        result.skipped.append(
            SkippedDependency(raw=raw, reason=f"unparseable requirement ({e})", source=source)
        )
        return
    _declared_from_requirement(req, raw, source, result)


def _read_pyproject(path: Path, result: DiscoveryResult) -> None:
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        result.errors.append(f"{path}: {e}")
        return
    result.manifests_found.append(path)
    deps = data.get("project", {}).get("dependencies") or []
    for dep in deps:
        if not isinstance(dep, str):
            result.skipped.append(
                SkippedDependency(
                    raw=str(dep), reason="non-string dependency entry", source=str(path)
                )
            )
            continue
        _parse_requirement_line(dep, str(path), result)


def _read_requirements(
    path: Path, result: DiscoveryResult, visited: set[Path], depth: int = 0
) -> None:
    resolved = path.resolve()
    if resolved in visited:
        result.skipped.append(
            SkippedDependency(
                raw=str(path), reason="requirements include cycle", source=str(path)
            )
        )
        return
    visited.add(resolved)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as e:
        result.errors.append(f"{path}: {e}")
        return
    result.manifests_found.append(path)

    # Join backslash continuations first (pip hash blocks span lines).
    logical: list[str] = []
    buffer = ""
    for raw_line in text.splitlines():
        stripped = raw_line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        logical.append(buffer + stripped)
        buffer = ""
    if buffer:
        logical.append(buffer)

    for line in logical:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(("-r ", "--requirement ")):
            include = stripped.split(None, 1)[1].strip() if len(stripped.split(None, 1)) > 1 else ""
            include_path = (path.parent / include) if include else None
            if include_path is None or not include_path.is_file():
                result.skipped.append(
                    SkippedDependency(
                        raw=stripped,
                        reason=f"included requirements file not found: {include or '(empty)'}",
                        source=str(path),
                    )
                )
            elif depth < 5:
                _read_requirements(include_path, result, visited, depth + 1)
            else:
                result.skipped.append(
                    SkippedDependency(
                        raw=stripped, reason="requirements include nesting too deep", source=str(path)
                    )
                )
            continue
        if stripped.startswith(("-e ", "--editable")):
            result.skipped.append(
                SkippedDependency(
                    raw=stripped, reason="editable install — not an index package", source=str(path)
                )
            )
            continue
        if stripped.startswith("-"):
            # pip options (--index-url, --extra-index-url, --find-links, ...):
            # they affect resolution, not what gets analyzed. Skip quietly.
            logger.debug("audit discovery | ignoring pip option line: %s", stripped)
            continue
        _parse_requirement_line(stripped, str(path), result)

# ---------------------------------------------------------------------------
# Lockfiles (Phase 6b): exact resolved trees, transitive included.
# Priority order matters when a directory somehow contains several locks:
# first found wins, deterministically (uv is this stack's manager).
# ---------------------------------------------------------------------------

LOCKFILE_PRIORITY = ("uv.lock", "poetry.lock", "Pipfile.lock")


def _lock_dependency(name: str, version: str, path: Path, result: DiscoveryResult) -> None:
    result.dependencies.append(
        DeclaredDependency(
            name=name,
            canonical_name=canonicalize_name(name),
            specifier=f"=={version}",
            pinned_version=version,
            source=str(path),
        )
    )


def _read_uv_lock(path: Path, result: DiscoveryResult) -> bool:
    """uv.lock: [[package]] name/version/source/dependencies per resolved package."""
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        result.errors.append(f"{path}: {e}")
        return False
    result.manifests_found.append(path)
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
            result.skipped.append(
                SkippedDependency(raw=str(pkg)[:60], reason="unparseable uv.lock entry", source=str(path))
            )
            continue
        source = pkg.get("source") or {}
        kind = next(iter(source), "registry") if isinstance(source, dict) else "registry"
        label = f"{pkg['name']}=={pkg['version']}"
        if kind == "registry":
            _lock_dependency(pkg["name"], str(pkg["version"]), path, result)
        elif kind in ("editable", "virtual"):
            result.skipped.append(
                SkippedDependency(raw=label, reason=f"workspace member ({kind}) — the project itself", source=str(path))
            )
        else:
            result.skipped.append(
                SkippedDependency(raw=label, reason=f"non-registry source ({kind})", source=str(path))
            )
    return True


def _read_poetry_lock(path: Path, result: DiscoveryResult) -> bool:
    """poetry.lock: [[package]] name/version; absent source means PyPI."""
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        result.errors.append(f"{path}: {e}")
        return False
    result.manifests_found.append(path)
    for pkg in data.get("package") or []:
        if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
            result.skipped.append(
                SkippedDependency(raw=str(pkg)[:60], reason="unparseable poetry.lock entry", source=str(path))
            )
            continue
        source = pkg.get("source") or {}
        stype = source.get("type") if isinstance(source, dict) else None
        label = f"{pkg['name']}=={pkg['version']}"
        if stype is None:
            _lock_dependency(pkg["name"], str(pkg["version"]), path, result)
        else:
            result.skipped.append(
                SkippedDependency(raw=label, reason=f"non-PyPI source ({stype})", source=str(path))
            )
    return True


def _read_pipfile_lock(path: Path, result: DiscoveryResult) -> bool:
    """Pipfile.lock: JSON {default: {name: {version: "==x"}}, develop: {...}}."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        result.errors.append(f"{path}: {e}")
        return False
    result.manifests_found.append(path)
    for section in ("default", "develop"):
        entries = data.get(section) or {}
        if not isinstance(entries, dict):
            continue
        for name, meta in entries.items():
            version = str((meta or {}).get("version") or "").strip()
            if version.startswith("==") and "*" not in version:
                _lock_dependency(name, version[2:], path, result)
            elif version in ("", "*"):
                result.dependencies.append(
                    DeclaredDependency(
                        name=name,
                        canonical_name=canonicalize_name(name),
                        specifier="",
                        pinned_version=None,
                        source=str(path),
                    )
                )
            else:
                result.skipped.append(
                    SkippedDependency(
                        raw=f"{name}{version}",
                        reason=f"unpinned Pipfile.lock entry ({version or 'no version'})",
                        source=str(path),
                    )
                )
    return True


_LOCK_READERS = {
    "uv.lock": _read_uv_lock,
    "poetry.lock": _read_poetry_lock,
    "Pipfile.lock": _read_pipfile_lock,
}


def _dedupe_dependencies(
    result: DiscoveryResult, lock_sources: frozenset[str] = frozenset()
) -> None:
    """Dedupes declarations; lockfile entries stay distinct per version.

    Declarations: one entry per canonical name, an exact pin beats an
    unpinned duplicate. Lockfiles: (name, version) is the identity — a lock
    legitimately contains e.g. numpy 2.4.6 AND 2.5.3, and collapsing those
    would silently skip auditing one of them.
    """
    by_key: dict[tuple[str, str], DeclaredDependency] = {}
    order: list[tuple[str, str]] = []
    for dep in result.dependencies:
        if dep.source in lock_sources:
            key = (dep.canonical_name, dep.pinned_version or "")
            if key not in by_key:
                by_key[key] = dep
                order.append(key)
            continue
        key = (dep.canonical_name, "")
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = dep
            order.append(key)
        elif existing.pinned_version is None and dep.pinned_version is not None:
            by_key[key] = dep  # pin wins, position kept
    result.dependencies = [by_key[key] for key in order]


def discover(path: Path) -> DiscoveryResult:
    """Finds dependencies at `path` (project dir or manifest/lock file).

    Directory mode (the default cwd when no path is given): lockfiles win —
    uv.lock, else poetry.lock, else Pipfile.lock — and a usable lock
    replaces declarations entirely (exact resolved tree, transitive
    included). Corrupt/empty locks fall back to pyproject.toml +
    requirements.txt. File mode reads exactly the named file, lock or not.
    """
    result = DiscoveryResult()
    path = Path(path)
    lock_sources: set[str] = set()

    def _read_lock(lock_path: Path) -> bool:
        """Parses one lockfile; True iff it yielded analyzable packages."""
        before = len(result.dependencies)
        ok = _LOCK_READERS[lock_path.name](lock_path, result)
        if ok and len(result.dependencies) > before:
            lock_sources.add(str(lock_path))
            return True
        return False

    if path.is_file():
        if path.name in _LOCK_READERS:
            _read_lock(path)
            if not result.dependencies:
                result.errors.append(f"{path}: no registry packages found in lockfile")
        elif path.name == "pyproject.toml":
            _read_pyproject(path, result)
        elif "requirements" in path.name:
            _read_requirements(path, result, set())
        else:
            result.errors.append(
                f"{path}: unsupported manifest (expected pyproject.toml, "
                "requirements*.txt, uv.lock, poetry.lock, or Pipfile.lock)"
            )
    elif path.is_dir():
        found_any = False
        used_lock = False
        for lock_name in LOCKFILE_PRIORITY:
            lock_path = path / lock_name
            if lock_path.is_file():
                found_any = True
                used_lock = _read_lock(lock_path)
                break  # first lock by priority wins, usable or not
        if not used_lock:
            pyproject = path / "pyproject.toml"
            requirements = path / "requirements.txt"
            if pyproject.is_file():
                _read_pyproject(pyproject, result)
                found_any = True
            if requirements.is_file():
                _read_requirements(requirements, result, set())
                found_any = True
        if not found_any:
            result.errors.append(
                f"no lockfile (uv.lock/poetry.lock/Pipfile.lock), "
                f"pyproject.toml, or requirements.txt found in {path}"
            )
    else:
        result.errors.append(f"{path}: no such file or directory")

    _dedupe_dependencies(result, frozenset(lock_sources))
    logger.info(
        "audit discovery | path=%s manifests=%d deps=%d skipped=%d errors=%d",
        path,
        len(result.manifests_found),
        len(result.dependencies),
        len(result.skipped),
        len(result.errors),
    )
    return result
