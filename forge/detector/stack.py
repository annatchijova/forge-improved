"""Confidence-scored, assumption-free repository stack detection."""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import tomllib
import ast
from fractions import Fraction
from collections import Counter
from pathlib import Path
from typing import Iterable

from forge.detector.imports import RESOLVED_SUFFIXES, resolved_references
from forge.languages import ANALYZED_EXTENSIONS, entry_point_names, is_framework_entry_point
from forge.models import Evidence, ModuleClass, ModuleRecord, StackFingerprint, TriageManifest

# Repository policy: agents audit authored application/source files only.
# Dependency trees, virtual environments, generated/build output, caches, and
# VCS metadata are never an audit scope. Manifests such as package.json and
# requirements.txt remain eligible because they describe the project.
SKIP_DIRS = {
    ".git", ".venv", "venv", ".tox", ".nox", ".eggs", "site-packages",
    "node_modules", "vendor", "third_party", "dependencies", "dependency",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".next", ".turbo",
    ".yarn", ".pnpm-store", "dist", "build", "target", "reportes",
    "resultados", "results", "artifacts", ".forge-results", "forge-run",
}
# Generic output-directory names that are also ordinary package names. They
# used to exclude any path containing them, at any depth, so an application
# package `target/` or `app/results/` imported by the entry point was never
# analyzed and was reported as build output (reproduced: 0 findings over an
# eval and a credential). Such a directory now excludes only when it is not
# a Python package; a Rust `target/` or a setuptools `build/` has no
# `__init__.py` at its root. Dependency trees and caches stay unconditional.
OUTPUT_DIR_NAMES = {"dist", "build", "target", "results", "resultados", "reportes", "artifacts", "dependencies", "dependency"}
SKIP_FILE_NAMES = {".gitignore"}
# The JSX/ESM/CJS spellings were previously absent, so a `.tsx` component was
# never triaged, never became CONNECTED_ALIVE, and was therefore never inside
# any detector's scope -- invisible rather than declared out of scope.
LANG_EXT = {
    ".py": "Python",
    ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".mts": "TypeScript", ".cts": "TypeScript",
    ".rs": "Rust", ".go": "Go", ".java": "Java",
    ".rb": "Ruby", ".rake": "Ruby", ".php": "PHP", ".phtml": "PHP",
    ".c": "C/C++", ".h": "C/C++", ".cpp": "C/C++", ".cc": "C/C++",
    ".cxx": "C/C++", ".hpp": "C/C++", ".hh": "C/C++", ".hxx": "C/C++",
    ".cs": "C#",
}

# Anything a language pack can analyse must also be triageable. A file that
# triage never classifies can never become CONNECTED_ALIVE, so no detector ever
# reaches it -- it is invisible rather than declared out of scope, which is the
# one outcome the coverage contract exists to prevent. Checked at import so a
# new pack cannot be registered without its extensions being triaged.
_UNTRIAGEABLE = ANALYZED_EXTENSIONS - set(LANG_EXT)
if _UNTRIAGEABLE:
    raise ValueError(
        "language packs claim extensions that triage cannot classify: "
        + ", ".join(sorted(_UNTRIAGEABLE))
    )
MANIFESTS = {
    "pyproject.toml": "Python", "setup.py": "Python", "requirements.txt": "Python", "Pipfile": "Python",
    "package.json": "Node.js", "Cargo.toml": "Rust", "go.mod": "Go", "pom.xml": "Java", "build.gradle": "Java", "Gemfile": "Ruby",
}
BUILD_FILES = {"Makefile": "Make", "CMakeLists.txt": "CMake", "Dockerfile": "Docker", "tox.ini": "tox", "pytest.ini": "pytest", "jest.config.js": "Jest"}
CI_MARKERS = (".github/workflows", ".gitlab-ci.yml", "Jenkinsfile", ".circleci")
GIT_PROBE_TIMEOUT_SECONDS = 5
GIT_HISTORY_TIMEOUT_SECONDS = 30
MAX_AUDIT_FILE_BYTES = 5 * 1024 * 1024


def discover_files(root: str | os.PathLike[str], include_excluded: bool = False) -> list[Path]:
    """Single filesystem walk shared by triage, coverage, and AST agents.

    ``include_excluded`` is only for coverage accounting, which must report
    policy exclusions rather than silently losing them.

    The result is sorted: ``Path.rglob`` yields entries in filesystem order,
    which varies across platforms and would make discovery order (and therefore
    finding order and the seal) non-deterministic. Sorting keeps the walk
    reproducible bit-for-bit.
    """
    base = Path(root)
    return sorted(p for p in base.rglob("*") if p.is_file() and (include_excluded or not is_excluded_by_policy(p, base)))


def _is_package_directory(root: Path, parts: tuple[str, ...], name: str) -> bool:
    return name in OUTPUT_DIR_NAMES and (Path(root).joinpath(*parts) / "__init__.py").is_file()


def resolves_outside(path: Path, root: str | os.PathLike[str]) -> bool:
    """Whether `path`, symlinks followed, lies outside the repository root.

    Covers a symlinked file and, on Pythons whose rglob follows directory
    symlinks, any file reached through a symlinked directory.
    """
    try:
        resolved, base = path.resolve(), Path(root).resolve()
    except (OSError, RuntimeError):
        return True
    return resolved != base and base not in resolved.parents


def is_excluded_by_policy(path: Path, root: Path) -> bool:
    """Return whether a path is outside the agent audit boundary."""
    return exclusion_reason(path, root) is not None


def exclusion_reason(path: Path, root: Path) -> str | None:
    """Return the declared reason a file is excluded before source parsing.

    Binary content, policy exclusions, and oversized files are materially
    different coverage boundaries.  Keep that distinction available to the
    runtime instead of flattening all three into ``excluded_by_policy``.
    """
    # Checked before anything reads the file: a symlink in the audited tree
    # that resolves outside it (`settings.py -> /home/user/.secret`) used to
    # be analyzed as repository source, copying host lines into sealed
    # evidence. Size and binary checks would already read the target.
    if resolves_outside(path, root):
        return "symlink_outside_repository"
    relative = path.relative_to(root)
    if path.name in SKIP_FILE_NAMES or any(
        part in SKIP_DIRS and not _is_package_directory(root, relative.parts[:index + 1], part)
        for index, part in enumerate(relative.parts)
    ):
        return "excluded_by_policy"
    if is_oversized_file(path):
        return "oversized_file"
    if is_binary_file(path):
        return "binary_file"
    return None


def is_oversized_file(path: Path, limit: int = MAX_AUDIT_FILE_BYTES) -> bool:
    """Keep very large artifacts out of all agents before content reads."""
    try:
        return path.stat().st_size > limit
    except OSError:
        # Accessibility is not a size classification.  Let the reader report
        # the distinct ``unreadable_file`` boundary.
        return False


def is_binary_file(path: Path, sample_size: int = 8192) -> bool:
    """Classify binary files with the stable NUL-byte heuristic.

    A UTF-8 decode of an arbitrary prefix is not a binary test: a valid
    multibyte character can straddle the sample boundary.  That previously
    excluded valid authored source (for example ``bridge.py`` in the Corvus
    stress test) before AST analysis.  Non-UTF-8 text is handled later as its
    own readable-source boundary, never silently relabeled as binary here.
    """
    try:
        with path.open("rb") as handle:
            sample = handle.read(sample_size)
    except OSError:
        # Accessibility is not a binary-content signal.  The later text read
        # records this as ``unreadable_file`` rather than disguising it.
        return False
    if not sample:
        return False
    return b"\x00" in sample

def _files(root: Path) -> list[Path]:
    return discover_files(root)


def _evidence(kind: str, source: str, detail: str) -> Evidence:
    return Evidence(kind=kind, source=source, detail=detail)


def detect_stack(root: Path) -> tuple[StackFingerprint, ...]:
    files = _files(root)
    counts = Counter(LANG_EXT.get(p.suffix.lower()) for p in files)
    total_code = sum(v for k, v in counts.items() if k)
    out: list[StackFingerprint] = []
    for lang, count in sorted(counts.items(), key=lambda x: (-x[1], str(x[0]))):
        if not lang:
            continue
        ev = [_evidence("file_count", "filesystem", f"{lang}: {count} files with extension")]
        manifests = [p.name for p in files if p.name in MANIFESTS and MANIFESTS[p.name] == lang]
        if manifests:
            ev.append(_evidence("manifest", "filesystem", ", ".join(sorted(set(manifests))) + " present"))
        confidence = min(Fraction(99, 100), Fraction(55, 100) * Fraction(count, max(total_code, 1)) + (Fraction(40, 100) if manifests else Fraction(0, 1)))
        out.append(StackFingerprint(name=lang, confidence=confidence, evidence=tuple(ev)))
    for marker in sorted(set(p.as_posix().split("/", 1)[-1] if p.is_file() else p.as_posix() for p in files for _ in [0] if any(c in p.as_posix() for c in CI_MARKERS))):
        out.append(StackFingerprint(name="CI", confidence=Fraction(99, 100), evidence=(_evidence("config", "filesystem", marker + " present"),)))
    return tuple(out)


def _git_epochs(root: Path) -> tuple[dict[str, int], str | None]:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(root), "log", "--name-only", "--format=COMMIT:%H %ct", "--"],
            stderr=subprocess.DEVNULL, text=True, timeout=GIT_HISTORY_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return {}, f"Git history query timed out after {GIT_HISTORY_TIMEOUT_SECONDS} seconds; temporal classification is conservative."
    except (OSError, subprocess.SubprocessError):
        return {}, "Git history unavailable; temporal classification is conservative."
    latest: dict[str, int] = {}
    epoch = None
    for line in out.splitlines():
        if line.startswith("COMMIT:"):
            try:
                epoch = int(line.rsplit(" ", 1)[1])
            except (IndexError, ValueError):
                epoch = None
        elif line and epoch is not None and line not in latest:
            latest[line] = epoch
    return latest, None


def _git_available(root: Path) -> bool:
    try:
        subprocess.check_call(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=GIT_PROBE_TIMEOUT_SECONDS)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


_IMPORT_LINE_TAIL = re.compile(r"(?:import|from|require|use).*")


def _reference_tallies(text: str, stems: set[str]) -> dict[str, int]:
    """Count, in one pass over ``text``, how many import-like line tails mention each stem.

    Replaces a design that ran one `re.findall` full-text scan per module
    (O(total_repo_text_size x number_of_modules)) with a single scan that
    tallies every stem at once (O(total_repo_text_size)). `.` never matches
    a newline here (no DOTALL), so each match is confined to one line, same
    as the per-stem regex it replaces; within that line-tail, only the
    distinct stems present are counted, matching the old per-stem regex's
    one-match-per-qualifying-line behavior.
    """
    if not stems:
        return {}
    stem_pattern = re.compile(r"\b(" + "|".join(re.escape(s) for s in stems) + r")\b")
    tallies: dict[str, int] = {}
    for tail_match in _IMPORT_LINE_TAIL.finditer(text):
        for stem in set(stem_pattern.findall(tail_match.group(0))):
            tallies[stem] = tallies.get(stem, 0) + 1
    return tallies


def _caller_counts(root: Path, paths: Iterable[Path]) -> dict[str, tuple[int, int]]:
    """Count references per module, resolving imports wherever a resolver exists.

    Python, Go, Rust and JavaScript/TypeScript get real resolution. What is
    left over -- Java, Ruby, C, C++, C# -- keeps the historical stem tally,
    which is approximate in both directions and is why triage declares those
    languages' connectivity as an explicit limitation.
    """
    paths = list(paths)
    result: dict[str, tuple[int, int]] = {}
    result.update(_python_caller_counts(root, paths))
    for target, callers in resolved_references(root, paths).items():
        result[target] = (len(callers), len(callers))
    approximate_paths = [
        path for path in paths
        if path.suffix.lower() != ".py" and path.suffix.lower() not in RESOLVED_SUFFIXES
    ]
    if approximate_paths:
        text = "\n".join(
            p.read_text(errors="ignore") for p in _files(root)
            if p.suffix.lower() in {".java", ".rb", ".c", ".cpp", ".cs"}
        )
        tallies = _reference_tallies(text, {p.stem for p in approximate_paths})
        for path in approximate_paths:
            imports = tallies.get(path.stem, 0)
            key = str(path.relative_to(root))
            current = result.get(key, (0, 0))
            result[key] = (max(current[0], imports), max(current[1], imports))
    return result


def approximate_connectivity_languages(paths: Iterable[Path]) -> tuple[str, ...]:
    """Languages present whose connectivity was tallied, not resolved."""
    return tuple(sorted({
        LANG_EXT[path.suffix.lower()]
        for path in paths
        if path.suffix.lower() in LANG_EXT
        and path.suffix.lower() != ".py"
        and path.suffix.lower() not in RESOLVED_SUFFIXES
    }))


def _python_module_map(root: Path, paths: Iterable[Path]) -> dict[str, str]:
    modules: dict[str, str] = {}
    for path in paths:
        relative = path.relative_to(root)
        parts = list(relative.with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        if parts:
            modules[".".join(parts)] = str(relative)
    return modules


def _resolve_python_module(module: str, source: Path, module_map: dict[str, str]) -> str | None:
    if module in module_map:
        return module_map[module]
    source_parts = list(source.with_suffix("").parts[:-1])
    for index in range(len(source_parts) + 1):
        candidate = ".".join(source_parts[:index] + module.split("."))
        if candidate in module_map:
            return module_map[candidate]
    return None


def _python_import_targets(node: ast.Import | ast.ImportFrom, source: Path, module_map: dict[str, str]) -> set[str]:
    targets: set[str] = set()
    if isinstance(node, ast.Import):
        for alias in node.names:
            target = _resolve_python_module(alias.name, source, module_map)
            if target:
                targets.add(target)
    else:
        prefix = node.module or ""
        if node.level:
            source_parts = list(source.with_suffix("").parts[:-1])
            source_parts = source_parts[: max(0, len(source_parts) - node.level + 1)]
            prefix = ".".join(source_parts + ([prefix] if prefix else []))
        target = _resolve_python_module(prefix, source, module_map) if prefix else None
        if target:
            targets.add(target)
        for alias in node.names:
            candidate = ".".join(part for part in (prefix, alias.name) if part)
            target = _resolve_python_module(candidate, source, module_map)
            if target:
                targets.add(target)
    return targets


def _python_caller_counts(root: Path, paths: Iterable[Path]) -> dict[str, tuple[int, int]]:
    paths = list(paths)
    module_map = _python_module_map(root, paths)
    references: dict[str, set[str]] = {str(path.relative_to(root)): set() for path in paths}
    for source in (path for path in paths if path.suffix.lower() == ".py"):
        try:
            tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        source_relative = str(source.relative_to(root))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Import, ast.ImportFrom)):
                continue
            for target in _python_import_targets(node, Path(source_relative), module_map):
                if target != source_relative and target in references:
                    references[target].add(source_relative)
    return {path: (len(callers), len(callers)) for path, callers in references.items()}


def _manifest_entry_points(root: Path, candidates: list[Path]) -> set[str]:
    """Entry points a project *declares* rather than names by convention.

    ``package.json`` and ``Cargo.toml`` state which files are executable. A
    declared entry point is stronger evidence than a filename, and reading it
    costs one file each.
    """
    declared: set[str] = set()
    known = {str(path.relative_to(root)) for path in candidates}

    def record(value: object) -> None:
        if not isinstance(value, str):
            return
        relative = value.lstrip("./")
        if relative in known:
            declared.add(relative)

    package_json = root / "package.json"
    if package_json.is_file():
        try:
            data = json.loads(package_json.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            data = {}
        if isinstance(data, dict):
            record(data.get("main"))
            record(data.get("module"))
            binaries = data.get("bin")
            if isinstance(binaries, str):
                record(binaries)
            elif isinstance(binaries, dict):
                for value in binaries.values():
                    record(value)

    cargo_toml = root / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            data = {}
        for section in ("bin", "lib", "example", "test", "bench"):
            entries = data.get(section)
            entries = entries if isinstance(entries, list) else [entries]
            for entry in entries:
                if isinstance(entry, dict):
                    record(entry.get("path"))
    return declared


def _entry_point_paths(root: Path, paths: Iterable[Path]) -> set[str]:
    """Return source paths that are executable entry points by convention/config.

    An entry point has no importer by construction, so without this every
    ``main.go`` and every ``src/main.rs`` would be classified as dead weight --
    the one file in the repository that is certainly alive.
    """
    candidates = list(paths)
    conventional = {"__main__.py", "main.py", "conftest.py"} | entry_point_names()
    entry_points = {
        str(path.relative_to(root))
        for path in candidates
        if path.name in conventional
        or any(part in {"bin", "scripts", "tests"} for part in path.relative_to(root).parts)
        or is_framework_entry_point(str(path.relative_to(root)))
    }
    entry_points |= _manifest_entry_points(root, candidates)
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            scripts = data.get("project", {}).get("scripts", {})
            for target in scripts.values():
                module = str(target).split(":", 1)[0].replace(".", "/") + ".py"
                if (root / module).is_file():
                    entry_points.add(module)
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError):
            pass
    setup_py = root / "setup.py"
    if setup_py.is_file():
        try:
            text = setup_py.read_text(encoding="utf-8", errors="replace")
            for module in re.findall(r"[\"']([A-Za-z_][\w.]*)\s*:[^\"']+[\"']", text):
                relative = module.replace(".", "/") + ".py"
                if (root / relative).is_file():
                    entry_points.add(relative)
        except OSError:
            pass
    return entry_points


def triage(root: str | os.PathLike[str]) -> TriageManifest:
    base = Path(root).resolve()
    files = [p for p in _files(base) if p.suffix.lower() in LANG_EXT]
    callers = _caller_counts(base, files)
    git_ok = _git_available(base)
    git_epochs, git_limitation = _git_epochs(base) if git_ok else ({}, "Git history unavailable; temporal classification is conservative.")
    now = int(time.time())
    entry_point_paths = _entry_point_paths(base, files)
    records: list[ModuleRecord] = []
    seen_hashes: dict[str, str] = {}
    duplicate_paths: set[str] = set()
    unreadable: dict[str, str] = {}
    for p in files:
        rel = str(p.relative_to(base))
        caller_count, import_count = callers.get(rel, (0, 0))
        try:
            content_hash = __import__("hashlib").sha256(p.read_bytes()).hexdigest()
        except OSError as exc:
            unreadable[rel] = str(exc)
            continue
        if content_hash in seen_hashes:
            duplicate_paths.add(rel); duplicate_paths.add(seen_hashes[content_hash])
        else:
            seen_hashes[content_hash] = rel
    for p in files:
        rel = str(p.relative_to(base)); caller_count, import_count = callers.get(rel, (0, 0))
        if rel in unreadable:
            continue
        epoch = git_epochs.get(rel) if git_ok else None
        try:
            text = p.read_text(errors="ignore")
        except OSError as exc:
            unreadable[rel] = str(exc)
            continue
        keywords = tuple(sorted(set(re.findall(r"\b(score|verdict|classif(?:y|ication)|decision|gate|validate)\b", text, re.I))))
        age_days = (now - epoch) / 86400 if epoch else None
        connected = caller_count > 0 or import_count > 0 or rel in entry_point_paths
        # Connectivity wins over duplication. Checking duplication first made
        # every member of an identical pair DUPLICATE, so committing a copy of
        # an imported module (`evil_backup.py`) took the module the entry
        # point executes out of the audit: 0 findings and a COMPLETE
        # disposition (reproduced). Unconnected copies stay DUPLICATE.
        if connected:
            cls = ModuleClass.CONNECTED_ALIVE
        elif rel in duplicate_paths:
            cls = ModuleClass.DUPLICATE
        elif keywords:
            cls = ModuleClass.FOSSIL_HIGH_RISK
        elif age_days is not None and age_days >= 90:
            cls = ModuleClass.FOSSIL_LOW_RISK
        else:
            cls = ModuleClass.DEAD_WEIGHT
        ev = [_evidence("caller_graph", rel, f"{caller_count} caller(s), {import_count} import reference(s)"), _evidence("content", rel, f"decision keywords: {list(keywords)}")]
        if rel in entry_point_paths:
            ev.append(_evidence("entry_point", rel, "recognized executable, test, script, or configured console entry point"))
        if epoch is not None: ev.append(_evidence("git_log", rel, f"last logic-touch epoch {epoch}"))
        records.append(ModuleRecord(rel, LANG_EXT[p.suffix.lower()], cls, epoch, caller_count, import_count, keywords, tuple(ev)))
    summary = Counter(r.module_class.value for r in records)
    limitations = [git_limitation] if git_limitation else []
    if unreadable:
        limitations.append(f"{len(unreadable)} file(s) unreadable and excluded from triage: " + ", ".join(sorted(unreadable)))
    approximate = approximate_connectivity_languages(files)
    if approximate:
        # Say so rather than let a tallied count read like a resolved one: a
        # duplicate stem in another directory can make an orphaned module look
        # connected, and the classification inherits that error silently.
        limitations.append(
            "Connectivity for " + ", ".join(approximate) + " was approximated by "
            "counting import-line references to each file's name, not by resolving "
            "imports. Modules sharing a filename may be credited with each other's "
            "callers, so CONNECTED_ALIVE and DEAD_WEIGHT are provisional for them."
        )
    return TriageManifest("1.1", "0.1.0", str(base), now, detect_stack(base), tuple(sorted(records, key=lambda r: r.path)), dict(summary), tuple(limitations))


def write_manifest(manifest: TriageManifest, destination: str | os.PathLike[str]) -> None:
    Path(destination).write_text(json.dumps(manifest.to_dict(), sort_keys=True, indent=2) + "\n")
