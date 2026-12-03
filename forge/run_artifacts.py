"""Read the verified findings and scope of one FORGE run, sharded or not.

A run directory takes one of three shapes:

* a canonical multi-agent run (``verification-manifest.canonical.sealed.json``);
* a single run (``verification-manifest.sealed.json``);
* a sharded run (``shards.json`` plus ``shards/shard-NNNN/``), which by
  design has no parent seal: every shard is sealed on its own.

Consumers that compare runs or serve findings used to understand only the
first two shapes, so every repository large enough to shard (more connected
modules than ``max_connected``, 100 by default) could not be compared.

Two rules hold for every shape:

* findings are returned only from seals that verify;
* a sharded run is read only when every shard completed. Skipping a blocked
  shard would silently drop its findings, and a comparison would then report
  them as resolved.

Shard directories are located from the run directory and the shard index,
not from the absolute paths recorded in ``shards.json``, so a run that was
moved or copied is still read from where it is.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from forge.io import load_json
from forge.sealing import verify_sealed


@dataclass(frozen=True)
class RunArtifacts:
    shape: str  # "canonical", "native" or "sharded"
    findings: tuple[dict[str, Any], ...]
    triage_modules: tuple[dict[str, Any], ...]
    repository_coverage: dict[str, Any]
    agents: tuple[str, ...]
    skills: tuple[Any, ...]
    forge_version: Any


def _verified_findings(sealed_path: Path) -> list[dict[str, Any]]:
    sealed = load_json(sealed_path, f"sealed manifest {sealed_path}")
    verification = verify_sealed(sealed)
    if not verification["ok"]:
        raise ValueError(f"unverified sealed artifact {sealed_path}: {verification['issues']}")
    return [entry.get("finding", {}) for entry in sealed.get("chain", [])]


def _optional(path: Path, label: str) -> Any:
    return load_json(path, label) if path.is_file() else {}


def _shard_directories(run: Path) -> list[Path]:
    """Every shard directory in plan order, or an error if any did not complete."""
    plan = load_json(run / "shards.json", f"shard plan in {run}")
    records = sorted(plan.get("shards", []), key=lambda item: int(item.get("index", 0)))
    incomplete = [item.get("index") for item in records if item.get("status") != "COMPLETE"]
    if not records or incomplete:
        raise ValueError(f"sharded run {run} is incomplete (shards not COMPLETE: {incomplete}); its findings cannot be read as a whole")
    return [run / "shards" / f"shard-{int(record['index']):04d}" for record in records]


def _single(run: Path, shape: str, sealed_path: Path) -> RunArtifacts:
    findings = _verified_findings(sealed_path)
    triage = load_json(run / "triage-manifest.json", f"triage manifest in {run}")
    metrics = load_json(run / "metrics.json", f"metrics in {run}")
    skills = _optional(run / "skills-runtime.json", f"skills runtime in {run}")
    agents = metrics.get("agents", {}) if isinstance(metrics.get("agents"), dict) else {}
    return RunArtifacts(
        shape=shape,
        findings=tuple(findings),
        triage_modules=tuple(item for item in triage.get("modules", []) if isinstance(item, dict)),
        repository_coverage=dict(metrics.get("quality", {}).get("repository_coverage", {})),
        agents=tuple(sorted(agents)),
        skills=(skills,),
        forge_version=triage.get("forge_version"),
    )


def _sharded(run: Path) -> RunArtifacts:
    findings: list[dict[str, Any]] = []
    modules: dict[str, dict[str, Any]] = {}
    coverages: list[dict[str, Any]] = []
    agents: set[str] = set()
    skills: list[Any] = []
    versions: set[Any] = set()
    for shard in _shard_directories(run):
        findings.extend(_verified_findings(shard / "verification-manifest.sealed.json"))
        triage = load_json(shard / "triage-manifest.json", f"triage manifest in {shard}")
        versions.add(triage.get("forge_version"))
        for item in triage.get("modules", []):
            if not isinstance(item, dict):
                continue
            # Every shard carries all non-connected modules and its own
            # connected ones, so the union by path is the whole triage.
            known = modules.setdefault(item.get("path"), item)
            if known.get("module_class") != item.get("module_class"):
                raise ValueError(f"sharded run {run} classifies {item.get('path')} inconsistently across shards")
        metrics = load_json(shard / "metrics.json", f"metrics in {shard}")
        coverages.append(dict(metrics.get("quality", {}).get("repository_coverage", {})))
        if isinstance(metrics.get("agents"), dict):
            agents.update(metrics["agents"])
        skills.append(_optional(shard / "skills-runtime.json", f"skills runtime in {shard}"))
    if any(coverage != coverages[0] for coverage in coverages):
        raise ValueError(f"sharded run {run} reports different repository coverage per shard")
    if len(versions) != 1:
        raise ValueError(f"sharded run {run} mixes FORGE versions across shards: {sorted(map(str, versions))}")
    return RunArtifacts(
        shape="sharded",
        findings=tuple(findings),
        triage_modules=tuple(modules[path] for path in sorted(modules, key=str)),
        repository_coverage=coverages[0],
        agents=tuple(sorted(agents)),
        skills=tuple(skills),
        forge_version=next(iter(versions)),
    )


def load_run(run: str | Path) -> RunArtifacts:
    """Everything a comparison needs; a canonical seal takes precedence."""
    run = Path(run)
    canonical = run / "verification-manifest.canonical.sealed.json"
    if canonical.is_file():
        return _single(run, "canonical", canonical)
    native = run / "verification-manifest.sealed.json"
    if native.is_file():
        return _single(run, "native", native)
    if (run / "shards.json").is_file():
        return _sharded(run)
    raise FileNotFoundError(f"{native} not found, and no shard plan at {run / 'shards.json'}")


def load_verified_findings(run: str | Path) -> list[dict[str, Any]]:
    """Findings as audit_repository() produced them: native seal or all shards."""
    run = Path(run)
    native = run / "verification-manifest.sealed.json"
    if native.is_file():
        return _verified_findings(native)
    if (run / "shards.json").is_file():
        return [finding for shard in _shard_directories(run) for finding in _verified_findings(shard / "verification-manifest.sealed.json")]
    raise FileNotFoundError(f"{native} not found, and no shard plan at {run / 'shards.json'}")
