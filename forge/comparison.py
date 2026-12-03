"""Cross-run comparison of sealed FORGE audits."""
from __future__ import annotations

import hashlib
import json
import re
from fractions import Fraction
from pathlib import Path
from typing import Any

from forge.canonical import canonical_json
from forge.run_artifacts import RunArtifacts, load_run


# "path/to/file.ext:42[:7]" -> "path/to/file.ext:LINE". Lines and columns locate a
# finding; they are not part of what it is.
_LOCATION = re.compile(r"([\w./\\-]+\.[A-Za-z0-9]+):\d+(?::\d+)?")


def _without_lines(value: Any) -> Any:
    if isinstance(value, str):
        return _LOCATION.sub(r"\1:LINE", value)
    if isinstance(value, list):
        return [_without_lines(item) for item in value]
    if isinstance(value, dict):
        return {key: _without_lines(item) for key, item in value.items()}
    return value


def _finding_key(finding: dict[str, Any]) -> str:
    """Identity of a finding across runs, independent of where it sits.

    The key used to include line numbers (in evidence sources and inside the
    description), so any edit above an unchanged finding reported it as both
    ``resolved`` and ``new``. The code excerpt in the evidence still binds
    the identity to what was observed.
    """
    identity = {
        "agent": finding.get("agent"),
        "module_path": finding.get("module_path"),
        "description": _without_lines(finding.get("description")),
        "evidence": _without_lines(finding.get("evidence", [])),
    }
    return hashlib.sha256(canonical_json(identity).encode("utf-8")).hexdigest()


def _keyed(findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Key findings, numbering identical ones in chain order.

    Two identical constructs in one module share an identity once lines are
    removed; an ordinal keeps both, so removing one of them reports exactly
    one ``resolved`` instead of collapsing them into a single entry.
    """
    seen: dict[str, int] = {}
    keyed: dict[str, dict[str, Any]] = {}
    for finding in findings:
        base = _finding_key(finding)
        ordinal = seen.get(base, 0)
        seen[base] = ordinal + 1
        keyed[f"{base}#{ordinal}"] = finding
    return keyed


def _coverage(artifacts: RunArtifacts) -> Fraction:
    ratio = artifacts.repository_coverage
    return Fraction(int(ratio.get("covered", 0)), int(ratio.get("total", 1)) or 1)


def _comparison_input(artifacts: RunArtifacts, findings: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Bind a comparison to its scope, engine and detector configuration."""
    scope = [
        {"path": item.get("path"), "language": item.get("language"), "module_class": item.get("module_class")}
        for item in artifacts.triage_modules
    ]
    scope_hash = hashlib.sha256(canonical_json(scope).encode("utf-8")).hexdigest()
    finding_set_digest = hashlib.sha256(canonical_json(sorted(findings)).encode("utf-8")).hexdigest()
    skills = artifacts.skills[0] if artifacts.shape != "sharded" else list(artifacts.skills)
    return {
        "finding_set_digest": finding_set_digest,
        "scope_hash": scope_hash,
        "forge_version": artifacts.forge_version,
        "agent_config": list(artifacts.agents),
        "skills": hashlib.sha256(canonical_json(skills).encode("utf-8")).hexdigest(),
    }


def compare_runs(previous: str | Path, current: str | Path) -> dict[str, Any]:
    before, after = Path(previous), Path(current)
    old_run, new_run = load_run(before), load_run(after)
    old, new = _keyed(list(old_run.findings)), _keyed(list(new_run.findings))
    old_input = _comparison_input(old_run, old)
    new_input = _comparison_input(new_run, new)
    old_keys, new_keys = set(old), set(new)
    comparable = old_input["scope_hash"] == new_input["scope_hash"]
    old_coverage, new_coverage = _coverage(old_run), _coverage(new_run)
    delta = new_coverage - old_coverage if comparable else None
    return {
        "comparison_schema_version": "1.2",
        "previous_run": str(before),
        "current_run": str(after),
        "previous_findings": len(old),
        "current_findings": len(new),
        "resolved": [old[key] for key in sorted(old_keys - new_keys)],
        "new": [new[key] for key in sorted(new_keys - old_keys)],
        "unchanged": [new[key] for key in sorted(old_keys & new_keys)],
        "coverage_comparable": comparable,
        "coverage_delta": {"numerator": delta.numerator, "denominator": delta.denominator} if delta is not None else None,
        "previous_coverage": {"numerator": old_coverage.numerator, "denominator": old_coverage.denominator},
        "current_coverage": {"numerator": new_coverage.numerator, "denominator": new_coverage.denominator},
        "finding_set": {"previous": old_run.shape, "current": new_run.shape},
        "comparison_input": {"previous": old_input, "current": new_input},
    }


__all__ = ("compare_runs",)
