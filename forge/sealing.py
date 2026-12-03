"""Tamper-evident hash chains for verification findings."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from forge.canonical import CANONICALIZE_VERSION, canonical_json
from forge.attestation import attest_manifest, attestation_mode, verify_manifest_attestation
from forge.io import load_json
from forge.models import VerificationManifest

GENESIS_HASH = hashlib.sha256(b"FORGE-FINDINGS-GENESIS-v1").hexdigest()


class _MalformedArtifact(Exception):
    """A sealed artifact whose shape or values cannot have been sealed."""


def _verifiable_canonical(value: Any) -> str:
    # canonical_json refuses values a seal can never contain (floats, for
    # example). Inside verification that is a property of the input, not a
    # programming error, and must end in a verdict rather than a traceback.
    try:
        return canonical_json(value)
    except TypeError as exc:
        raise _MalformedArtifact(f"unsealable value: {exc}") from exc


def _digest(payload: Any, previous: str) -> str:
    return hashlib.sha256((_verifiable_canonical(payload) + str(previous)).encode("utf-8")).hexdigest()


def _configured_authentication_key() -> bytes | None:
    """Read the optional out-of-band seal key without serializing it."""
    value = os.environ.get("FORGE_SEAL_HMAC_KEY")
    return value.encode("utf-8") if value else None


def _authentication_payload(sealed: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in sealed.items() if key != "authentication"}


def _authentication_tag(sealed: dict[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical_json(_authentication_payload(sealed)).encode("utf-8"), hashlib.sha256).hexdigest()


def seal_manifest(manifest: VerificationManifest, audit_trace: dict[str, Any] | None = None) -> dict[str, Any]:
    data = manifest.to_dict()
    findings = data.pop("findings")
    data["finding_set_digest"] = hashlib.sha256(canonical_json(findings).encode("utf-8")).hexdigest()
    return seal_findings(findings, data, audit_trace)


def seal_findings(findings: list[dict[str, Any]], metadata: dict[str, Any] | None = None, audit_trace: dict[str, Any] | None = None) -> dict[str, Any]:
    """Seal an already canonicalized finding list without changing its schema."""
    data = dict(metadata or {})
    trace_hash = hashlib.sha256(canonical_json(audit_trace).encode("utf-8")).hexdigest() if audit_trace is not None else ""
    if trace_hash: data["audit_trace_hash"] = trace_hash
    chain = []
    previous = GENESIS_HASH
    for index, finding in enumerate(findings):
        # The chain hash intentionally excludes trace_hash: run_id and
        # started_at inside audit_trace are run-specific (a fresh UUID and a
        # wall-clock timestamp each run), so folding them into the per-finding
        # hash would make two honest runs over identical findings produce
        # different chain hashes - a real bit-for-bit reproducibility break
        # (deterministic-core), for no security benefit, since audit_trace_hash
        # is already independently tamper-evident as top-level manifest
        # metadata (verified against the stored audit_trace below).
        entry = {"index": index, "prev_hash": previous, "finding": finding}
        payload = {"index": index, "finding": finding}
        entry["hash"] = _digest(payload, previous)
        chain.append(entry)
        previous = entry["hash"]
    sealed = {
        "seal_version": "1",
        "canonicalize_version": CANONICALIZE_VERSION,
        "manifest": data,
        "reported_chain_length": len(chain),
        "chain": chain,
        **({"audit_trace": audit_trace} if audit_trace is not None else {}),
        "limitations": [
            "The seal proves findings were not altered after sealing.",
            "The seal does not prove findings are correct.",
            "A full-access attacker can forge a consistent replacement chain from scratch.",
        ],
    }
    # This attests the assembly of this exact sealed artifact. It does not
    # attest the analytical provenance of every source layer inside it.
    sealed["source_attestation_mode"] = attestation_mode()
    sealed["source_attestation"] = attest_manifest(sealed)
    key = _configured_authentication_key()
    if key is not None:
        sealed["authentication"] = {"scheme": "HMAC-SHA256", "tag": _authentication_tag(sealed, key)}
    return sealed


def verify_sealed(data: dict[str, Any], *, allow_unauthenticated: bool = False, allow_ephemeral_attestation: bool = False) -> dict[str, Any]:
    """Verify a sealed artifact against what *this verifier* can check.

    Which checks apply is decided by the verifier's configuration, never by
    the artifact: a verifier holding ``FORGE_SEAL_HMAC_KEY`` requires an
    authentication tag, and one holding ``FORGE_ATTESTATION_KEY`` requires a
    persistent source attestation. Otherwise an altered artifact could drop
    its tag, or declare itself ``EPHEMERAL`` or unattested, and pass.

    ``allow_unauthenticated`` and ``allow_ephemeral_attestation`` accept such
    artifacts on purpose (for example, ones sealed before a key existed).
    An accepted downgrade is still listed in ``accepted_downgrades``; it is
    never silent.
    """
    shape_issue = _shape_issue(data)
    if shape_issue is not None:
        return _rejected(shape_issue)
    if data.get("canonicalize_version") != CANONICALIZE_VERSION:
        return _rejected("unsupported canonicalize_version")
    try:
        return _verify_well_formed(data, allow_unauthenticated, allow_ephemeral_attestation)
    except _MalformedArtifact as exc:
        return _rejected(f"malformed artifact: {exc}")


def _shape_issue(data: Any) -> str | None:
    if not isinstance(data, dict):
        return "malformed artifact: top level is not an object"
    if not isinstance(data.get("manifest", {}), dict):
        return "malformed artifact: manifest is not an object"
    chain = data.get("chain", [])
    if not isinstance(chain, list):
        return "malformed artifact: chain is not a list"
    for index, entry in enumerate(chain):
        if not isinstance(entry, dict):
            return f"malformed artifact: chain entry {index} is not an object"
    return None


def _rejected(issue: str) -> dict[str, Any]:
    """A complete result for an artifact that could not be checked at all."""
    return {
        "ok": False,
        "linkage_ok": False,
        "integrity_ok": False,
        "authentication_ok": None,
        "authentication_status": "NOT_CHECKED",
        "attestation_ok": None,
        "attestation_status": "NOT_CHECKED",
        "accepted_downgrades": [],
        "issues": [issue],
    }


def _verify_well_formed(data: dict[str, Any], allow_unauthenticated: bool, allow_ephemeral_attestation: bool) -> dict[str, Any]:
    # Every part of an honest artifact was canonicalized when it was sealed
    # (chain digests, attestation, authentication tag), so one check here
    # covers every later canonicalization on the verification path.
    _verifiable_canonical(data)
    linkage_ok = True
    integrity_ok = True
    authentication_ok: bool | None = None
    authentication_status = "NOT_CONFIGURED"
    attestation_ok: bool | None = None
    attestation_status = "NOT_PRESENT"
    issues: list[str] = []
    accepted_downgrades: list[str] = []
    chain = data.get("chain", [])
    # This is informational only: an attacker can edit it after truncating.
    if data.get("reported_chain_length") != len(chain):
        linkage_ok = False
        issues.append("reported chain length mismatch")
    previous = GENESIS_HASH
    trace_hash = data.get("manifest", {}).get("audit_trace_hash", "")
    if trace_hash:
        trace = data.get("audit_trace")
        if trace is None:
            integrity_ok = False; issues.append("audit trace missing")
        elif hashlib.sha256(_verifiable_canonical(trace).encode("utf-8")).hexdigest() != trace_hash:
            integrity_ok = False; issues.append("audit trace hash mismatch")
    for expected_index, entry in enumerate(chain):
        index = entry.get("index")
        if index != expected_index:
            linkage_ok = False
            issues.append(f"entry {expected_index}: index/linkage mismatch")
        if entry.get("prev_hash") != previous:
            linkage_ok = False
            issues.append(f"entry {expected_index}: broken prev_hash linkage")
        payload = {"index": index, "finding": entry.get("finding")}
        actual = _digest(payload, entry.get("prev_hash", ""))
        if entry.get("hash") != actual:
            integrity_ok = False
            issues.append(f"entry {expected_index}: hash mismatch")
        previous = entry.get("hash", "")
    # The manifest commits to the whole finding set. Without this check a
    # chain cut at the tail, with reported_chain_length edited to match,
    # still linked and hashed correctly entry by entry.
    recorded_set_digest = data.get("manifest", {}).get("finding_set_digest")
    if recorded_set_digest is not None:
        chain_findings = [entry.get("finding") for entry in chain]
        if hashlib.sha256(_verifiable_canonical(chain_findings).encode("utf-8")).hexdigest() != recorded_set_digest:
            integrity_ok = False
            issues.append("finding_set_digest does not match the chain's findings")
    authentication = data.get("authentication")
    if authentication is None and _configured_authentication_key() is not None:
        authentication_status = "MISSING"
        if allow_unauthenticated:
            accepted_downgrades.append("authentication tag missing; accepted by allow_unauthenticated")
        else:
            authentication_ok = False
            issues.append("authentication tag missing although this verifier holds the seal key")
    elif authentication is not None:
        if not isinstance(authentication, dict) or authentication.get("scheme") != "HMAC-SHA256":
            authentication_ok = False
            authentication_status = "UNSUPPORTED"
            issues.append("unsupported authentication scheme")
        else:
            key = _configured_authentication_key()
            if key is None:
                authentication_ok = False
                authentication_status = "KEY_UNAVAILABLE"
                issues.append("authentication key unavailable")
            else:
                authentication_ok = hmac.compare_digest(str(authentication.get("tag", "")), _authentication_tag(data, key))
                authentication_status = "VERIFIED" if authentication_ok else "FAILED"
                if not authentication_ok:
                    issues.append("authentication tag mismatch")
    source_attestation = data.get("source_attestation")
    source_mode = data.get("source_attestation_mode")
    verifier_persistent = attestation_mode() == "PERSISTENT"
    if verifier_persistent and (source_attestation is None or source_mode == "EPHEMERAL"):
        attestation_status = "NOT_PRESENT" if source_attestation is None else "EPHEMERAL_UNVERIFIABLE"
        if allow_ephemeral_attestation:
            accepted_downgrades.append(f"source attestation {attestation_status}; accepted by allow_ephemeral_attestation")
        else:
            attestation_ok = False
            issues.append(f"source attestation {attestation_status} although this verifier holds the persistent attestation key")
    elif source_attestation is not None:
        if source_mode == "EPHEMERAL":
            attestation_status = "EPHEMERAL_UNVERIFIABLE"
        elif source_mode == "PERSISTENT":
            if attestation_mode() != "PERSISTENT":
                attestation_status = "KEY_UNAVAILABLE"
            # The attestation is computed before the authentication tag is
            # added (the tag covers the attestation, not the reverse), so it
            # must be checked over the artifact without that tag.
            elif verify_manifest_attestation(_authentication_payload(data)):
                attestation_ok = True
                attestation_status = "VERIFIED"
            else:
                attestation_ok = False
                attestation_status = "FAILED"
                issues.append("source attestation mismatch")
        else:
            attestation_ok = False
            attestation_status = "FAILED"
            issues.append("unsupported source attestation mode")
    return {
        "ok": linkage_ok and integrity_ok and authentication_ok is not False and attestation_ok is not False,
        "linkage_ok": linkage_ok,
        "integrity_ok": integrity_ok,
        "authentication_ok": authentication_ok,
        "authentication_status": authentication_status,
        "attestation_ok": attestation_ok,
        "attestation_status": attestation_status,
        "accepted_downgrades": accepted_downgrades,
        "issues": issues,
    }


def write_sealed_manifest(manifest: VerificationManifest, destination: str | Path, audit_trace: dict[str, Any] | None = None) -> None:
    Path(destination).write_text(json.dumps(seal_manifest(manifest, audit_trace), sort_keys=True, indent=2) + "\n", encoding="utf-8")


def write_sealed_findings(findings: list[dict[str, Any]], metadata: dict[str, Any], destination: str | Path, audit_trace: dict[str, Any] | None = None) -> None:
    Path(destination).write_text(json.dumps(seal_findings(findings, metadata, audit_trace), sort_keys=True, indent=2) + "\n", encoding="utf-8")


def read_and_verify(destination: str | Path, *, allow_unauthenticated: bool = False, allow_ephemeral_attestation: bool = False) -> dict[str, Any]:
    return verify_sealed(load_json(destination, f"sealed manifest {destination}"), allow_unauthenticated=allow_unauthenticated, allow_ephemeral_attestation=allow_ephemeral_attestation)


FINDINGS_JSONL_SCHEMA_VERSION = "1.0"


def write_findings_jsonl(sealed: dict[str, Any], destination: str | Path) -> None:
    """Write one finding per line, self-describing and independent of context.

    Each line stamps its own schema version so a single extracted line (via
    grep, a diff of two runs, or a partial copy) stays interpretable without
    the surrounding sealed manifest. index/hash mirror the sealed chain entry
    so a line can be cross-referenced back to verification-manifest.sealed.json.
    """
    lines = []
    for entry in sealed.get("chain", []):
        record = {
            "findings_jsonl_schema_version": FINDINGS_JSONL_SCHEMA_VERSION,
            "index": entry["index"],
            "hash": entry["hash"],
            "finding": entry["finding"],
        }
        lines.append(json.dumps(record, sort_keys=True))
    Path(destination).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def write_findings_sarif(sealed: dict[str, Any], destination: str | Path, *, tool_version: str = "0.1.0") -> None:
    """Render the sealed findings as SARIF 2.1.0 beside the other artifacts.

    SARIF is a *rendering* of the already-sealed findings, never an input to the
    seal: this reads ``entry["finding"]`` out of the sealed chain (the same
    source ``write_findings_jsonl`` uses) and does not touch any sealed value.
    Import is local so the seal layer takes no hard dependency on the renderer.
    """
    from forge.sarif import write_sarif

    findings = [entry["finding"] for entry in sealed.get("chain", [])]
    write_sarif(findings, destination, tool_version=tool_version)
