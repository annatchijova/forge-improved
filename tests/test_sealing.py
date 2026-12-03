import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import hashlib

import pytest

from forge.models import Evidence, Finding, VerificationManifest
from forge.canonical import canonical_json
from forge.sealing import seal_manifest, verify_sealed, write_findings_jsonl


def _recommit_finding_set(sealed):
    """What a full-access attacker does after editing findings: recompute the commitment."""
    findings = [entry["finding"] for entry in sealed["chain"]]
    sealed["manifest"]["finding_set_digest"] = hashlib.sha256(canonical_json(findings).encode("utf-8")).hexdigest()
    return sealed


def _manifest():
    finding = lambda n: Finding("INFERRED", "PLAUSIBLE HYPOTHESIS", f"m{n}.py", f"finding {n}", (Evidence("source", f"m{n}.py:1", "x"),), "reason")
    return VerificationManifest("1.0", "0.1.0", "1.0", ".", 0, tuple(finding(n) for n in range(4)), (), ())


def test_chain_passes_and_catches_local_tamper_but_not_full_cascade_forgery():
    sealed = seal_manifest(_manifest())
    assert verify_sealed(sealed)["ok"]
    tampered = copy.deepcopy(sealed)
    tampered["chain"][1]["finding"]["description"] = "altered"
    result = verify_sealed(tampered)
    assert not result["ok"] and "entry 1: hash mismatch" in result["issues"]
    reordered = copy.deepcopy(sealed)
    reordered["chain"][1], reordered["chain"][2] = reordered["chain"][2], reordered["chain"][1]
    assert not verify_sealed(reordered)["ok"]
    forged = copy.deepcopy(tampered)
    previous = forged["chain"][0]["prev_hash"]
    from forge.sealing import _digest
    for entry in forged["chain"]:
        entry["prev_hash"] = previous
        entry["hash"] = _digest({"index": entry["index"], "finding": entry["finding"]}, previous)
        previous = entry["hash"]
    # Without a key, a full-access attacker who also recomputes the
    # finding-set commitment produces a consistent forgery (documented).
    assert not verify_sealed(forged)["ok"]
    assert verify_sealed(_recommit_finding_set(forged))["ok"]


def test_tail_truncation_is_caught_by_the_finding_set_digest():
    sealed = seal_manifest(_manifest())
    truncated = copy.deepcopy(sealed)
    truncated["chain"] = truncated["chain"][:2]
    truncated["reported_chain_length"] = 2
    # The length is a freely editable convenience field; the manifest's
    # finding_set_digest is what commits to the whole set.
    result = verify_sealed(truncated)
    assert result["ok"] is False
    assert "finding_set_digest does not match the chain's findings" in result["issues"]
    # A full-access attacker without keys can still recompute it.
    assert verify_sealed(_recommit_finding_set(truncated))["ok"]


def test_optional_hmac_authentication_covers_the_complete_artifact(monkeypatch):
    monkeypatch.setenv("FORGE_SEAL_HMAC_KEY", "test-only-external-key")
    sealed = seal_manifest(_manifest())
    assert sealed["authentication"]["scheme"] == "HMAC-SHA256"
    assert verify_sealed(sealed)["ok"]
    assert verify_sealed(sealed)["authentication_status"] == "VERIFIED"

    sealed["manifest"]["discarded"] = [{"reason": "attacker-controlled"}]
    verified = verify_sealed(sealed)
    assert verified["ok"] is False
    assert "authentication tag mismatch" in verified["issues"]


def test_source_attestation_is_visible_without_turning_ephemeral_seals_into_false_failures(monkeypatch):
    monkeypatch.delenv("FORGE_ATTESTATION_KEY", raising=False)
    sealed = seal_manifest(_manifest())
    verified = verify_sealed(sealed)
    assert verified["ok"] is True
    assert verified["attestation_status"] == "EPHEMERAL_UNVERIFIABLE"
    assert verified["attestation_ok"] is None

    absent = copy.deepcopy(sealed)
    absent.pop("source_attestation")
    absent.pop("source_attestation_mode")
    absent_verified = verify_sealed(absent)
    assert absent_verified["ok"] is True
    assert absent_verified["attestation_status"] == "NOT_PRESENT"


def test_persistent_source_attestation_verifies_cross_process_and_fails_when_tampered(monkeypatch):
    key = "test-only-persistent-attestation-key"
    monkeypatch.setenv("FORGE_ATTESTATION_KEY", key)
    script = """\
import json
from forge.models import Evidence, Finding, VerificationManifest
from forge.sealing import seal_manifest
finding = Finding("INFERRED", "PLAUSIBLE HYPOTHESIS", "main.py", "finding", (Evidence("source", "main.py:1", "x"),), "reason")
print(json.dumps(seal_manifest(VerificationManifest("1.0", "0.1.0", "1.0", ".", 0, (finding,), (), ()))))
"""
    environment = dict(os.environ)
    environment["FORGE_ATTESTATION_KEY"] = key
    completed = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        env=environment,
        capture_output=True,
        check=True,
        text=True,
    )
    sealed = json.loads(completed.stdout)
    verified = verify_sealed(sealed)
    assert verified["ok"] is True
    assert verified["attestation_status"] == "VERIFIED"
    assert verified["attestation_ok"] is True
    assert seal_manifest(_manifest())["source_attestation"] == seal_manifest(_manifest())["source_attestation"]

    monkeypatch.delenv("FORGE_ATTESTATION_KEY")
    unavailable = verify_sealed(sealed)
    assert unavailable["ok"] is True
    assert unavailable["attestation_status"] == "KEY_UNAVAILABLE"
    monkeypatch.setenv("FORGE_ATTESTATION_KEY", key)

    tampered = copy.deepcopy(sealed)
    tampered["source_attestation"] = "forged"
    failed = verify_sealed(tampered)
    assert failed["ok"] is False
    assert failed["attestation_status"] == "FAILED"
    assert "source attestation mismatch" in failed["issues"]


def test_signed_artifact_fails_closed_when_authentication_key_is_unavailable(monkeypatch):
    monkeypatch.setenv("FORGE_SEAL_HMAC_KEY", "test-only-external-key")
    sealed = seal_manifest(_manifest())
    monkeypatch.delenv("FORGE_SEAL_HMAC_KEY")
    verified = verify_sealed(sealed)
    assert verified["ok"] is False
    assert verified["authentication_status"] == "KEY_UNAVAILABLE"


def test_finding_chain_hashes_are_reproducible_even_with_an_audit_trace():
    # A run-specific audit_trace (random run_id, wall-clock timestamps) must
    # not leak into the per-finding chain hash: two honest runs over
    # identical findings must produce identical chain hashes, or the seal's
    # bit-for-bit reproducibility claim (deterministic-core) is false.
    trace_a = {"trace_version": "1", "run_id": "11111111-1111-1111-1111-111111111111", "started_at": "2026-01-01T00:00:00Z", "events": []}
    trace_b = {"trace_version": "1", "run_id": "22222222-2222-2222-2222-222222222222", "started_at": "2026-01-01T00:00:01Z", "events": []}
    sealed_a = seal_manifest(_manifest(), trace_a)
    sealed_b = seal_manifest(_manifest(), trace_b)
    assert [entry["hash"] for entry in sealed_a["chain"]] == [entry["hash"] for entry in sealed_b["chain"]], (
        "chain hashes differ between two runs with identical findings but different "
        "audit traces - the trace (run_id/timestamp) is leaking into the finding hash"
    )
    assert verify_sealed(sealed_a)["ok"] and verify_sealed(sealed_b)["ok"]


def test_findings_jsonl_has_one_versioned_self_describing_record_per_finding(tmp_path):
    sealed = seal_manifest(_manifest())
    destination = tmp_path / "findings.jsonl"
    write_findings_jsonl(sealed, destination)
    lines = destination.read_text(encoding="utf-8").splitlines()
    assert len(lines) == len(sealed["chain"])
    for line, entry in zip(lines, sealed["chain"]):
        record = json.loads(line)
        assert record["findings_jsonl_schema_version"] == "1.0"
        assert record["index"] == entry["index"]
        assert record["hash"] == entry["hash"]
        assert record["finding"] == json.loads(json.dumps(entry["finding"], sort_keys=True))


def test_findings_jsonl_is_empty_but_valid_for_a_clean_manifest(tmp_path):
    sealed = seal_manifest(VerificationManifest("1.0", "0.1.0", "1.0", ".", 0, (), (), ()))
    destination = tmp_path / "findings.jsonl"
    write_findings_jsonl(sealed, destination)
    assert destination.read_text(encoding="utf-8") == ""


def test_seal_verifies_with_both_authentication_and_persistent_attestation_keys(monkeypatch):
    # The strongest configuration used to fail every honest seal: the
    # attestation is computed before the authentication tag is added, but
    # verification recomputed it over the artifact including that tag.
    monkeypatch.setenv("FORGE_SEAL_HMAC_KEY", "test-only-external-key")
    monkeypatch.setenv("FORGE_ATTESTATION_KEY", "test-only-persistent-attestation-key")
    sealed = seal_manifest(_manifest())
    verified = verify_sealed(sealed)
    assert verified["ok"] is True, verified
    assert verified["authentication_status"] == "VERIFIED"
    assert verified["attestation_status"] == "VERIFIED"

    tampered = copy.deepcopy(sealed)
    tampered["source_attestation"] = "forged"
    failed = verify_sealed(tampered)
    assert failed["ok"] is False
    assert failed["authentication_status"] == "FAILED"
    assert failed["attestation_status"] == "FAILED"


def _rechained_without_last_finding(sealed):
    """Return an attacker's copy: last finding removed and the chain rebuilt."""
    from forge.sealing import GENESIS_HASH, _digest

    forged = copy.deepcopy(sealed)
    findings = [entry["finding"] for entry in forged["chain"]][:-1]
    previous, chain = GENESIS_HASH, []
    for index, finding in enumerate(findings):
        digest = _digest({"index": index, "finding": finding}, previous)
        chain.append({"index": index, "prev_hash": previous, "finding": finding, "hash": digest})
        previous = digest
    forged["chain"] = chain
    forged["reported_chain_length"] = len(chain)
    return _recommit_finding_set(forged)


def test_verifier_with_seal_key_rejects_an_artifact_whose_tag_was_stripped(monkeypatch):
    monkeypatch.setenv("FORGE_SEAL_HMAC_KEY", "test-only-external-key")
    monkeypatch.delenv("FORGE_ATTESTATION_KEY", raising=False)
    forged = _rechained_without_last_finding(seal_manifest(_manifest()))
    forged.pop("authentication")

    verified = verify_sealed(forged)
    assert verified["ok"] is False
    assert verified["authentication_status"] == "MISSING"

    accepted = verify_sealed(forged, allow_unauthenticated=True)
    assert accepted["ok"] is True
    assert accepted["authentication_status"] == "MISSING"
    assert accepted["accepted_downgrades"]


def test_allow_unauthenticated_never_excuses_a_wrong_tag(monkeypatch):
    monkeypatch.setenv("FORGE_SEAL_HMAC_KEY", "test-only-external-key")
    forged = _rechained_without_last_finding(seal_manifest(_manifest()))
    verified = verify_sealed(forged, allow_unauthenticated=True)
    assert verified["ok"] is False
    assert verified["authentication_status"] == "FAILED"


@pytest.mark.parametrize("downgrade", ["ephemeral", "absent"])
def test_verifier_with_attestation_key_rejects_a_downgraded_attestation(monkeypatch, downgrade):
    monkeypatch.delenv("FORGE_SEAL_HMAC_KEY", raising=False)
    monkeypatch.setenv("FORGE_ATTESTATION_KEY", "test-only-persistent-attestation-key")
    forged = _rechained_without_last_finding(seal_manifest(_manifest()))
    if downgrade == "ephemeral":
        forged["source_attestation_mode"] = "EPHEMERAL"
    else:
        forged.pop("source_attestation")
        forged.pop("source_attestation_mode")

    verified = verify_sealed(forged)
    assert verified["ok"] is False
    assert verified["attestation_ok"] is False

    accepted = verify_sealed(forged, allow_ephemeral_attestation=True)
    assert accepted["ok"] is True
    assert accepted["attestation_ok"] is None
    assert accepted["accepted_downgrades"]


def test_allow_ephemeral_attestation_never_excuses_a_wrong_persistent_token(monkeypatch):
    monkeypatch.setenv("FORGE_ATTESTATION_KEY", "test-only-persistent-attestation-key")
    forged = _rechained_without_last_finding(seal_manifest(_manifest()))
    verified = verify_sealed(forged, allow_ephemeral_attestation=True)
    assert verified["ok"] is False
    assert verified["attestation_status"] == "FAILED"


_MALFORMED = {
    "top-level list": lambda sealed: [1],
    "manifest not an object": lambda sealed: {**sealed, "manifest": []},
    "chain not a list": lambda sealed: {**sealed, "chain": "x"},
    "chain entry not an object": lambda sealed: {**sealed, "chain": [1]},
    "float inside a finding": lambda sealed: {**sealed, "chain": [{**sealed["chain"][0], "finding": {"score": 0.5}}]},
    "float inside the manifest": lambda sealed: {**sealed, "manifest": {**sealed["manifest"], "ratio": 2.5}},
    "unsupported canonicalize_version": lambda sealed: {**sealed, "canonicalize_version": "9"},
}


@pytest.mark.parametrize("case", sorted(_MALFORMED))
def test_malformed_artifacts_get_a_complete_failing_verdict_not_a_traceback(monkeypatch, case):
    monkeypatch.setenv("FORGE_SEAL_HMAC_KEY", "test-only-external-key")
    monkeypatch.setenv("FORGE_ATTESTATION_KEY", "test-only-persistent-attestation-key")
    sealed = seal_manifest(_manifest())
    honest = verify_sealed(sealed)
    verified = verify_sealed(_MALFORMED[case](copy.deepcopy(sealed)))
    assert verified["ok"] is False
    assert set(verified) == set(honest)
    assert verified["issues"]


def test_canonical_json_refuses_non_string_keys_instead_of_colliding_them():
    # str() coercion made these two different payloads encode identically,
    # silently dropping the value under the integer key.
    with pytest.raises(TypeError, match="non-string keys"):
        canonical_json({1: "dropped", "1": "kept"})
    with pytest.raises(TypeError, match="non-string keys"):
        canonical_json({"outer": {2: "nested"}})
