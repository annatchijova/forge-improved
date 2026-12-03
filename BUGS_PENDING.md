# Pending bugs

A working ledger of defects found by auditing FORGE itself. Each entry was
reproduced against the live code before it was written here; nothing enters
on a model's say-so. Entries leave this file only when fixed (with the commit
and its regression test) or refuted (with the reason, kept in the record).

Severity is calibrated to FORGE's own threat model: what a hostile audited
repository, a tampered artifact, or an honest operator can actually trigger.

| Status | Meaning |
|---|---|
| `OPEN` | Reproduced; no fix yet |
| `DECISION` | Reproduced; the fix changes a contract and needs the maintainer's call |
| `LATENT` | The defect is real in the code; no reachable trigger found yet |
| `FIXED` | Fixed, with a regression test that fails without the fix |

## Open

### BUG-005 — A verifier holding the seal key accepts an artifact with the MAC stripped (`DECISION`)

- **Where:** `forge/sealing.py`, `verify_sealed`.
- **Reproduction:** with `FORGE_SEAL_HMAC_KEY` set at both seal and verify
  time, remove a finding, rebuild the hash chain, and delete the
  `authentication` field. `verify_sealed` returns `ok: True` with
  `authentication_status: NOT_CONFIGURED`.
- **Root cause:** whether authentication is required is read from the
  artifact (presence of the field), not from the verifier's configuration.
  The party being checked chooses whether it is checked.
- **Severity:** high where the out-of-band key is the trust anchor, which is
  the only reason to configure it. Without a key, the documented limitation
  ("a full-access attacker can forge a consistent replacement chain") already
  applies.
- **Proposed fix:** when the verifier has the key, a missing tag is
  `authentication_status: MISSING` and `ok: False`.
- **Decision needed:** this makes artifacts sealed without a key fail on a
  machine that has one. An explicit "accept unauthenticated" flag would keep
  old artifacts verifiable on purpose rather than by default.

### BUG-006 — A sealed artifact can downgrade its own attestation mode (`DECISION`)

- **Where:** `forge/sealing.py`, `verify_sealed`.
- **Reproduction:** with `FORGE_ATTESTATION_KEY` set, alter the findings and
  set `source_attestation_mode` to `EPHEMERAL`. Verification reports
  `EPHEMERAL_UNVERIFIABLE`, `attestation_ok: None`, and `ok: True`.
- **Root cause:** same class as BUG-005; the artifact declares which check
  applies to it.
- **Severity:** medium. The status string is honest, but `ok: True` is what
  consumers (reports, comparison, mining) gate on.
- **Proposed fix:** with a persistent key configured, an `EPHEMERAL` claim
  is `ok: False` unless explicitly accepted, as in BUG-005.

### BUG-007 — `finding_set_digest` is written but never verified (`OPEN`)

- **Where:** `forge/sealing.py`, `seal_manifest` writes it; `verify_sealed`
  ignores it.
- **Reproduction:** drop the last chain entries and fix
  `reported_chain_length`. Without a key, `ok: True` although the stored
  `finding_set_digest` no longer matches the chain's findings.
- **Root cause:** a recorded commitment with no check behind it.
- **Severity:** low. Without a key an attacker can recompute the digest too;
  the check catches honest corruption and naive truncation, and makes the
  field mean what it claims.
- **Proposed fix:** when `manifest.finding_set_digest` is present, recompute
  it from the chain's findings and fail integrity on mismatch.

### BUG-008 — `verify_sealed` crashes on malformed artifacts (`OPEN`)

- **Where:** `forge/sealing.py`, `verify_sealed`.
- **Reproduction:** `manifest` not an object, `chain` not a list, a chain
  entry not an object, or a top-level list: each raises `AttributeError`.
- **Root cause:** the verifier assumes the shape of the input it exists to
  distrust.
- **Severity:** low. It fails closed (never a false `ok`), but every
  consumer (CLI, MCP server, reports, comparison) gets a traceback instead
  of a verdict.
- **Proposed fix:** validate shape first and return `ok: False` with a
  `malformed artifact` issue.

### BUG-009 — `canonical_json` is not injective over dict keys (`LATENT`)

- **Where:** `forge/canonical.py`, `_typed`.
- **Reproduction:** `canonical_json({1: "a", "1": "b"}) ==
  canonical_json({"1": "b"})`. The value `"a"` is silently dropped from the
  canonical form, so a seal over it does not cover it.
- **Root cause:** keys are coerced with `str(k)`, and the comprehension
  keeps the last colliding key.
- **Severity:** latent. Payloads that come from JSON only have string keys;
  no in-memory sealed payload with non-string keys has been found yet.
- **Proposed fix:** reject non-`str` keys with `TypeError`, as floats
  already are. Changing the encoding instead would change every existing
  digest.

### BUG-010 — Recall and precision gates compare rounded floats (`OPEN`)

- **Where:** `forge/recall.py` (`_score`, `below_floor`,
  `variant_regressions`), `forge/precision.py` (`_score`).
- **Reproduction:** a family recall of `0.8999996` rounds to `0.9` and passes
  a `0.90` floor.
- **Root cause:** a gate decides on `round(float, 6)` instead of an exact
  ratio; it breaks the project rule that decision paths use `Fraction`.
- **Severity:** low. Flipping a verdict needs about two million cases per
  family; the current corpus cannot reach it. It is a contract violation, not
  an observed wrong gate.
- **Proposed fix:** decide on `Fraction(detected, total)` compared with
  `Fraction(str(floor))`, and render the rounded value only for display.

### BUG-011 — Induction results do not record whether the worker was kernel-confined (`OPEN`)

- **Where:** `forge/induction.py`, `forge/confinement.py`.
- **Root cause:** `apply_landlock` reports its result, but only a boolean
  reaches the classifier; the sealed `InductionResult` does not say whether
  a run was confined by the kernel or by the in-process guard alone.
- **Severity:** medium for evidentiary value. The same verdict carries a
  different guarantee on a host without Landlock, and the record cannot show
  which one applied.
- **Proposed fix:** add the confinement level to the induction record.
  Because it varies by host, decide whether it enters the sealed payload
  (honest, but host-dependent) or sits beside it.

### BUG-012 — Metadata writes outside the induction sandbox remain possible (`OPEN`)

- **Where:** `forge/induction.py` worker, under Landlock.
- **Reproduction:** hostile target code can `os.fchmod` (or `posix.chmod`,
  `os.utime`) an outside file it can open for reading. Reproduced: mode
  `0o600` changed to `0o666`.
- **Root cause:** Landlock does not mediate metadata changes; the in-process
  guard only catches the path forms of those calls.
- **Severity:** low. Contents cannot be changed, but permission bits can,
  for example making a private file world-readable.
- **Proposed fix:** a seccomp filter denying `chmod`, `fchmod`, `fchmodat`,
  `chown` and `utimensat` family syscalls in the worker; stdlib can install
  one through `prctl` and `ctypes`, at the cost of per-architecture syscall
  numbers.

## Fixed in this session

| ID | Defect | Commit | Regression test |
|---|---|---|---|
| BUG-001 | The guard resolved symlinks when removing or renaming a directory entry; on Python 3.13 the cleanup `PermissionError` replaced the worker's real result (`UNDETERMINED` reported as `ERROR_PATH_REACHABLE`) | `de70659` | `tests/test_induction_sandbox.py` |
| BUG-002 | Induction wrote `__pycache__/*.pyc` into the audited tree, breaking the read-only audit path | `fd71723` | `tests/test_induction_sandbox.py` |
| BUG-003 | The in-process guard was bypassed by `posix`, `_io`, `_socket`, `os.fork`, any `dir_fd` call, and fd-based `chmod`/`utime`; fixed at the kernel with Landlock, remaining gaps in BUG-011 and BUG-012 | `09ee7ce` | `tests/test_induction_confinement.py` |
| BUG-004 | With both `FORGE_SEAL_HMAC_KEY` and `FORGE_ATTESTATION_KEY` set, every honest seal failed verification | `54cef0c` | `tests/test_sealing.py` |

## Surfaces checked without a finding

Recorded so a later pass does not repeat them blindly, and so their scope is
visible:

- **HTML reports** (`forge/report.py`, `forge/tiered_report.py`): every
  value that comes from the audited repository or the artifact goes through
  `html.escape`; the one unescaped interpolation (seal issues) only carries
  fixed strings and integers, and severity is allow-listed before use in a
  class attribute.
- **`forge/multi_agent.py` external attestation**: verifies payloads that
  carry no authentication tag, so BUG-004 does not affect it.

## Open questions (not yet bugs)

- `forge/recall.py`: `stale_baseline_gaps` is reported but does not fail the
  gate. That may be intended (recall improved); if the baseline is meant to
  be exact, it is a missing check.
