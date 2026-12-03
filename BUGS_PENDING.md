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
| BUG-005 | A verifier holding the seal key accepted an altered artifact whose authentication tag was stripped; now `MISSING` and `ok: False` unless `--allow-unauthenticated` | `ca62707` | `tests/test_sealing.py` |
| BUG-006 | An artifact could declare itself `EPHEMERAL` (or drop its attestation) to skip a verifier's persistent key; now `ok: False` unless `--allow-ephemeral-attestation` | `ca62707` | `tests/test_sealing.py` |
| BUG-008 | `verify_sealed` crashed on 7 malformed shapes (non-object top level, manifest or chain entry; non-list chain; a float anywhere, which a JSON `0.5` produces) and returned an incomplete result for an unsupported canonicalize version; now every case is a complete `ok: False` verdict | `eee2797` | `tests/test_sealing.py` |
| BUG-007 | `finding_set_digest` was written into the manifest but never verified, so tail truncation with an edited `reported_chain_length` passed; now checked against the chain's findings (a full-access attacker without keys can still recompute it, as documented) | `eb1b689` | `tests/test_sealing.py` |
| BUG-009 | `canonical_json` coerced dict keys with `str()`, so `{1: a, "1": b}` encoded like `{"1": b}` and silently dropped `a`; non-string keys are now refused like floats. Instrumenting the full suite found no sealed payload with non-string keys, and encodings of string-keyed payloads are byte-identical | `aadddff` | `tests/test_sealing.py` |
| BUG-010 | Recall floor, variant-regression and precision/recall/F1 gates compared floats rounded to six places, so `8999996/10000000` passed a `0.90` floor; gates now decide on exact `Fraction`s from the counts, CLI thresholds parse as `Fraction`, and the rounded values remain display only | `c3d595c` | `tests/test_precision.py`, `tests/test_recall.py` |
| BUG-013 | `Runtime.get_findings`, the MCP `get_findings` tool (single and sharded runs) and `recommend` read sealed chains without verifying them, so an altered artifact (`verify: ok False`) delivered injected text to agents as sealed evidence; the evidence-package markdown printed `Seal: VERIFIED` whenever a chain existed. All now verify first | `bbac0d2` | `tests/test_unverified_findings_boundary.py` |
| BUG-014 | Cross-run comparison keyed findings by line number (in evidence and inside the description), so any edit above an unchanged finding reported it as both `resolved` and `new` (false "new" alarms on every such PR in `compare_refs`); identity is now line- and column-independent, with ordinals for identical constructs. Comparison schema `1.2` | `4c347ff` | `tests/test_comparison.py` |
| BUG-015 | `compare_runs`, `compare_refs`, the MCP `compare_audits` tool and `Runtime.get_findings` failed on every sharded run (any repository with more connected modules than `max_connected`, 100 by default); the MCP reader skipped blocked shards silently and followed absolute paths from `shards.json`. One loader now reads single and sharded runs, verifies every seal, refuses a run with an incomplete shard, and locates shards from the run directory | `59c5438` | `tests/test_sharded_run_readers.py` |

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

- `forge/report.py` verifies the seal and shows `Chain integrity: FAILED`,
  but still renders the findings of an artifact that failed verification.
  `forge/tiered_report.py` withholds them in the same situation. Rendering
  can be a deliberate forensic view of a broken artifact; if not, the two
  reports should agree.

- `forge/recall.py`: `stale_baseline_gaps` is reported but does not fail the
  gate. That may be intended (recall improved); if the baseline is meant to
  be exact, it is a missing check.
