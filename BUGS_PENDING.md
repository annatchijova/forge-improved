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

## Decisions awaiting the maintainer

Each needs a contract choice before code changes; the evidence is in the
entry below.

1. **BUG-016 — is an unhandled `json.loads` that lets `JSONDecodeError`
   escape a finding?** If yes, induction must treat a named error escaping
   its function as a boundary gap. If no, the canonical case
   `recall-parser-boundary` is wrong and becomes falsified by induction
   (static detection stays). The detector fix for `def parse(` lines applies
   either way; it is prepared in `docs/patches/bug016-def-line-parser.patch`
   (detector change plus corpus line 3 -> 4) and kept out of the code until
   this is decided.
2. **BUG-011 — does the induction confinement level enter the seal?** Inside
   the sealed payload it is honest but makes the seal host-dependent (the
   same code sealed on a host with and without Landlock differs); beside it,
   the seal stays reproducible but the guarantee is not sealed.
3. **Open question — should `forge/report.py` render findings of an artifact
   that failed verification?** It does, under a FAILED banner;
   `forge/tiered_report.py` withholds them.
4. **Open question — should stale baseline gaps fail the recall gate?** They
   are reported but do not fail it.

## Open

### BUG-011 — Induction results do not record whether the worker was kernel-confined (`DECISION`)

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
- **Why it weighs more now:** since BUG-019, a confined worker cannot read
  host files, `/proc` or the auditor's keys, while an unconfined one (no
  Landlock) still can read files and `/proc`. Whether a given verdict was
  produced under that protection is now a material fact about the evidence,
  and the record still does not carry it.

### BUG-016 — Parser hypotheses anchored on `def parse(` lines, and induction verdicts depended on it (`DECISION`)

- **Where:** `forge/hypotheses.py` (`_candidates`), interacting with
  `forge/induction.py` (`at_hypothesized_call`).
- **Reproduction:** the pattern `\bparse\s*\(` is matched against the whole
  line, so `def parse(raw):` is itself a "parser call". On benign stdlib code
  12 of 19 parser findings point at a definition line. In
  `tests/corpus/bug/parser-unhandled` the finding sits on line 3
  (`def parse(raw):`); the real call, `json.loads(raw)`, is on line 4 and was
  merged into it.
- **Why it is more than a false positive:** induction then runs the function,
  sees `JSONDecodeError` raised on line 4, finds it "not at the hypothesized
  call" (line 3) and returns `ERROR_PATH_REACHABLE`, which keeps the finding.
  Anchored on the right line, FORGE's own rule (`JSONDecodeError` is a named
  boundary error) returns `FALSIFIED`. Measured over `tests/corpus`, the fix
  changes the 28 induction records to 22: five parser
  `ERROR_PATH_REACHABLE` and one `FALSIFIED` disappear, all in modules whose
  function is named `parse`. Any real audit of code with a function named
  `parse` (or a call on a `def` line) may carry the same inflated
  `ERROR_PATH_REACHABLE` verdicts.
- **The ground-truth conflict:** the canonical case `recall-parser-boundary`
  ("unhandled json.loads is statically detected and inducted") and the
  precision case `bug-parser-unhandled` expect a surviving finding on line 3.
  With the fix and the line corrected to 4, the canonical recall gate fails
  (`parser-boundary` 0.5), because induction falsifies it. The corpus and the
  induction semantics disagree; the defect hid the disagreement.
- **Decision needed:** is an unhandled `json.loads` that lets
  `JSONDecodeError` escape a finding? If yes, the induction rule for named
  errors must change (an uncaught named error escaping its function is still
  a boundary gap). If no, the canonical case is wrong and becomes falsified by
  induction (static detection stays). Either way the detector fix applies.
- **Prepared fix:** kept out of the branch until the decision, as a patch
  (definition headers dropped before matching; corpus line 3 -> 4).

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
| BUG-012 | Under Landlock, hostile target code could still change an outside file's mode, times or extended attributes (`fchmod`, `posix.chmod`, `posix.utime`, `setxattr`), since Landlock does not mediate metadata. A seccomp filter in the worker now denies those families plus io_uring, foreign-architecture and x32 syscalls | `f9de3f8` | `tests/test_induction_confinement.py` |
| BUG-017 | `archive_ref` placed `ref` before its trailing `--`, which only ends options for what follows; `archive_ref(repo, "--output=FILE")` truncated FILE to 0 bytes before git failed (reproduced). Latent: `audit_ref` passes the commit id `resolve_ref` returns, and `resolve_ref`/`merge_base`/`changed_files` reject flag-shaped refs (verified). `archive_ref` now refuses option-shaped or padded refs, and the earlier test that only checked for an error now checks the file too | `d5aced5` | `tests/test_git_refs.py` |
| BUG-018 | Discovery followed a symlinked file out of the audited tree and analyzed it as repository source: a hostile repository's `settings.py -> /host/file` copied host lines into sealed evidence (reproduced) and hashed host bytes into the sealed snapshot. Such files are now skipped before any read as `symlink_outside_repository`, declared in the disposition's evidence boundary, and hashed as a marker; symlinks resolving inside the tree are still analyzed | `cfe0149` | `tests/test_symlink_boundary.py` |
| BUG-019 | A hostile repository audited with induction exfiltrated the auditor's `FORGE_SEAL_HMAC_KEY` and `FORGE_ATTESTATION_KEY` (and any readable host file) into sealed evidence by raising them in an exception message (reproduced); with the keys, anyone holding the report could forge seals. The worker now scrubs its environment to an allowlist and Landlock confines reads to the audited tree, the Python installation, the FORGE package and system libraries, with `/proc` unreadable (`/proc/self/environ` keeps the original environment). Without Landlock, `/proc` and host files remain readable | `1f50bfe` | `tests/test_induction_confinement.py` |
| BUG-020 | `audit_ref` and `compare_refs` extracted the ref with `git archive`, which applies `export-ignore`/`export-subst` from the audited tree's own `.gitattributes`: one line hid a committed module (an `eval` and a credential) from the audit, with nothing in coverage (reproduced: 0 findings by ref, 2 on the working tree). The committed tree is now read blob by blob with `git ls-tree` and `git cat-file --batch`, applying no attributes | `5b21100` | `tests/test_git_refs.py` |
| BUG-021 | Policy exclusion matched generic output-directory names (`target`, `build`, `dist`, `results`, `artifacts`, `dependencies`, ...) as any path component at any depth, so imported application packages such as `target/` or `app/results/` were never analyzed (reproduced: 0 findings over an `eval` and a credential) and the report called them dependency or build output. Those names now exclude only when the directory is not a Python package; dependency trees and caches stay unconditional | `a2e4e19` | `tests/test_symlink_boundary.py` |
| BUG-022 | The proposal loop ran the audited repository's tests with the auditor's full environment and copied their output into `loop-report.json`; a `run_tests.py` printing `FORGE_SEAL_HMAC_KEY` and `FORGE_ATTESTATION_KEY` put both keys in the report (reproduced). The test subprocess now runs without FORGE's signing keys; the rest of the environment is kept for the repository's own configuration | `5c6566b` | `tests/test_loop.py` |
| BUG-023 | CRONOS chain verification passed after the newest entries were deleted: removal breaks no backward link (reproduced: `verify()` stayed `(True, [])`). Verification now also requires every closed trace's recorded `entry_hash` to exist in the chain. An editor who deletes both trace rows and entries remains undetectable without a key or external anchor, now stated in the module | `70e6f40` | `tests/test_runtime_trace.py` |
| BUG-024 | Triage decided duplication before connectivity, so committing an identical copy of an imported module (`evil_backup.py`) made both copies DUPLICATE and the module the entry point executes was never analyzed (reproduced: 0 findings, COMPLETE disposition). Connectivity now wins; unconnected copies stay DUPLICATE. On the `SKILLS` repository this had kept six executable scripts with copies under `red-team/` (12 files) out of every audit: findings 7 -> 27 | `35119c4` | `tests/test_triage_classes.py` |
| BUG-025 | The JavaScript `child_process` rule skipped every line that merely contained the text `require` or `import`, so `exec("cat " + importantFile)` and `exec(required)` were invisible (reproduced); and despite its comment it bound only destructured imports, so `const cp = require(...); cp.exec(...)`, `import * as p from ...`, chained `require("child_process").exec(...)` and the `node:` specifier were never seen. Only real import declarations are skipped now, and module aliases, chained calls and `node:` are bound | `54ea3e7` | `tests/test_languages.py` |

## Detection gaps closed

Not logic defects: idiomatic vulnerable forms the language packs did not
recognize, found by probing each pack with common forms (35 of 39 were
already detected).

| Gap | Commit | Regression test |
|---|---|---|
| C#: SQL built by assignment to `CommandText` (`cmd.CommandText = $"... {id}"`, or inside a `new SqlCommand { ... }` initializer) was never seen, since the rule only inspected call arguments; same construction and SQL-keyword conditions now apply to the assignment | `ed73418` | `tests/test_languages.py` |
| Ruby: `open(x)` / `Kernel.open(x)` with a non-literal argument runs a command when it starts with a pipe; now reported as `subprocess` (`File.open`, `obj.open`, `URI.open` and literal arguments are not) | `ed73418` | `tests/test_languages.py` |

Still open, by choice: Ruby `obj.send(params[:m])` (dynamic dispatch), Java
`ScriptEngine.eval(...)` (`eval` is too generic a method name without type
information), and Ruby `open x` without parentheses.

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
- **Option injection through `audit_ref`/`compare_refs`**: `resolve_ref`,
  `merge_base` and `changed_files` reject `--output=...`, `-h`, `--all`,
  `--git-dir=...`, `@{-1}` and similar refs against real git (only the
  directly called `archive_ref` was exposed: BUG-017).
- **`--verify-syntax`**: `ruby -c`, `php -l` and `node --check` parse without
  executing the audited code.
- **Writes into the audited tree without induction**: a full audit with
  induction disabled leaves no `__pycache__` or other file behind.
- **CRONOS `steps_hash` downgrade**: nulling it changes the entry hash and
  breaks the cascade; deleting a trace's steps is detected.
- **Regular-expression denial of service in the language packs**: the 103
  compiled patterns of the language packs and lexical agents were run
  against 48 adversarial inputs of 3,000 repetitions (spaces, identifiers,
  parentheses, quotes, separators, call prefixes) with no case above 0.2 s;
  full audits of twelve adversarial 20,000-repetition files per language
  (nested parentheses, unterminated strings and comments, long
  concatenations, generics, templates, heredocs) finished within 2 s, and
  quadrupling the input to 80,000 roughly tripled the time (linear).

- **Sharding invariant**: the same repository audited unsharded and with
  `max_connected=3` yields the same finding set by the line-independent
  identity of BUG-014 (corpus 112 = 112, stdlib 41 = 41, SKILLS 27 = 27; no
  finding exclusive to either mode).
- **MCP `run_skill`**: the skill name is checked against the loaded skills,
  and the skills root is the package's own directory, not a caller-supplied
  path; unsandboxed plugin execution is the documented threat model in
  `DECISIONS.md`.

## Surfaces not yet reviewed

- Language packs (Java, C#, Ruby, PHP, C/C++, JavaScript/TypeScript) beyond
  the benign-code audits recorded in `DECISIONS.md` and the denial-of-service
  check above: their detection rules have not been audited for false
  negatives or evasion.
- The MCP servers as a whole (`forge/mcp_server.py`, `forge/loop_mcp.py`,
  `forge/cronos_mcp_server.py`) beyond the tools touched by BUG-013, BUG-015
  and BUG-022.
- The specialized agents (`forge/agents/`) beyond the false positives in
  `docs/false-positive-ledger.md` (FP-009 to FP-020).

## Open questions (not yet bugs)

- `forge/report.py` verifies the seal and shows `Chain integrity: FAILED`,
  but still renders the findings of an artifact that failed verification.
  `forge/tiered_report.py` withholds them in the same situation. Rendering
  can be a deliberate forensic view of a broken artifact; if not, the two
  reports should agree.

- `forge/recall.py`: `stale_baseline_gaps` is reported but does not fail the
  gate. That may be intended (recall improved); if the baseline is meant to
  be exact, it is a missing check.
