# FORGE false-positive ledger

This ledger is intentionally separate from findings. A false positive is a
post-audit adjudication with a reproducible cause, a rule change, and a
regression test. It is not silently deleted from history.

| ID | Source run | Trigger | Root cause | Rule refined | Regression | Status |
|---|---|---|---|---|---|---|
| FP-001 | FORGE self-audit | `float()` near `verdict`/`score` | Naming proximity was used instead of return data flow | Shallow assignment/return propagation | `test_integrity_ignores_unrelated_float_telemetry_but_flags_return_value` | Resolved |
| FP-002 | FORGE self-audit | `json.dumps(payload)` in benchmark | Versioned inline dict was assigned to a name the detector did not follow | Track named versioned payloads | `test_integrity_recognizes_versioned_named_payload` | Resolved |
| FP-003 | FORGE self-audit | JSON embedded in HTML dashboard | Presentation serialization was confused with persisted artifact serialization | Exclude presentation-only serialization | `test_integrity_ignores_json_embedded_in_presentation_html` | Resolved |
| FP-004 | FORGE self-audit | Missing local `try/except` around report rendering | Explicit boundary error was classified as opaque failure | Preserve named error contract; refine classification | Existing incomplete-run error tests | Classified as detector FP |
| FP-005 | Recall-gap consolidation | `{"password": "Enter your password"}` | A direct dict label is structurally indistinguishable from a passphrase under a credential-shaped key | No suppression rule: a label heuristic would hide real passphrases | `variant-credential-dict` remains a positive secret regression | Accepted limitation |
| FP-006 | Command-injection canonical corpus | `subprocess.run(["convert", f"--name={name}"])` without `shell=True` | An argv element was confused with shell interpretation | Require a string command plus literal `shell=True`, or `os.system`/`os.popen` | `command_extended_benign` and revised command positive | Resolved |
| FP-007 | VIGÍA breadth audit | `_to_signal_safe` returning `_unanalyzed_signal(...)` while recording `self._signal_drops` | The skill missed direct returned `*_unanalyzed_*` markers and `*_drops` ledgers | Recognize explicit unanalyzed return markers and drop ledgers as F7 visibility | `variant-honest-degradation-returned-unanalyzed` (`regression_of: B-089`) | Resolved |
| FP-008 | VIGÍA breadth audit | Prefetch loop increments `unparsed` then returns `unparsed_files` | The skill did not recognize `AugAssign` output-visible parse counters as structural visibility | Recognize `unparsed += 1` and equivalent visible counters | `variant-honest-degradation-loop-unparsed-counter` | Resolved |
| FP-009 | Benign-code audit of CPython stdlib (`json`, `email`, `http`, `logging`, `csv`, `configparser`, `argparse`, `shlex`, `tarfile`), 126 findings | `token_type = 'phrase'` (49 class attributes in `email/_header_value_parser.py`) | A substring match on the identifier treated any name containing a credential word as a credential, although the word was only a modifier | The credential word must be the identifier's head noun (last segment), or `key` qualified by `api`/`secret`; applied to assignments, dict keys and `getenv` names. Stdlib credential findings 49 -> 0; canonical recall 29/29 and variant recall 32/39 unchanged; 0 FP on twins | `test_credential_word_as_a_modifier_is_not_a_hardcoded_credential` | Resolved |
| FP-010 | Same stdlib benign-code audit as FP-009 | `os.path.exists(name)`, `os.path.splitext(self.filename)`, `os.path.isfile(...)` on parameters in `logging` and `zipfile` | Every `os.path` function except `normpath`/`realpath`/`basename` counted as a traversal sink, although none reads or writes content; predicates and decompositions add no traversal capability | Only `os.path` functions that compose a new path stay sinks (`join`, `abspath`, `relpath`, `expanduser`, `expandvars`); `open()` and pathlib sinks unchanged. Stdlib path findings 45 -> 15 (total 77 -> 47); canonical 29/29, variant 32/39 and path-traversal 4/4, 6/7 unchanged; 0 FP on twins. A predicate on untrusted input remains at most an existence oracle, deliberately not reported as traversal. The 15 left are library APIs opening a caller's path (controllability `UNDETERMINED`), including the `zipfile` extraction join, which stay as leads | `test_os_path_predicates_and_decompositions_are_not_traversal_sinks` | Resolved |
| FP-011 | Same stdlib benign-code audit as FP-009 | `Parser.parse(self, fp, True)` in `email/parser.py`; `open(cls.DEFAULT)` in a classmethod | The security auditor's flow origins and the validate-at-the-boundary skill took every positional parameter as external input, a method's receiver included | `forge/ast_receivers.py` marks each method's receiver (first positional parameter of a function defined in a class body, except `@staticmethod`); only the two origin computations drop it. Stdlib findings 47 -> 42; canonical 29/29 and variant 32/39 unchanged; precision corpus 30 TP, 0 FP, 0 FN. Inter-procedural flows through `self` remain unmodelled: `open(self.path)` was only flagged because `self` counted as input | `test_a_method_receiver_is_not_external_input`, `test_boundary_skill_ignores_the_receiver` | Resolved |

## Entry contract

Future entries must include:

1. the exact source run and finding identity;
2. the triggering code pattern;
3. the evidence proving the finding is false or duplicated;
4. the minimal rule refinement;
5. a regression that would fail under the old rule;
6. the resulting disposition: resolved, accepted limitation, or still open.

The ledger demonstrates deterministic learning: FORGE improves by refining
rules and tests, not by silently training on or suppressing findings.
