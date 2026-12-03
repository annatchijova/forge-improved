import json

from forge import Runtime
from forge.comparison import compare_runs


def test_compare_runs_reports_unchanged_and_new_findings(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("def run(value):\n    return eval(value)\n")
    first = tmp_path / "first"
    second = tmp_path / "second"
    Runtime().audit(repo, first)
    (repo / "security.py").write_text("password = 'real-secret'\n")
    Runtime().audit(repo, second)
    result = compare_runs(first, second)
    assert result["current_findings"] >= result["previous_findings"]
    assert "coverage_delta" in result
    assert result["coverage_comparable"] is False
    assert result["coverage_delta"] is None
    assert result["comparison_input"]["previous"]["scope_hash"] != result["comparison_input"]["current"]["scope_hash"]
    assert len(result["unchanged"]) >= 1


def test_compare_runs_emits_coverage_delta_only_for_identical_scope(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("x = 1\n")
    first, second = tmp_path / "first", tmp_path / "second"
    Runtime().audit(repo, first)
    Runtime().audit(repo, second)
    result = compare_runs(first, second)
    assert result["coverage_comparable"] is True
    assert result["coverage_delta"] == {"numerator": 0, "denominator": 1}


def test_compare_runs_rejects_tampered_run(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("x = 1\n")
    run = tmp_path / "run"
    Runtime().audit(repo, run)
    sealed = run / "verification-manifest.sealed.json"
    data = json.loads(sealed.read_text())
    data["reported_chain_length"] = 99
    sealed.write_text(json.dumps(data))
    try:
        compare_runs(run, run)
    except ValueError as exc:
        assert "unverified" in str(exc)
    else:
        raise AssertionError("tampered runs must not be compared")


def _audit(runtime, repo, out):
    runtime.audit(repo, out)
    return out


def test_an_edit_above_an_unchanged_finding_does_not_resolve_it(tmp_path):
    from forge import Runtime
    from forge.comparison import compare_runs

    repo = tmp_path / "repo"
    repo.mkdir()
    source = "def run(value):\n    return eval(value)\n"
    (repo / "main.py").write_text(source)
    runtime = Runtime(induction=False)
    before = _audit(runtime, repo, tmp_path / "before")
    (repo / "main.py").write_text("# an unrelated comment\n\n" + source)
    after = _audit(runtime, repo, tmp_path / "after")
    delta = compare_runs(before, after)
    assert delta["previous_findings"] == delta["current_findings"] >= 1
    assert delta["resolved"] == [] and delta["new"] == []
    assert len(delta["unchanged"]) == delta["current_findings"]


def test_identical_constructs_are_counted_and_one_removal_resolves_exactly_one(tmp_path):
    from forge import Runtime
    from forge.comparison import compare_runs

    repo = tmp_path / "repo"
    repo.mkdir()
    twice = "def run(value):\n    return eval(value)\n\ndef again(value):\n    return eval(value)\n"
    (repo / "main.py").write_text(twice)
    runtime = Runtime(induction=False)
    before = _audit(runtime, repo, tmp_path / "before")
    (repo / "main.py").write_text("def run(value):\n    return eval(value)\n")
    after = _audit(runtime, repo, tmp_path / "after")
    delta = compare_runs(before, after)
    assert delta["previous_findings"] == 2 and delta["current_findings"] == 1
    assert len(delta["resolved"]) == 1 and delta["new"] == [] and len(delta["unchanged"]) == 1


def test_a_real_fix_is_still_resolved(tmp_path):
    from forge import Runtime
    from forge.comparison import compare_runs

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("def run(value):\n    return eval(value)\n")
    runtime = Runtime(induction=False)
    before = _audit(runtime, repo, tmp_path / "before")
    (repo / "main.py").write_text("import ast\ndef run(value):\n    return ast.literal_eval(value)\n")
    after = _audit(runtime, repo, tmp_path / "after")
    delta = compare_runs(before, after)
    assert len(delta["resolved"]) == delta["previous_findings"] >= 1
    assert delta["unchanged"] == []
