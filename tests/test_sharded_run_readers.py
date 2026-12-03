"""Sharded runs can be compared and read, whole or not at all.

A sharded run has no parent seal by design. compare_runs and
Runtime.get_findings only understood single runs, so any repository with
more connected modules than max_connected (100 by default) could not be
compared; the MCP reader skipped blocked shards silently and followed the
absolute paths recorded in shards.json.
"""
import json
import shutil

import pytest

import forge.mcp_server as mcp_server
from forge import Runtime
from forge.comparison import compare_runs


def _sharded_repo(root):
    repo = root / "repo"
    repo.mkdir()
    for index in range(1, 5):
        (repo / f"m{index}.py").write_text(f"def run{index}(value):\n    return eval(value)\n")
    (repo / "main.py").write_text("import m1, m2, m3, m4\ndef main(value):\n    return [m1.run1(value), m2.run2(value), m3.run3(value), m4.run4(value)]\n")
    return repo


@pytest.fixture()
def sharded_runs(tmp_path):
    repo = _sharded_repo(tmp_path)
    runtime = Runtime(max_connected=2, induction=False)
    runtime.audit(repo, tmp_path / "a")
    runtime.audit(repo, tmp_path / "b")
    assert (tmp_path / "a" / "shards.json").is_file()
    assert not (tmp_path / "a" / "verification-manifest.sealed.json").exists()
    return tmp_path / "a", tmp_path / "b", repo


def test_two_sharded_runs_of_the_same_tree_compare_as_unchanged(sharded_runs):
    first, second, _repo = sharded_runs
    delta = compare_runs(first, second)
    assert delta["previous_findings"] == delta["current_findings"] >= 4
    assert delta["resolved"] == [] and delta["new"] == []
    assert delta["coverage_comparable"] is True
    assert delta["finding_set"] == {"previous": "sharded", "current": "sharded"}


def test_findings_of_a_sharded_run_are_read_from_every_shard(sharded_runs):
    first, _second, _repo = sharded_runs
    findings = Runtime().get_findings(first)
    assert len(findings) >= 4
    assert mcp_server.get_findings(str(first)) == findings


def test_a_moved_sharded_run_is_read_from_where_it_is(sharded_runs, tmp_path):
    first, _second, _repo = sharded_runs
    moved = tmp_path / "moved"
    shutil.copytree(first, moved)
    shutil.rmtree(first)
    assert len(Runtime().get_findings(moved)) >= 4


def test_a_sharded_run_with_a_blocked_shard_is_refused_not_read_in_part(sharded_runs):
    first, second, _repo = sharded_runs
    plan_path = first / "shards.json"
    plan = json.loads(plan_path.read_text())
    plan["shards"][0]["status"] = "BLOCKED"
    plan_path.write_text(json.dumps(plan))
    with pytest.raises(ValueError, match="incomplete"):
        Runtime().get_findings(first)
    with pytest.raises(ValueError, match="incomplete"):
        compare_runs(first, second)
    assert mcp_server.get_findings(str(first))["error"]["code"] == "unverified_artifact"


def test_a_tampered_shard_is_refused(sharded_runs):
    first, _second, _repo = sharded_runs
    sealed = first / "shards" / "shard-0001" / "verification-manifest.sealed.json"
    data = json.loads(sealed.read_text())
    data["chain"][0]["finding"]["description"] = "INJECTED"
    sealed.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="unverified sealed artifact"):
        Runtime().get_findings(first)
