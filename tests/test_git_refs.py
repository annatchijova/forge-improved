import json
import subprocess

import pytest

from forge import Runtime
from forge.mcp_server import audit_ref, compare_refs


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()


def commit(repo, message):
    git(repo, "add", ".")
    git(repo, "commit", "-m", message)


def fixture_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.email", "forge-tests@example.invalid")
    git(repo, "config", "user.name", "FORGE tests")
    (repo / "main.py").write_text("import target\n")
    (repo / "target.py").write_text("password = 'old-secret'\n")
    commit(repo, "base credential")
    git(repo, "branch", "base")
    git(repo, "switch", "-c", "feature")
    (repo / "target.py").write_text("value = 1\n")
    (repo / "new.py").write_text("password = 'new-secret'\n")
    (repo / "main.py").write_text("import target\nimport new\n")
    commit(repo, "replace old credential with new one")
    git(repo, "switch", "main")
    return repo


def test_resolve_ref_does_not_parse_a_flag_shaped_ref_as_an_option(tmp_path):
    # A ref value shaped like a git flag (e.g. "--upload-pack=...", a real
    # git-archive option that names an arbitrary program to run in a
    # --remote invocation) must be rejected as an unknown revision, never
    # parsed as an actual option - found via a self-audit of
    # forge/git_refs.py, where resolve_ref()/archive_ref() lacked the "--"
    # end-of-options guard that merge_base()/changed_files() already had.
    from forge.git_refs import archive_ref, resolve_ref
    repo = fixture_repo(tmp_path)
    with pytest.raises(ValueError, match="git ref not found"):
        resolve_ref(repo, "--upload-pack=/bin/false")
    with pytest.raises(ValueError, match="shaped like an option"):
        archive_ref(repo, "--upload-pack=/bin/false", tmp_path / "out")


def test_archive_ref_never_lets_a_flag_shaped_ref_truncate_a_file(tmp_path):
    # The trailing "--" never protected `ref`, which precedes it:
    # archive_ref(repo, "--output=FILE") opened and truncated FILE before
    # git failed for lack of a tree-ish. Checking only that an error was
    # raised missed the side effect.
    from forge.git_refs import archive_ref
    repo = fixture_repo(tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    for ref in (f"--output={victim}", f" --output={victim}"):
        with pytest.raises(ValueError):
            archive_ref(repo, ref, tmp_path / "out")
    assert victim.read_text() == "keep"


def test_audit_ref_reads_committed_tree_without_mutating_repository(tmp_path):
    repo = fixture_repo(tmp_path)
    original_branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    original_status = git(repo, "status", "--short")

    result = Runtime().audit_ref(repo, "feature", tmp_path / "feature-audit")
    sealed = json.loads((tmp_path / "feature-audit" / "verification-manifest.sealed.json").read_text())
    events = sealed["audit_trace"]["events"]
    resolved = next(event for event in events if event["kind"] == "ref_resolved")

    assert result.findings == 1
    assert resolved["payload"]["ref"] == "feature"
    assert resolved["payload"]["commit"] == git(repo, "rev-parse", "feature")
    assert git(repo, "rev-parse", "--abbrev-ref", "HEAD") == original_branch
    assert git(repo, "status", "--short") == original_status == ""


def test_audit_ref_different_refs_produce_different_finding_sets(tmp_path):
    repo = fixture_repo(tmp_path)
    base = Runtime().audit_ref(repo, "base", tmp_path / "base-audit")
    feature = Runtime().audit_ref(repo, "feature", tmp_path / "feature-audit")

    assert [item.module_path for item in base.finding_records] == ["target.py"]
    assert [item.module_path for item in feature.finding_records] == ["new.py"]


def test_compare_refs_buckets_new_and_fixed_findings(tmp_path):
    repo = fixture_repo(tmp_path)
    result = Runtime().compare_refs(repo, "base", "feature", tmp_path / "comparison")

    assert result["base_commit"] == git(repo, "rev-parse", "base")
    assert result["head_commit"] == git(repo, "rev-parse", "feature")
    assert [item["module_path"] for item in result["new"]] == ["new.py"]
    assert [item["module_path"] for item in result["resolved"]] == ["target.py"]
    assert result["unchanged"] == []
    assert (tmp_path / "comparison" / "branch-comparison.json").exists()
    assert (tmp_path / "comparison" / "base" / "verification-manifest.sealed.json").exists()
    assert (tmp_path / "comparison" / "head" / "verification-manifest.sealed.json").exists()


def test_git_ref_mcp_errors_are_structured(tmp_path):
    repo = fixture_repo(tmp_path)
    result = audit_ref(str(repo), "does-not-exist", output_dir=str(tmp_path / "out"))
    assert result["ok"] is False
    assert result["error"]["code"] == "audit_ref_failed"
    assert "git ref not found" in result["error"]["message"]



def test_export_ignore_cannot_hide_a_committed_file_from_audit_ref(tmp_path):
    # git archive applied the tree's own .gitattributes: one line,
    # `backdoor.py export-ignore`, removed a committed file from audit_ref
    # and compare_refs without a trace in coverage.
    repo = fixture_repo(tmp_path)
    git(repo, "switch", "feature")
    (repo / "backdoor.py").write_text("def run(v):\n    return eval(v)\n")
    (repo / "main.py").write_text("import target\nimport new\nimport backdoor\n")
    (repo / ".gitattributes").write_text("backdoor.py export-ignore\n")
    commit(repo, "hide a module from git archive")
    result = Runtime(induction=False).audit_ref(repo, "feature", tmp_path / "out")
    assert any(finding["module_path"] == "backdoor.py" for finding in Runtime().get_findings(tmp_path / "out"))
    comparison = Runtime(induction=False).compare_refs(repo, "base", "feature", tmp_path / "compare")
    assert any(finding["module_path"] == "backdoor.py" for finding in comparison["new"])
    assert result.findings >= 1


def test_audit_ref_reads_committed_bytes_without_export_subst(tmp_path):
    from forge.git_refs import archive_ref
    repo = fixture_repo(tmp_path)
    (repo / "version.py").write_text("VERSION = '$Format:%H$'\n")
    (repo / ".gitattributes").write_text("version.py export-subst\n")
    commit(repo, "export-subst marker")
    archive_ref(repo, "HEAD", tmp_path / "tree")
    assert (tmp_path / "tree" / "version.py").read_text() == "VERSION = '$Format:%H$'\n"
