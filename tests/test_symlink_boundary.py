"""A symlink in the audited tree that resolves outside it is never read.

Discovery followed a symlinked file out of the repository and analyzed it
as source, copying host lines into sealed evidence and hashing host bytes
into the sealed snapshot.
"""
import json

from forge import Runtime
from forge.detector.stack import discover_files
from forge.snapshot import snapshot_sha256


def _repo_with_outside_link(tmp_path, host_text):
    host = tmp_path / "host"
    host.mkdir()
    (host / "secret_settings.py").write_text(host_text)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "settings.py").symlink_to(host / "secret_settings.py")
    (repo / "main.py").write_text("import settings\n")
    return repo


def test_an_outside_symlink_is_skipped_declared_and_not_copied_into_artifacts(tmp_path):
    repo = _repo_with_outside_link(tmp_path, "HOST_ONLY_MARKER = 1\ndef run(v):\n    return eval(v)\n")
    out = tmp_path / "out"
    Runtime(induction=False).audit(repo, out)
    coverage = json.loads((out / "coverage-report.json").read_text())
    assert coverage["skipped_reasons"]["symlink_outside_repository"] == ["settings.py"]
    assert not any(finding["module_path"] == "settings.py" for finding in Runtime().get_findings(out))
    for artifact in out.rglob("*"):
        if artifact.is_file():
            assert "HOST_ONLY_MARKER" not in artifact.read_text(errors="replace"), artifact
    metrics = json.loads((out / "metrics.json").read_text())
    assert any("symlinks_outside_repository_not_read" in item for item in metrics["audit_disposition"]["evidence_boundary"])


def test_the_sealed_snapshot_does_not_depend_on_the_outside_target(tmp_path):
    repo = _repo_with_outside_link(tmp_path, "value = 1\n")
    files = discover_files(repo, include_excluded=True)
    before = snapshot_sha256(repo.resolve(), [repo.resolve() / path.relative_to(repo) for path in files])
    (tmp_path / "host" / "secret_settings.py").write_text("value = 2\n")
    after = snapshot_sha256(repo.resolve(), [repo.resolve() / path.relative_to(repo) for path in files])
    assert before == after


def test_a_symlink_inside_the_tree_is_still_analyzed(tmp_path):
    repo = tmp_path / "repo"
    (repo / "real").mkdir(parents=True)
    (repo / "real" / "impl.py").write_text("def run(v):\n    return eval(v)\n")
    (repo / "alias.py").symlink_to(repo / "real" / "impl.py")
    (repo / "main.py").write_text("import alias\n")
    out = tmp_path / "out"
    Runtime(induction=False).audit(repo, out)
    coverage = json.loads((out / "coverage-report.json").read_text())
    assert not coverage["skipped_reasons"].get("symlink_outside_repository")
