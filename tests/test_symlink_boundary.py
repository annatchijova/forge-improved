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


def test_application_packages_named_like_output_directories_are_audited(tmp_path):
    # BUG-021: `target/` and `app/results/` excluded any path at any depth,
    # so imported application packages were never analyzed and were
    # reported as build output. Output directories that are not Python
    # packages (a setuptools build/, node_modules) stay excluded.
    repo = tmp_path / "repo"
    for directory in ("target", "app/results", "build/lib/pkg", "node_modules/x"):
        (repo / directory).mkdir(parents=True)
    for package in ("target", "app", "app/results", "build/lib/pkg"):
        (repo / package / "__init__.py").write_text("")
    (repo / "target" / "payload.py").write_text("def run(v):\n    return eval(v)\n")
    (repo / "app" / "results" / "handler.py").write_text("password = 'real-secret-value'\n")
    (repo / "build" / "lib" / "pkg" / "m.py").write_text("eval('1')\n")
    (repo / "node_modules" / "x" / "i.js").write_text("eval('1')\n")
    (repo / "main.py").write_text("from target import payload\nfrom app.results import handler\n")
    out = tmp_path / "out"
    Runtime(induction=False).audit(repo, out)
    flagged = {finding["module_path"] for finding in Runtime().get_findings(out)}
    assert {"target/payload.py", "app/results/handler.py"} <= flagged
    excluded = json.loads((out / "coverage-report.json").read_text())["skipped_reasons"]["excluded_by_policy"]
    assert "build/lib/pkg/m.py" in excluded and "node_modules/x/i.js" in excluded
