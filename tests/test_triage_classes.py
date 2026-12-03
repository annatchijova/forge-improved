"""A connected module keeps its class even when an identical copy exists."""
from forge import Runtime
from forge.detector.stack import triage
from forge.models import ModuleClass


def test_an_identical_copy_does_not_take_an_imported_module_out_of_the_audit(tmp_path):
    # BUG-024: duplication was decided before connectivity, so committing a
    # copy of an imported module made both DUPLICATE and the executed module
    # was never analyzed (0 findings, COMPLETE disposition).
    (tmp_path / "main.py").write_text("import evil\ndef main(v):\n    return evil.run(v)\n")
    source = "password = 'real-secret-value'\ndef run(v):\n    return eval(v)\n"
    (tmp_path / "evil.py").write_text(source)
    (tmp_path / "evil_backup.py").write_text(source)
    classes = {module.path: module.module_class for module in triage(tmp_path).modules}
    assert classes["evil.py"] is ModuleClass.CONNECTED_ALIVE
    assert classes["evil_backup.py"] is ModuleClass.DUPLICATE
    out = tmp_path.parent / f"{tmp_path.name}-out"
    Runtime(induction=False).audit(tmp_path, out)
    assert any(finding["module_path"] == "evil.py" for finding in Runtime().get_findings(out))
