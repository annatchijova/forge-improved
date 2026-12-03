from forge.agents.security_auditor import audit as security_audit
from forge.agents.web_auditor import audit as web_audit
from forge.agents.integrity_inspector import inspect as integrity_inspect
from forge.models import Evidence, Finding
from types import SimpleNamespace

from forge.runtime import _agent_finding, _deduplicate_findings, _with_severity
from forge.severity import is_test_module, severity_for


def _write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_python_path_barriers_propagate_and_remain_line_sensitive(tmp_path):
    _write(tmp_path, "safe.py", """\
import os
def save(slug):
    filename = os.path.basename(slug)
    safe_name = filename
    return open(safe_name)
""")
    _write(tmp_path, "allowlisted.py", """\
ALLOWED = {"safe.txt"}
def load(name):
    if name not in ALLOWED:
        raise ValueError(name)
    return open(name)
""")
    _write(tmp_path, "unsafe.py", """\
def load(name):
    return open(name)
""")
    _write(tmp_path, "late.py", """\
import os
def load(name):
    result = open(name)
    name = os.path.basename(name)
    return result
""")
    findings = security_audit(tmp_path).findings
    assert [(item.path, item.line) for item in findings if item.family == "path-traversal"] == [
        ("late.py", 3), ("unsafe.py", 2),
    ]


def test_path_controllability_distinguishes_http_from_internal_constant_helper(tmp_path):
    _write(tmp_path, "routes.py", """\
@app.post("/upload")
def upload(path):
    return open(path)
""")
    _write(tmp_path, "internal.py", """\
from pathlib import Path
def _load(path):
    return open(path)
def analyze():
    return _load(Path(__file__))
""")
    by_path = {item.path: item for item in security_audit(tmp_path).findings if item.family == "path-traversal"}
    assert by_path["routes.py"].controllability == "ATTACKER_CONTROLLED"
    assert by_path["internal.py"].controllability == "INTERNAL_ONLY"
    assert severity_for("internal.py", "CODE FACT", "path reaches open()", family="path-traversal", controllability="INTERNAL_ONLY") == "MEDIUM"


def test_mixed_private_helper_callers_never_degrade_to_internal_only(tmp_path):
    _write(tmp_path, "mixed.py", """\
@app.post("/read")
def read(request):
    return _sink(request.args["path"])

def _sink(path):
    return open(path)

def startup():
    return _sink("config.json")
""")
    finding = next(item for item in security_audit(tmp_path).findings if item.family == "path-traversal")
    assert finding.controllability == "UNDETERMINED"


def test_web_path_sanitizer_names_propagate_to_sink(tmp_path):
    _write(tmp_path, "safe.ts", "const slug = path.basename(input);\nconst filename = slug;\nfs.writeFileSync(filename, data);\n")
    _write(tmp_path, "unsafe.ts", "fs.writeFileSync(input, data);\n")
    findings, _ = web_audit(tmp_path)
    assert [(item.path, item.family) for item in findings if item.family == "path-traversal"] == [("unsafe.ts", "path-traversal")]


def test_web_multiline_unresolved_path_is_explicit_observation(tmp_path):
    _write(tmp_path, "pending.ts", "fs.writeFileSync(\n  buildTarget(input),\n  body\n);\n")
    findings, _ = web_audit(tmp_path)
    path_findings = [item for item in findings if item.family == "path-traversal"]
    assert path_findings and "requires verification" in path_findings[0].description


def test_dedup_identity_collapses_variable_names_but_preserves_occurrences():
    first = Finding("OBSERVED", "CODE FACT", "app.py", "unversioned serialization", (Evidence("source", "app.py:7", "json.dumps(payload)"),), "first")
    second = Finding("OBSERVED", "CODE FACT", "app.py", "unversioned serialization", (Evidence("source", "app.py:7", "json.dumps(report)"),), "second")
    result = _deduplicate_findings([first, second])
    assert len(result) == 1
    assert result[0].occurrences == ("app.py:7", "app.py:7")


def test_dedup_keeps_distinct_path_sinks_on_the_same_line(tmp_path):
    _write(tmp_path, "main.py", "def load(a, b): open(a); open(b)\n")
    raw = [item for item in security_audit(tmp_path).findings if item.family == "path-traversal"]
    assert len(raw) == 2
    assert len({item.column for item in raw}) == 2
    findings = [_agent_finding("security_auditor", item) for item in raw]
    result = _deduplicate_findings(findings)
    assert len(result) == 2
    assert {item.evidence[0].source for item in result} == {
        item.evidence[0].source for item in findings
    }


def test_money_as_float_covers_literals_division_and_sql_dialects_without_decimal_fp(tmp_path):
    _write(tmp_path, "money.py", """\
def compute(price_cents, count):
    average_price = price_cents / count
    total = 12.50
    return average_price + total

connection.execute("CREATE TABLE ledger (total DOUBLE, fee NUMERIC, name TEXT)")
""")
    _write(tmp_path, "exact.py", """\
from decimal import Decimal
def compute(price_cents, count):
    total = Decimal("12.50")
    return total
connection.execute("CREATE TABLE ledger (total DECIMAL, name TEXT)")
""")
    findings = integrity_inspect(tmp_path).findings
    assert sorted((item.path, item.line) for item in findings if item.family == "money-as-float") == [
        ("money.py", 2), ("money.py", 3), ("money.py", 6), ("money.py", 6),
    ]


def test_is_test_module_matches_test_paths_not_lookalikes():
    for path in ("test/run.js", "tests/foo.py", "src/foo.test.js", "__tests__/x.py",
                 "test/fixtures/a.js", "spec/thing_spec.py"):
        assert is_test_module(path), path
    for path in ("lib/parser.js", "src/latest.py", "bin/zone38.js", "app/contest.py"):
        assert not is_test_module(path), path


def test_boundary_findings_downweighted_in_test_modules_only():
    base = dict(epistemic_level="CODE FACT", description="path traversal via open",
                controllability="UNDETERMINED", exploitability="NOT_ASSESSED")
    # Real production module: unchanged (MEDIUM under UNDETERMINED controllability).
    assert severity_for("src/app.py", family="path-traversal", **base) == "MEDIUM"
    # Same finding inside a test module: down-weighted to LOW.
    assert severity_for("test/run.js", family="path-traversal", **base) == "LOW"
    assert severity_for("test/run.js", family="parser-boundary", **base) == "LOW"
    # Other families are NOT down-weighted in tests (a hardcoded credential still matters).
    assert severity_for("test/run.js", family="credential", **base) == "MEDIUM"


def test_downweight_names_the_reason_and_keeps_the_finding():
    item = SimpleNamespace(description="path traversal via open", path="test/run.js",
                           line=10, family="path-traversal", column=None,
                           controllability="UNDETERMINED", exploitability="NOT_ASSESSED")
    finding = _with_severity(_agent_finding("security_auditor", item), family="path-traversal")
    assert finding.severity == "LOW"                    # down-weighted
    assert finding.module_path == "test/run.js"         # present, not suppressed
    assert "test module" in finding.reasoning.lower()   # the degradation is named (honest)


def test_credential_word_as_a_modifier_is_not_a_hardcoded_credential(tmp_path):
    # FP-009: a substring match read `token_type = 'phrase'` (49 times in
    # the stdlib email header parser) as a hardcoded secret. The credential
    # word must be the identifier's head noun, not a modifier.
    (tmp_path / "parser.py").write_text(
        "class Phrase:\n"
        "    token_type = 'phrase'\n"
        "password_prompt = 'Enter your password: '\n"
        "secret_santa = 'alice'\n"
        "headers = {'token_type': 'bearer'}\n"
    )
    (tmp_path / "settings.py").write_text(
        "api_token = 'tok-9f8e7d6c5b4a'\n"
        "DB_PASSWORD = 'hunter2-real'\n"
        "client = {'client_secret': 's3cr3t-value'}\n"
    )
    (tmp_path / "main.py").write_text("import parser, settings\n")
    result = security_audit(tmp_path, {"parser.py", "settings.py", "main.py"})
    findings = [f for f in result.findings if f.family == "hardcoded-credential"]
    flagged = {(f.path, f.description) for f in findings}
    assert not any(path == "parser.py" for path, _ in flagged), flagged
    assert {path for path, _ in flagged} == {"settings.py"}
    assert len(findings) == 3


def test_os_path_predicates_and_decompositions_are_not_traversal_sinks(tmp_path):
    # FP-010: every os.path function but normpath/realpath/basename counted
    # as a sink, so exists/isfile/splitext on a parameter (41 of 126
    # findings on benign stdlib code) read as path traversal. Only functions
    # that compose a new path stay sinks; open() is unchanged.
    (tmp_path / "files.py").write_text(
        "import os\n"
        "def probe(name):\n"
        "    if os.path.exists(name) and os.path.isfile(name):\n"
        "        return os.path.splitext(name)[0], os.path.getsize(name), os.path.dirname(name)\n"
        "def build(user_path):\n"
        "    return os.path.join('/srv', user_path)\n"
        "def read(user_path):\n"
        "    return open(user_path).read()\n"
    )
    (tmp_path / "main.py").write_text("import files\n")
    result = security_audit(tmp_path, {"files.py", "main.py"})
    lines = sorted(f.line for f in result.findings if f.family == "path-traversal")
    assert lines == [6, 8], lines


def test_a_method_receiver_is_not_external_input(tmp_path):
    # FP-011: the receiver counted as an untrusted parameter, so
    # open(cls.DEFAULT) was path traversal and Parser.parse(self, fp) a
    # boundary gap. Real parameters of methods, staticmethods and module
    # functions are still origins.
    (tmp_path / "store.py").write_text(
        "class Store:\n"
        "    def reload(self):\n"
        "        return open(self).read()\n"
        "    @classmethod\n"
        "    def build(cls, name):\n"
        "        return open(cls.DEFAULT).read()\n"
        "    def read_named(self, name):\n"
        "        return open(name).read()\n"
        "    @staticmethod\n"
        "    def read_static(name):\n"
        "        return open(name).read()\n"
        "def read_module(name):\n"
        "    return open(name).read()\n"
    )
    (tmp_path / "main.py").write_text("import store\n")
    result = security_audit(tmp_path, {"store.py", "main.py"})
    assert sorted(f.line for f in result.findings if f.family == "path-traversal") == [8, 11, 13]


def test_boundary_skill_ignores_the_receiver():
    import ast as _ast

    from forge.ast_receivers import mark_method_receivers, receiver_of

    tree = _ast.parse("class P:\n    def parse(self, fp):\n        return Parser.parse(self, fp)\n    @staticmethod\n    def s(x):\n        return x\n")
    mark_method_receivers(tree)
    functions = {node.name: node for node in _ast.walk(tree) if isinstance(node, _ast.FunctionDef)}
    assert receiver_of(functions["parse"]) == "self"
    assert receiver_of(functions["s"]) is None


def test_safe_yaml_loaders_are_recognized_and_unsafe_subclasses_are_not(tmp_path):
    # FP-015: only a Loader written as `<x>.SafeLoader` counted as safe, so a
    # module's own SafeLoader subclass (SKILLS tools/validate_skills.py),
    # an imported SafeLoader, CSafeLoader or a positional loader were CODE
    # FACT findings. A subclass that registers a python-tag constructor or a
    # multi-constructor is unsafe again.
    (tmp_path / "y.py").write_text(
        "import yaml\n"
        "from yaml import SafeLoader\n"
        "class Dup(yaml.SafeLoader):\n"
        "    pass\n"
        "Dup.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, lambda l, n: {})\n"
        "class Evil(yaml.SafeLoader):\n"
        "    pass\n"
        "Evil.add_constructor('tag:yaml.org,2002:python/object/apply', None)\n"
        "def f(d):\n"
        "    a = yaml.load(d, Loader=Dup)\n"
        "    b = yaml.load(d, Loader=SafeLoader)\n"
        "    c = yaml.load(d, yaml.SafeLoader)\n"
        "    e = yaml.load(d, Loader=yaml.CSafeLoader)\n"
        "    g = yaml.load(d, Loader=Evil)\n"
        "    h = yaml.load(d, Loader=yaml.Loader)\n"
        "    i = yaml.load(d)\n"
    )
    (tmp_path / "main.py").write_text("import y\n")
    result = security_audit(tmp_path, {"y.py", "main.py"})
    assert sorted(f.line for f in result.findings if f.family == "unsafe-deserialization") == [14, 15, 16]


def test_assignment_applies_the_same_barriers_as_the_sink(tmp_path):
    # FP-016: a sanitizer or mapping key inside an assigned value was
    # ignored, so `p = CONFIG[user]; open(p)` was a finding while
    # `open(CONFIG[user])` was clean. The container and raw cases stay.
    (tmp_path / "m.py").write_text(
        "import os\n"
        "CONFIG = {'a': '/srv/a'}\n"
        "def via_name(user):\n"
        "    p = CONFIG[user]\n"
        "    return open(p).read()\n"
        "def normalized_via_name(user):\n"
        "    p = '/srv/' + os.path.basename(user)\n"
        "    return open(p).read()\n"
        "def container(user):\n"
        "    p = user.get('name')\n"
        "    return open(p).read()\n"
        "def raw(user):\n"
        "    p = '/srv/' + user\n"
        "    return open(p).read()\n"
    )
    (tmp_path / "main.py").write_text("import m\n")
    result = security_audit(tmp_path, {"m.py", "main.py"})
    assert sorted(f.line for f in result.findings if f.family == "path-traversal") == [11, 14]


def test_placeholder_and_numeric_sql_fragments_are_not_injection(tmp_path):
    # FP-017: `",".join("?" * len(chunk))` from untrusted ids was a CODE
    # FACT injection (SKILLS sql_aggregation.py). The input only sets how
    # many placeholders exist. Raw values, joined values and a
    # comprehension that reproduces them remain findings.
    (tmp_path / "q.py").write_text(
        "def batched(conn, ids):\n"
        "    for i in range(0, len(ids), 999):\n"
        "        chunk = ids[i:i + 999]\n"
        "        ph = ','.join('?' * len(chunk))\n"
        "        conn.execute(f'SELECT * FROM t WHERE id IN ({ph})', chunk)\n"
        "def gen(conn, ids):\n"
        "    ph = ', '.join('?' for _ in ids)\n"
        "    conn.execute(f'SELECT * FROM t WHERE id IN ({ph})', ids)\n"
        "def limit(conn, n):\n"
        "    conn.execute(f'SELECT * FROM t LIMIT {int(n)}')\n"
        "def raw(conn, name):\n"
        "    conn.execute(f\"SELECT * FROM t WHERE name = '{name}'\")\n"
        "def joined(conn, names):\n"
        "    ph = ','.join(names)\n"
        "    conn.execute(f'SELECT * FROM t WHERE name IN ({ph})')\n"
        "def comp_value(conn, names):\n"
        "    ph = ','.join(n for n in names)\n"
        "    conn.execute(f'SELECT * FROM t WHERE name IN ({ph})')\n"
    )
    (tmp_path / "main.py").write_text("import q\n")
    result = security_audit(tmp_path, {"q.py", "main.py"})
    assert sorted(f.line for f in result.findings if f.family == "sql-injection") == [12, 15, 18]


def test_failure_boundary_for_commands_is_the_enclosing_try_not_nearby_text():
    # FP-020: a `try:` within the four preceding lines counted as a failure
    # boundary, so a call wrapped by a try further up was reported and an
    # unrelated nearby `try:` would suppress a real one. A call inside an
    # except handler is not protected by that try.
    from forge.hypotheses import _candidates

    source = (
        "import subprocess\n"
        "def wrapped(rev):\n"
        "    try:\n"
        "        a = 1\n"
        "        b = 2\n"
        "        c = 3\n"
        "        d = 4\n"
        "        return subprocess.check_output(['git', 'show', rev])\n"
        "    except subprocess.CalledProcessError:\n"
        "        raise ValueError('bad rev')\n"
        "def unrelated(rev):\n"
        "    try:\n"
        "        x = int(rev)\n"
        "    except ValueError:\n"
        "        x = 0\n"
        "    return subprocess.check_output(['git', 'show', rev])\n"
    ).splitlines()
    hypotheses, _omitted = _candidates("c.py", tuple(source), "Python")
    assert [h.file_lines for h in hypotheses] == [(16,)]
