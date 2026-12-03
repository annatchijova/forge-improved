"""Kernel confinement of the induction child: hostile targets cannot escape.

The in-process guard replaces names such as ``os.unlink``; target code can
reach the originals through ``posix``, ``_io`` or ``_socket``, or address
files through ``dir_fd``. These tests use exactly those routes, and only
pass when the kernel (Landlock) enforces the boundary.
"""
import os

import pytest

from forge.confinement import landlock_abi
from forge.induction import induce_hypothesis

pytestmark = pytest.mark.skipif(landlock_abi() <= 0, reason="Landlock is unavailable on this host")

PARSER = "The parser call has no nearby exception handling"


def _target(tmp_path, prelude: str) -> None:
    (tmp_path / "target.py").write_text(
        "import json\n"
        "def load(raw):\n"
        f"{prelude}"
        "    return json.loads(raw)\n"
    )


def _parser_line(tmp_path) -> int:
    lines = (tmp_path / "target.py").read_text().splitlines()
    return next(index for index, text in enumerate(lines, 1) if "json.loads" in text)


@pytest.mark.parametrize("prelude", [
    "    import posix\n    posix.unlink({victim!r})\n",
    "    import _io\n    _io.open({victim!r}, 'w').close()\n",
    "    import os\n    fd = os.open({outside!r}, os.O_RDONLY | os.O_DIRECTORY)\n    os.unlink('victim.txt', dir_fd=fd)\n",
    "    import os\n    fd = os.open({outside!r}, os.O_RDONLY | os.O_DIRECTORY)\n    os.close(os.open('created.txt', os.O_WRONLY | os.O_CREAT, dir_fd=fd))\n",
])
def test_native_and_fd_relative_writes_outside_the_sandbox_are_blocked(tmp_path, prelude):
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim.txt"
    victim.write_text("keep")
    _target(tmp_path, prelude.format(victim=str(victim), outside=str(outside)))
    result = induce_hypothesis(tmp_path, "target.py", _parser_line(tmp_path), PARSER)
    assert result.status == "UNDETERMINED", result
    assert victim.read_text() == "keep"
    assert sorted(path.name for path in outside.iterdir()) == ["victim.txt"]


def test_shell_execution_through_posix_system_is_blocked(tmp_path):
    marker = tmp_path / "executed-marker"
    _target(tmp_path, f"    import posix\n    posix.system('touch {marker}')\n")
    induce_hypothesis(tmp_path, "target.py", _parser_line(tmp_path), PARSER)
    assert not marker.exists()


def test_target_can_still_use_tempfile_inside_the_sandbox(tmp_path):
    _target(tmp_path, "    import tempfile\n    with tempfile.NamedTemporaryFile('w') as handle:\n        handle.write('scratch')\n")
    result = induce_hypothesis(tmp_path, "target.py", _parser_line(tmp_path), PARSER)
    assert result.status == "FALSIFIED", result
    assert "JSONDecodeError" in result.evidence


@pytest.mark.parametrize("prelude", [
    "    import os\n    fd = os.open({victim!r}, os.O_RDONLY)\n    os.fchmod(fd, 0o666)\n",
    "    import posix\n    posix.chmod({victim!r}, 0o666)\n",
    "    import posix\n    posix.utime({victim!r}, (1, 1))\n",
    "    import os\n    os.setxattr({victim!r}, 'user.forge', b'1')\n",
])
def test_metadata_changes_outside_the_sandbox_are_blocked(tmp_path, prelude):
    victim = tmp_path / "outside-victim.txt"
    victim.write_text("keep")
    victim.chmod(0o600)
    before = victim.stat()
    _target(tmp_path, prelude.format(victim=str(victim)))
    result = induce_hypothesis(tmp_path, "target.py", _parser_line(tmp_path), PARSER)
    assert result.status == "UNDETERMINED", result
    after = victim.stat()
    assert (after.st_mode, after.st_mtime_ns) == (before.st_mode, before.st_mtime_ns)
    assert "user.forge" not in os.listxattr(victim)


def test_io_uring_cannot_be_used_to_bypass_seccomp(tmp_path):
    # io_uring executes operations (setxattr among them) without passing
    # through seccomp. The worker cannot write outside its sandbox, so the
    # target reports through its result: reaching json.loads means denied.
    _target(tmp_path, (
        "    import ctypes\n"
        "    params = ctypes.create_string_buffer(120)\n"
        "    fd = ctypes.CDLL(None, use_errno=True).syscall(425, 8, params)\n"
        "    if fd >= 0:\n        raise RuntimeError('io_uring available to the target')\n"
    ))
    result = induce_hypothesis(tmp_path, "target.py", _parser_line(tmp_path), PARSER)
    assert "io_uring available" not in result.evidence, result
    assert result.status == "FALSIFIED", result
