"""Kernel-enforced confinement for the induction child (Linux Landlock).

The induction worker imports and runs code from the repository under audit.
Its in-process guard (``forge.induction._apply_worker_sandbox``) replaces
names such as ``os.unlink`` and ``subprocess.run``, but target code can reach
the untouched originals through ``posix``, ``_io`` or ``_socket`` in one line,
and can address files through ``dir_fd`` or open descriptors. Only the kernel
can enforce a boundary against such code.

Landlock is an unprivileged Linux security module: a process may restrict
itself, irreversibly, before running untrusted code. This module applies one
ruleset in the child:

* filesystem writes, creation, removal, renaming, truncation and device
  nodes are allowed only beneath the child's temporary directory;
* executing any file is denied everywhere (no ``execve``, so no shell);
* TCP bind and connect are denied (Landlock ABI >= 4);
* signals and abstract UNIX sockets cannot reach processes outside the
  child's domain (Landlock ABI >= 6).

Reading stays unrestricted: the target must import its own modules.

Known gaps, by design of Landlock itself: metadata changes (``chmod``,
``chown``, ``utime``) are not covered, nor are UDP or pathname UNIX sockets.
The in-process guard remains as a second layer for those cases.

The result is reported, never assumed: ``apply_landlock`` returns the ABI it
enforced, or a reason it could not, so callers can say how strongly a run
was confined. Uses only the standard library (``ctypes``).
"""
from __future__ import annotations

import ctypes
import os
import platform
from dataclasses import dataclass
from pathlib import Path

# Syscall numbers are shared by every architecture that wires Landlock
# through the generic syscall table (x86_64, aarch64, riscv64, ...).
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_LANDLOCK_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13  # ABI 2
_FS_TRUNCATE = 1 << 14  # ABI 3

_NET_BIND_TCP = 1 << 0  # ABI 4
_NET_CONNECT_TCP = 1 << 1  # ABI 4

_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0  # ABI 6
_SCOPE_SIGNAL = 1 << 1  # ABI 6

_FS_WRITE_V1 = (
    _FS_WRITE_FILE | _FS_REMOVE_DIR | _FS_REMOVE_FILE | _FS_MAKE_CHAR | _FS_MAKE_DIR
    | _FS_MAKE_REG | _FS_MAKE_SOCK | _FS_MAKE_FIFO | _FS_MAKE_BLOCK | _FS_MAKE_SYM
)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


@dataclass(frozen=True)
class ConfinementResult:
    enforced: bool
    abi: int
    detail: str


def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def landlock_abi() -> int:
    """Return the kernel's Landlock ABI version, or 0 when unavailable."""
    if platform.system() != "Linux":
        return 0
    try:
        libc = _libc()
        value = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(_LANDLOCK_CREATE_RULESET_VERSION))
    except (OSError, AttributeError):
        return 0
    return value if value > 0 else 0


def apply_landlock(writable_root: Path) -> ConfinementResult:
    """Irreversibly confine the calling process; see the module docstring."""
    abi = landlock_abi()
    if abi <= 0:
        return ConfinementResult(False, 0, "Landlock is unavailable on this host")
    libc = _libc()
    handled_fs = _FS_EXECUTE | _FS_WRITE_V1
    if abi >= 2:
        handled_fs |= _FS_REFER
    if abi >= 3:
        handled_fs |= _FS_TRUNCATE
    handled_net = (_NET_BIND_TCP | _NET_CONNECT_TCP) if abi >= 4 else 0
    scoped = (_SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL) if abi >= 6 else 0
    attr = _RulesetAttr(handled_fs, handled_net, scoped)
    # The kernel reads only the fields its ABI knows; passing a larger size
    # than it supports is rejected, so size the struct to the ABI.
    size = 24 if abi >= 6 else 16 if abi >= 4 else 8
    ruleset_fd = libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0))
    if ruleset_fd < 0:
        return ConfinementResult(False, abi, f"landlock_create_ruleset failed: {os.strerror(ctypes.get_errno())}")
    try:
        root_fd = os.open(str(writable_root), os.O_PATH | os.O_CLOEXEC)
        try:
            # Everything handled except execution is allowed beneath the root.
            beneath = _PathBeneathAttr(handled_fs & ~_FS_EXECUTE, root_fd)
            if libc.syscall(_SYS_LANDLOCK_ADD_RULE, ctypes.c_int(ruleset_fd), ctypes.c_int(_LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(beneath), ctypes.c_uint32(0)) != 0:
                return ConfinementResult(False, abi, f"landlock_add_rule failed: {os.strerror(ctypes.get_errno())}")
        finally:
            os.close(root_fd)
        if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return ConfinementResult(False, abi, f"PR_SET_NO_NEW_PRIVS failed: {os.strerror(ctypes.get_errno())}")
        if libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint32(0)) != 0:
            return ConfinementResult(False, abi, f"landlock_restrict_self failed: {os.strerror(ctypes.get_errno())}")
    finally:
        os.close(ruleset_fd)
    return ConfinementResult(True, abi, f"Landlock ABI {abi} enforced")
