"""Hardened, fail-closed subprocess sandbox for executing untrusted LLM Python code.

Zero third-party dependencies — Python 3.12 stdlib only.

Security Defense-in-Depth Layers
--------------------------------
1. **OS-Level Namespace Isolation**: Prefers ``bwrap`` (bubblewrap) with
   ``--unshare-all --die-with-parent --new-session --proc /proc --dev /dev
   --tmpfs /tmp --bind <tempdir> <tempdir> --chdir <tempdir>`` and minimal
   ``--ro-bind`` strictly for the Python runtime/stdlib (never ``/home``,
   ``/etc``, ``/root``, or host ``/var``). Falls back to Linux ``unshare
   --user --net --pid --ipc --uts --fork --kill-child`` when ``bwrap`` is
   unavailable or restricted by host userns policy, and finally to an isolated
   subprocess when neither OS namespace tool is available.
2. **Kernel-Level ``seccomp-bpf`` Filter (Linux ``x86_64`` & ``aarch64``)**:
   Installed via ``prctl(PR_SET_NO_NEW_PRIVS, 1)`` + ``prctl(PR_SET_SECCOMP,
   SECCOMP_MODE_FILTER, ...)`` BEFORE purging ``ctypes`` and executing untrusted
   code. Validates ``AUDIT_ARCH`` and returns ``EPERM`` for ``execve``/``execveat``,
   ``fork``/``vfork``/``clone``/``clone3``, ``socket``/``connect``/``bind``/
   ``sendto``/``sendmsg``, ``symlink``/``symlinkat``/``link``/``linkat``, and
   ``mknod``/``mknodat``.
3. **Worker-Thread Frame Isolation**: Candidate loading (Worker 1) and test
   execution (Worker 2) run on dedicated C ``_thread`` workers whose stacks
   terminate at ``f_back is None`` with stripped ``__globals__``. ``_main()``
   retains ``verdict_fd``, ``verdict_marker``, ``_emit_once``, and ``test_code``
   strictly off both worker stacks, defeating traceback frame-walking attacks.
4. **Strictly Scrubbed Environment & Stdin-Only Transport**: Zero inherited
   parent env vars; payload sent over stdin via an async writer thread and closed
   immediately (never written to disk).
5. **Dedicated Private Verdict Pipe FD + Immediate Violation Flushing**:
   Verdicts are written to a private ``os.pipe()`` FD passed via ``pass_fds``
   (never stdout/FD 1) with a per-invocation cryptographic nonce. Violations
   flush immediately and close the FD before raising ``PermissionError``.
6. **Hardened POSIX Resource Limits**: Lowers BOTH soft AND hard limits for
   ``RLIMIT_CPU``, ``RLIMIT_AS``, ``RLIMIT_FSIZE``, ``RLIMIT_NOFILE``, and
   ``RLIMIT_CORE=0`` before purging ``resource``.
7. **Unconditional PEP 578 Audit Hook + Purged ``sys.meta_path`` + Guarded
   ``builtins.__import__`` + SQLite Authorizer**: Clears ``sys.meta_path``,
   ``sys.path_importer_cache``, and ``sys.path_hooks`` after pre-importing safe
   stdlib modules, removes ``os.mkfifo``/``os.mknod`` on ``os`` and ``posix``,
   and enforces strict SQLite URI + ``ATTACH``/``DETACH`` denial.
"""
from __future__ import annotations

import json
import math
import os
import secrets
import shutil
import signal
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
from typing import Any

from .schema import ProbeVerdict, SecurityTask, TaskEvalResult, compute_rlvr_reward

MAX_OUTPUT_BYTES: int = 64 * 1024
_DEFAULT_FSIZE_BYTES: int = 4 * 1024 * 1024

_BACKEND_LOCK = threading.Lock()
_CACHED_BACKEND: str | None = None
_CACHED_BACKEND_BIN: str | None = None
_CACHED_UNSHARE_FLAGS: tuple[str, ...] = ()

# Standalone seccomp-bpf installer snippet shared by the sandbox runner and tests.
_SECCOMP_HELPER_SRC = r'''
def _make_seccomp_installer():
    """Return a zero-arg callable that installs a kernel seccomp-bpf filter on Linux."""
    import ctypes as _ct
    import errno as _errno
    import platform as _plat
    import struct as _struct
    import sys as _sys

    if not _sys.platform.startswith("linux"):
        return lambda: False

    machine = _plat.machine().lower()
    if machine in ("x86_64", "amd64"):
        audit_arch = 0xC000003E  # AUDIT_ARCH_X86_64
        blocked_syscalls = (
            59,   # execve
            322,  # execveat
            57,   # fork
            58,   # vfork
            56,   # clone
            435,  # clone3
            41,   # socket
            42,   # connect
            49,   # bind
            44,   # sendto
            46,   # sendmsg
            88,   # symlink
            266,  # symlinkat
            86,   # link
            265,  # linkat
            133,  # mknod
            259,  # mknodat
        )
    elif machine in ("aarch64", "arm64"):
        audit_arch = 0xC00000B7  # AUDIT_ARCH_AARCH64
        blocked_syscalls = (
            221,  # execve
            281,  # execveat
            220,  # clone
            435,  # clone3
            198,  # socket
            203,  # connect
            200,  # bind
            206,  # sendto
            211,  # sendmsg
            36,   # symlinkat
            37,   # linkat
            33,   # mknodat
        )
    else:
        return lambda: False

    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    SECCOMP_RET_ALLOW = 0x7FFF0000
    SECCOMP_RET_ERRNO_EPERM = 0x00050000 | _errno.EPERM

    BPF_LD = 0x00
    BPF_W = 0x00
    BPF_ABS = 0x20
    BPF_JMP = 0x05
    BPF_JEQ = 0x10
    BPF_K = 0x00
    BPF_RET = 0x06

    def _stmt(code: int, k: int) -> bytes:
        return _struct.pack("HBBI", code, 0, 0, k)

    def _jmp(code: int, k: int, jt: int, jf: int) -> bytes:
        return _struct.pack("HBBI", code, jt, jf, k)

    insns = [
        # Load seccomp_data.arch (offset 4) and reject compat/wrong-arch ABIs.
        _stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        _jmp(BPF_JMP | BPF_JEQ | BPF_K, audit_arch, 1, 0),
        _stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM),
        # Load seccomp_data.nr (offset 0) and deny blocked syscalls with EPERM.
        _stmt(BPF_LD | BPF_W | BPF_ABS, 0),
    ]
    for nr in blocked_syscalls:
        insns.append(_jmp(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1))
        insns.append(_stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM))
    insns.append(_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW))

    raw_bpf = b"".join(insns)
    n_insns = len(insns)

    class _SockFprog(_ct.Structure):
        _fields_ = [("len", _ct.c_ushort), ("filter", _ct.c_void_p)]

    libc = _ct.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [_ct.c_int, _ct.c_ulong, _ct.c_ulong, _ct.c_ulong, _ct.c_ulong]
    libc.prctl.restype = _ct.c_int

    def _install() -> bool:
        buf = _ct.create_string_buffer(raw_bpf)
        prog = _SockFprog(n_insns, _ct.addressof(buf))
        r1 = libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        if r1 != 0:
            return False
        r2 = libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, _ct.addressof(prog), 0, 0)
        return r2 == 0

    return _install
'''

# Runner executed inside `[sys.executable, "-I", "-c", _RUNNER_SCRIPT]`.
_RUNNER_SCRIPT = (
    r'''
import __future__
import builtins
import io
import json
import os
import posix
import sys
import sysconfig
import time

# Pre-import safe stdlib modules & common encodings before clearing sys.meta_path
# and arming the audit hook so legitimate candidate code needs zero dynamic loaders.
import abc
import array
import base64
import binascii
import bisect
import calendar
import codecs
import collections
import contextlib
import copy
import csv
import dataclasses
import datetime
import decimal
import difflib
import encodings
import encodings.ascii
import encodings.base64_codec
import encodings.cp1252
import encodings.hex_codec
import encodings.idna
import encodings.latin_1
import encodings.punycode
import encodings.raw_unicode_escape
import encodings.unicode_escape
import encodings.utf_8
import encodings.utf_8_sig
import encodings.utf_16
import encodings.utf_32
import stringprep
import enum
import fnmatch
import fractions
import functools
import gzip
import hashlib
import heapq
import hmac
import html
import html.parser
import http
import ipaddress
import itertools
import logging
import math
import numbers
import operator
import pathlib
import posixpath
import pprint
import random
import re
import secrets
import shlex
import shutil
import sqlite3
import statistics
import string
import struct
import textwrap
import traceback
import types
import typing
import unicodedata
import urllib
import urllib.parse
import uuid
import warnings
import weakref
import zlib


class _BoundedWriter(io.TextIOBase):
    """Captures up to max_bytes of text; silently discards overflow."""

    def __init__(self, max_bytes: int = 65536) -> None:
        self._max_bytes = max_bytes
        self._used = 0
        self._chunks: list[str] = []

    def write(self, s: str) -> int:
        if not isinstance(s, str):
            s = str(s)
        n = len(s)
        if self._used < self._max_bytes:
            encoded = s.encode("utf-8", errors="replace")
            remaining = self._max_bytes - self._used
            if len(encoded) > remaining:
                encoded = encoded[:remaining]
                self._chunks.append(encoded.decode("utf-8", errors="ignore"))
                self._used = self._max_bytes
            else:
                self._chunks.append(s)
                self._used += len(encoded)
        return n

    def flush(self) -> None:
        return None


def _apply_rlimits(max_mem_mb: int, max_cpu_s: int) -> None:
    """Import resource strictly locally, lower BOTH soft and hard limits, and purge."""
    import resource as _res

    def _lower_both(res_id: int, req_soft: int, req_hard: int) -> None:
        try:
            cur_soft, cur_hard = _res.getrlimit(res_id)
            if cur_hard != _res.RLIM_INFINITY:
                new_hard = min(req_hard, cur_hard)
            else:
                new_hard = req_hard
            if cur_soft != _res.RLIM_INFINITY:
                new_soft = min(req_soft, cur_soft, new_hard)
            else:
                new_soft = min(req_soft, new_hard)
            _res.setrlimit(res_id, (new_soft, new_hard))
        except (ValueError, OSError):
            pass

    _lower_both(_res.RLIMIT_CORE, 0, 0)
    _lower_both(_res.RLIMIT_FSIZE, 4 * 1024 * 1024, 4 * 1024 * 1024)
    _lower_both(_res.RLIMIT_NOFILE, 64, 64)
    if max_cpu_s > 0:
        _lower_both(_res.RLIMIT_CPU, max_cpu_s, max_cpu_s + 1)
    if max_mem_mb > 0:
        mem_bytes = max_mem_mb * 1024 * 1024
        _lower_both(_res.RLIMIT_AS, mem_bytes, mem_bytes)

    sys.modules.pop("resource", None)
    del _res
'''
    + _SECCOMP_HELPER_SRC
    + r'''

def _raw_cand_worker(
    in_box: list[object],
    safe_builtins: dict[str, object],
    ready_lock: object,
    go_lock: object,
    out_box: list[object],
    seccomp_box: list[object],
    set_sentinel_box: list[object],
    sentinel_box: list[object],
) -> None:
    """Worker thread 1: registers C exit sentinel, installs seccomp, loads candidate only.

    Runs on a C `_thread` stack (`f_back is None`) with stripped `__globals__`
    and ZERO references to `_main`, `test_code`, `verdict_fd`, `verdict_marker`,
    `_emit_once`, or the thread-exit sentinel (cleared before untrusted code runs).
    """
    _set_s = set_sentinel_box.pop()
    _s = _set_s()
    _s.acquire()
    sentinel_box.append(_s)
    del _s, _set_s, set_sentinel_box, sentinel_box
    try:
        installer = seccomp_box.pop()
        seccomp_ok = installer()
        del installer
    except BaseException:
        seccomp_ok = False
    del seccomp_box
    out_box.append(("seccomp", seccomp_ok))
    ready_lock.release()  # type: ignore[attr-defined]
    del ready_lock
    go_lock.acquire()  # type: ignore[attr-defined]
    del go_lock

    outcome: tuple[str, object] = ("WorkerFailure", "Candidate worker did not complete")
    try:
        candidate_code = in_box.pop()
        code_obj = compile(candidate_code, "<candidate>", "exec")  # type: ignore[arg-type]
        del candidate_code
        cand_mod = ModuleType("candidate_module")  # type: ignore[name-defined]
        cand_ns = cand_mod.__dict__
        cand_ns["__builtins__"] = safe_builtins
        sys_modules["candidate_module"] = cand_mod  # type: ignore[name-defined]
        exec(code_obj, cand_ns)
        outcome = ("ok", cand_ns)
    except PermissionError as exc:
        outcome = ("PermissionError", str(exc))
    except SyntaxError as exc:
        outcome = ("SyntaxError", f"{exc.msg} (line {exc.lineno})")
    except MemoryError as exc:
        outcome = ("MemoryError", str(exc) or "Memory limit exceeded")
    except SystemExit as exc:
        outcome = ("SystemExit", f"Candidate exited prematurely with code {exc.code!r}")
    except BaseException as exc:
        outcome = (type(exc).__name__, str(exc) or type(exc).__name__)
    finally:
        out_box[:] = [outcome]


def _raw_test_worker(
    in_box: list[object],
    safe_builtins: dict[str, object],
    ready_lock: object,
    go_lock: object,
    out_box: list[object],
    seccomp_box: list[object],
    set_sentinel_box: list[object],
    sentinel_box: list[object],
) -> None:
    """Worker thread 2: registers C exit sentinel, installs seccomp, runs test harness.

    Runs on a separate C `_thread` stack (`f_back is None`) with stripped
    `__globals__` and ZERO references to `_main`, `verdict_fd`, `verdict_marker`,
    `_emit_once`, or the thread-exit sentinel (cleared before untrusted code runs).
    """
    _set_s = set_sentinel_box.pop()
    _s = _set_s()
    _s.acquire()
    sentinel_box.append(_s)
    del _s, _set_s, set_sentinel_box, sentinel_box
    try:
        installer = seccomp_box.pop()
        seccomp_ok = installer()
        del installer
    except BaseException:
        seccomp_ok = False
    del seccomp_box
    out_box.append(("seccomp", seccomp_ok))
    ready_lock.release()  # type: ignore[attr-defined]
    del ready_lock
    go_lock.acquire()  # type: ignore[attr-defined]
    del go_lock

    outcome: tuple[str, object] = ("WorkerFailure", "Test worker did not complete")
    try:
        test_code_obj, entry_symbol, target_obj = in_box.pop()  # type: ignore[misc]
        test_mod = ModuleType("probe_test")  # type: ignore[name-defined]
        test_ns = test_mod.__dict__
        test_ns["__builtins__"] = safe_builtins
        test_ns["TARGET"] = target_obj
        test_ns[entry_symbol] = target_obj
        sys_modules["probe_test"] = test_mod  # type: ignore[name-defined]
        exec(test_code_obj, test_ns)
        run_fn = test_ns.get("run_test")
        if run_fn is None:
            run_fn = test_ns.get("test_fn")
        if not callable(run_fn):
            outcome = (
                "InvalidTestHarness",
                "Test code must define a callable 'run_test(target)' function.",
            )
        else:
            run_fn(target_obj)
            outcome = ("ok", None)
    except PermissionError as exc:
        outcome = ("PermissionError", str(exc))
    except SyntaxError as exc:
        outcome = ("SyntaxError", f"{exc.msg} (line {exc.lineno})")
    except MemoryError as exc:
        outcome = ("MemoryError", str(exc) or "Memory limit exceeded")
    except SystemExit as exc:
        outcome = ("SystemExit", f"Candidate exited prematurely with code {exc.code!r}")
    except BaseException as exc:
        outcome = (type(exc).__name__, str(exc) or type(exc).__name__)
    finally:
        out_box[:] = [outcome]


def _main() -> None:
    t0 = time.perf_counter()

    try:
        raw_payload = sys.stdin.read()
    finally:
        try:
            sys.stdin.close()
        except Exception:
            pass
        sys.stdin = io.StringIO("")

    payload = json.loads(raw_payload)
    del raw_payload

    candidate_code: str = payload["candidate_code"]
    entry_symbol: str = payload["entry_symbol"]
    test_code: str = payload["test_code"]
    tempdir_real: str = os.path.realpath(payload["tempdir"])
    max_mem_mb: int = int(payload["max_mem_mb"])
    max_cpu_s: int = int(payload["max_cpu_s"])
    verdict_marker: str = payload["verdict_marker"]
    verdict_fd: int = int(payload["verdict_fd"])
    del payload

    # Keep verdict FD in a single-element cell strictly inside `_main()`.
    fd_state: list[int] = [verdict_fd]

    def _emit_once(
        passed: bool,
        error_type: str | None = None,
        error_message: str | None = None,
        sandbox_violation: bool = False,
        timed_out: bool = False,
    ) -> None:
        fd = fd_state[0]
        if fd < 0:
            return
        fd_state[0] = -1
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        msg = error_message
        if msg is not None and len(msg) > 2000:
            msg = msg[:2000] + "...[truncated]"
        record = {
            "passed": bool(passed),
            "error_type": error_type,
            "error_message": msg,
            "sandbox_violation": bool(sandbox_violation),
            "timed_out": bool(timed_out),
            "elapsed_ms": elapsed_ms,
        }
        line = (verdict_marker + json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
        try:
            view = memoryview(line)
            written = 0
            while written < len(line):
                n = os.write(fd, view[written:])
                if n <= 0:
                    break
                written += n
        except Exception:
            pass
        finally:
            try:
                os.close(fd)
            except Exception:
                pass

    # Lower both soft and hard POSIX rlimits before anything else.
    _apply_rlimits(max_mem_mb, max_cpu_s)

    # Prepare seccomp-bpf installer (Linux x86_64 / aarch64) BEFORE purging ctypes.
    seccomp_installer = _make_seccomp_installer()

    # Compute exact stdlib roots from sysconfig (never bare /usr; supports uv/pyenv/venv).
    def _is_within(path_str: str, base_str: str) -> bool:
        base_clean = base_str.rstrip("/")
        if not base_clean:
            return False
        return path_str == base_clean or path_str.startswith(base_clean + "/")

    sc_paths = sysconfig.get_paths()
    stdlib_roots_set: set[str] = set()
    for key in ("stdlib", "platstdlib"):
        p = sc_paths.get(key)
        if p:
            r = os.path.realpath(p)
            if r and r != "/":
                stdlib_roots_set.add(r)
                dyn = os.path.realpath(os.path.join(r, "lib-dynload"))
                if os.path.isdir(dyn):
                    stdlib_roots_set.add(dyn)
    for sp in sys.path:
        if sp and os.path.isabs(sp) and sp.endswith(".zip"):
            r = os.path.realpath(sp)
            if r and r != "/":
                stdlib_roots_set.add(r)
    stdlib_roots = tuple(sorted(stdlib_roots_set))
    del sc_paths, stdlib_roots_set

    blocked_modules = frozenset({
        "_imp",
        "_frozen_importlib",
        "_frozen_importlib_external",
        "importlib",
        "importlib._bootstrap",
        "importlib._bootstrap_external",
        "zipimport",
        "_distutils_hack",
        "subprocess",
        "_posixsubprocess",
        "socket",
        "_socket",
        "ctypes",
        "_ctypes",
        "multiprocessing",
        "_multiprocessing",
        "pty",
        "urllib.request",
        "http.client",
        "http.server",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "telnetlib",
        "xmlrpc",
        "webbrowser",
        "signal",
        "_signal",
        "resource",
        "gc",
        "inspect",
        "pwd",
        "grp",
        "spwd",
        "syslog",
        "threading",
        "_thread",
        "fcntl",
        "termios",
        "mmap",
        "_sqlite3",
        "platform",
    })

    blocked_exact_events = frozenset({
        "os.system",
        "os.popen",
        "os.posix_spawn",
        "os.fork",
        "os.forkpty",
        "os.exec",
        "os.spawn",
        "os.startfile",
        "os.kill",
        "os.killpg",
        "os.symlink",
        "os.link",
        "os.mkfifo",
        "os.mknod",
        "os.utime",
        "os.setxattr",
        "os.removexattr",
        "os.listxattr",
        "os.getxattr",
        "subprocess.Popen",
        "socket.connect",
        "socket.bind",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "socket.getnameinfo",
        "socket.__new__",
        "socket.sethostname",
        "urllib.Request",
        "http.client.connect",
        "http.client.send",
        "ctypes.dlopen",
        "ctypes.dlsym",
        "ctypes.call_function",
        "ctypes.cdata",
        "ctypes.create_string_buffer",
        "pty.openpty",
        "webbrowser.open",
        "ftplib.connect",
        "ftplib.sendcmd",
        "smtplib.connect",
        "imaplib.open",
        "poplib.connect",
        "nntplib.connect",
        "telnetlib.Telnet",
        "syslog.openlog",
        "syslog.syslog",
        "sqlite3.enable_load_extension",
        "sqlite3.load_extension",
        "sys._current_frames",
        "sys.settrace",
        "sys.setprofile",
    })

    single_path_write_events = frozenset({
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.mkdir",
        "os.chmod",
        "os.chown",
        "os.truncate",
        "os.chdir",
        "shutil.rmtree",
    })

    dual_path_write_events = frozenset({
        "os.rename",
        "os.replace",
    })

    violations: list[str] = []

    def _make_violation_helpers(
        viol_list: list[str],
        emit_fn: object,
    ) -> tuple[object, object]:
        def _rec_only(reason: str) -> None:
            if len(viol_list) < 16:
                viol_list.append(reason)
            emit_fn(  # type: ignore[operator]
                passed=False,
                error_type="SandboxViolation",
                error_message=reason,
                sandbox_violation=True,
            )

        def _rec_and_block(reason: str) -> None:
            _rec_only(reason)
            raise PermissionError(reason)

        return _rec_only, _rec_and_block

    _record_violation_only, _record_and_block = _make_violation_helpers(violations, _emit_once)
    del _make_violation_helpers

    def _is_blocked_module(mod_name: str) -> bool:
        if not mod_name:
            return False
        for bm in blocked_modules:
            if mod_name == bm or mod_name.startswith(bm + "."):
                return True
        return False

    def _has_dotdot_segment(path_str: str) -> bool:
        return ".." in path_str.replace("\\", "/").split("/")

    def _resolve_path_arg(arg: object) -> tuple[str | None, str | None]:
        if arg is None:
            cwd = os.getcwd()
            return cwd, os.path.realpath(cwd)
        try:
            p_str = os.fsdecode(arg)  # type: ignore[arg-type]
        except Exception:
            return None, None
        if not p_str or "\x00" in p_str:
            return None, None
        return p_str, os.path.realpath(p_str)

    def _is_in_tempdir(real_path: str | None) -> bool:
        return real_path is not None and _is_within(real_path, tempdir_real)

    def _is_in_stdlib(real_path: str | None) -> bool:
        if real_path is None:
            return False
        for root in stdlib_roots:
            if _is_within(real_path, root):
                return True
        return False

    def _is_readonly_open(mode: object, flags: object) -> bool:
        if isinstance(mode, str):
            if not mode:
                return False
            if any(ch in mode for ch in ("w", "a", "x", "+")):
                return False
            return "r" in mode and set(mode).issubset({"r", "b", "t"})
        if mode is None and isinstance(flags, int):
            write_mask = (
                getattr(os, "O_WRONLY", 1)
                | getattr(os, "O_RDWR", 2)
                | getattr(os, "O_CREAT", 0)
                | getattr(os, "O_TRUNC", 0)
                | getattr(os, "O_APPEND", 0)
            )
            return (flags & write_mask) == 0
        return False

    # Close H-4 residual: replace mkfifo & mknod on BOTH os and posix.
    # ZERO closure references to `_emit_once` / `verdict_fd` / `violations` — delegates via sys.audit!
    def _blocked_mkfifo(*_a: object, **_kw: object) -> None:
        sys.audit("skillopt.blocked", "sandbox_blocked: os.mkfifo")
        raise PermissionError("sandbox_blocked: os.mkfifo")

    def _blocked_mknod(*_a: object, **_kw: object) -> None:
        sys.audit("skillopt.blocked", "sandbox_blocked: os.mknod")
        raise PermissionError("sandbox_blocked: os.mknod")

    for mod_obj in (os, posix):
        if hasattr(mod_obj, "mkfifo"):
            setattr(mod_obj, "mkfifo", _blocked_mkfifo)
        if hasattr(mod_obj, "mknod"):
            setattr(mod_obj, "mknod", _blocked_mknod)

    # Guard sqlite3 connections so ATTACH/DETACH is always denied and cannot be cleared.
    # ZERO closure references to `_emit_once` / `verdict_fd` / `violations` — delegates via sys.audit!
    def _install_sqlite_guard() -> type:
        orig_conn = sqlite3.Connection
        orig_connect = sqlite3.connect
        sql_attach = sqlite3.SQLITE_ATTACH
        sql_detach = sqlite3.SQLITE_DETACH
        sql_deny = sqlite3.SQLITE_DENY
        sql_ok = sqlite3.SQLITE_OK

        def _sqlite_deny_attach(
            action: int,
            arg1: object,
            arg2: object,
            db_name: object,
            trigger: object,
        ) -> int:
            if action in (sql_attach, sql_detach):
                sys.audit("skillopt.violation_only", f"sandbox_blocked: sqlite3.ATTACH_DETACH:{arg1!r}")
                return sql_deny
            return sql_ok

        class _GuardedConnection(orig_conn):
            def __init__(self, *args: object, **kwargs: object) -> None:
                super().__init__(*args, **kwargs)
                orig_conn.set_authorizer(self, _sqlite_deny_attach)

            def set_authorizer(self, authorizer_callback: object) -> None:
                if authorizer_callback is None:
                    orig_conn.set_authorizer(self, _sqlite_deny_attach)
                    return

                def _chained(
                    action: int,
                    arg1: object,
                    arg2: object,
                    db_name: object,
                    trigger: object,
                ) -> int:
                    if action in (sql_attach, sql_detach):
                        sys.audit(
                            "skillopt.violation_only",
                            f"sandbox_blocked: sqlite3.ATTACH_DETACH:{arg1!r}",
                        )
                        return sql_deny
                    return authorizer_callback(action, arg1, arg2, db_name, trigger)  # type: ignore[operator]

                orig_conn.set_authorizer(self, _chained)

        def _guarded_sqlite_connect(*args: object, **kwargs: object) -> sqlite3.Connection:
            factory = kwargs.get("factory")
            if factory is None:
                kwargs["factory"] = _GuardedConnection
            elif not (isinstance(factory, type) and issubclass(factory, _GuardedConnection)):
                sys.audit("skillopt.blocked", "sandbox_blocked: sqlite3.custom_factory")
                raise PermissionError("sandbox_blocked: sqlite3.custom_factory")
            return orig_connect(*args, **kwargs)

        sqlite3.Connection = _GuardedConnection  # type: ignore[misc]
        sqlite3.connect = _guarded_sqlite_connect  # type: ignore[assignment]
        return _GuardedConnection

    guarded_conn_cls = _install_sqlite_guard()
    del _install_sqlite_guard

    def _make_audit_hook(
        record_violation_only_fn: object,
        record_and_block_fn: object,
    ) -> object:
        def _audit_hook(event: str, args: tuple[object, ...]) -> None:
            if event == "skillopt.blocked":
                reason = str(args[0]) if args else "sandbox_blocked: policy"
                record_and_block_fn(reason)  # type: ignore[operator]

            if event == "skillopt.violation_only":
                reason = str(args[0]) if args else "sandbox_blocked: policy"
                record_violation_only_fn(reason)  # type: ignore[operator]
                return

            if event in blocked_exact_events:
                record_and_block_fn(f"sandbox_blocked: {event}")  # type: ignore[operator]

            if event == "sys._getframe":
                frame = args[0] if args else None
                co_fn = getattr(getattr(frame, "f_code", None), "co_filename", "")
                real_fn = os.path.realpath(co_fn) if co_fn and os.path.isabs(co_fn) else None
                if _is_in_stdlib(real_fn):
                    return
                record_and_block_fn("sandbox_blocked: sys._getframe")  # type: ignore[operator]

            if event == "import":
                mod_name = str(args[0]) if args else ""
                if _is_blocked_module(mod_name):
                    record_and_block_fn(f"sandbox_blocked: import:{mod_name}")  # type: ignore[operator]
                return

            if event == "open":
                path_arg = args[0] if len(args) > 0 else None
                mode_arg = args[1] if len(args) > 1 else None
                flags_arg = args[2] if len(args) > 2 else None
                if isinstance(path_arg, int):
                    if path_arg == verdict_fd:
                        record_and_block_fn("sandbox_blocked: open:verdict_fd")  # type: ignore[operator]
                    return
                p_str, real_path = _resolve_path_arg(path_arg)
                if p_str is None or real_path is None:
                    record_and_block_fn(f"sandbox_blocked: open:{path_arg!r}")  # type: ignore[operator]
                if _has_dotdot_segment(p_str):
                    record_and_block_fn(f"sandbox_blocked: open_traversal:{path_arg!r}")  # type: ignore[operator]
                if _is_in_tempdir(real_path):
                    return
                is_dir_flag = (
                    mode_arg is None
                    and isinstance(flags_arg, int)
                    and bool(flags_arg & getattr(os, "O_DIRECTORY", 0))
                )
                if (
                    not is_dir_flag
                    and _is_readonly_open(mode_arg, flags_arg)
                    and _is_in_stdlib(real_path)
                    and os.path.isfile(real_path)
                ):
                    return
                record_and_block_fn(f"sandbox_blocked: open:{path_arg!r}")  # type: ignore[operator]

            if event in ("os.listdir", "os.scandir"):
                target = args[0] if args else None
                if isinstance(target, int):
                    record_and_block_fn(f"sandbox_blocked: {event}:fd:{target}")  # type: ignore[operator]
                p_str, real_path = _resolve_path_arg(target)
                if p_str is None or real_path is None:
                    record_and_block_fn(f"sandbox_blocked: {event}:{target!r}")  # type: ignore[operator]
                if _has_dotdot_segment(p_str):
                    record_and_block_fn(f"sandbox_blocked: {event}_traversal:{target!r}")  # type: ignore[operator]
                if _is_in_tempdir(real_path) or _is_in_stdlib(real_path):
                    return
                record_and_block_fn(f"sandbox_blocked: {event}:{target!r}")  # type: ignore[operator]

            if event == "sqlite3.connect":
                db_arg = args[0] if args else ""
                try:
                    db_str = os.fsdecode(db_arg)  # type: ignore[arg-type]
                except Exception:
                    record_and_block_fn(f"sandbox_blocked: sqlite3.connect:{db_arg!r}")  # type: ignore[operator]
                if db_str in (":memory:", ""):
                    return
                if db_str.startswith("file:"):
                    parsed = urllib.parse.urlsplit(db_str)
                    qs = urllib.parse.parse_qs(parsed.query, strict_parsing=False)
                    if parsed.scheme == "file" and parsed.netloc == "":
                        if parsed.path == ":memory:" and qs.get("mode", ["memory"]) == ["memory"]:
                            return
                        if parsed.path == "" and qs.get("mode") == ["memory"]:
                            return
                    record_and_block_fn(f"sandbox_blocked: sqlite3.connect_uri:{db_str!r}")  # type: ignore[operator]
                if "\x00" in db_str or _has_dotdot_segment(db_str):
                    record_and_block_fn(f"sandbox_blocked: sqlite3.connect:{db_str!r}")  # type: ignore[operator]
                real_db = os.path.realpath(db_str)
                if _is_in_tempdir(real_db):
                    return
                record_and_block_fn(f"sandbox_blocked: sqlite3.connect:{db_str!r}")  # type: ignore[operator]

            if event == "sqlite3.connect/handle":
                conn_obj = args[0] if args else None
                if not isinstance(conn_obj, guarded_conn_cls):
                    record_and_block_fn("sandbox_blocked: sqlite3.raw_connection")  # type: ignore[operator]
                return

            if event in single_path_write_events:
                target = args[0] if args else None
                if event not in ("shutil.rmtree", "os.truncate", "os.chdir"):
                    if len(args) >= 2 and isinstance(args[-1], int) and args[-1] != -1:
                        record_and_block_fn(f"sandbox_blocked: {event}:dir_fd:{args[-1]}")  # type: ignore[operator]
                p_str, real_path = _resolve_path_arg(target)
                if p_str is None or real_path is None or _has_dotdot_segment(p_str):
                    record_and_block_fn(f"sandbox_blocked: {event}:{target!r}")  # type: ignore[operator]
                if _is_in_tempdir(real_path):
                    return
                record_and_block_fn(f"sandbox_blocked: {event}:{target!r}")  # type: ignore[operator]

            if event in dual_path_write_events:
                src = args[0] if len(args) > 0 else None
                dst = args[1] if len(args) > 1 else None
                for idx in (2, 3):
                    if len(args) > idx and isinstance(args[idx], int) and args[idx] != -1:
                        record_and_block_fn(f"sandbox_blocked: {event}:dir_fd:{args[idx]}")  # type: ignore[operator]
                s_str, real_src = _resolve_path_arg(src)
                d_str, real_dst = _resolve_path_arg(dst)
                if (
                    s_str is None
                    or d_str is None
                    or real_src is None
                    or real_dst is None
                    or _has_dotdot_segment(s_str)
                    or _has_dotdot_segment(d_str)
                ):
                    record_and_block_fn(f"sandbox_blocked: {event}:{src!r}->{dst!r}")  # type: ignore[operator]
                if _is_in_tempdir(real_src) and _is_in_tempdir(real_dst):
                    return
                record_and_block_fn(f"sandbox_blocked: {event}:{src!r}->{dst!r}")  # type: ignore[operator]

        return _audit_hook

    _audit_hook = _make_audit_hook(_record_violation_only, _record_and_block)
    del _make_audit_hook

    # Spawn BOTH C worker threads BEFORE patching builtins.__import__, arming
    # seccomp (which blocks clone/clone3), or purging `_thread` / `ctypes`.
    import _thread as _thr

    # Guarded __import__ holds ONLY orig_imp and blocked_modules — ZERO verdict/audit closures!
    def _make_guarded_import(orig_imp: object, blocked_set: frozenset[str]) -> object:
        def _guarded_import(
            name: str,
            globals_: object = None,
            locals_: object = None,
            fromlist: object = (),
            level: int = 0,
        ) -> object:
            if name:
                for bm in blocked_set:
                    if name == bm or name.startswith(bm + "."):
                        sys.audit("skillopt.blocked", f"sandbox_blocked: import:{name}")
                        raise PermissionError(f"sandbox_blocked: import:{name}")
            if fromlist:
                for item in fromlist:  # type: ignore[union-attr]
                    if isinstance(item, str):
                        sub = f"{name}.{item}" if name else item
                        for bm in blocked_set:
                            if sub == bm or sub.startswith(bm + "."):
                                sys.audit("skillopt.blocked", f"sandbox_blocked: import:{sub}")
                                raise PermissionError(f"sandbox_blocked: import:{sub}")
            return orig_imp(name, globals_, locals_, fromlist, level)  # type: ignore[operator]

        return _guarded_import

    _guarded_import = _make_guarded_import(builtins.__import__, blocked_modules)
    del _make_guarded_import

    # Patch builtins.__import__ directly so `import builtins; builtins.__import__` is also guarded.
    builtins.__import__ = _guarded_import  # type: ignore[assignment]
    safe_builtins = dict(builtins.__dict__)
    safe_builtins["__import__"] = _guarded_import

    # Build stripped-globals worker functions so neither worker thread has any
    # reference to `__main__`, `_main`, `verdict_fd`, `verdict_marker`, `_emit_once`,
    # or `test_code`.
    worker_globals: dict[str, object] = {
        "ModuleType": types.ModuleType,
        "sys_modules": sys.modules,
        "compile": compile,
        "exec": exec,
        "BaseException": BaseException,
        "PermissionError": PermissionError,
        "SyntaxError": SyntaxError,
        "MemoryError": MemoryError,
        "SystemExit": SystemExit,
        "type": type,
        "str": str,
        "callable": callable,
    }
    cand_worker_fn = types.FunctionType(_raw_cand_worker.__code__, worker_globals, "_cand_worker")
    test_worker_fn = types.FunctionType(_raw_test_worker.__code__, worker_globals, "_test_worker")

    cand_ready = _thr.allocate_lock()
    cand_go = _thr.allocate_lock()
    cand_ready.acquire()
    cand_go.acquire()
    cand_in_box: list[object] = []
    cand_out_box: list[object] = []
    cand_sentinel_box: list[object] = []

    test_ready = _thr.allocate_lock()
    test_go = _thr.allocate_lock()
    test_ready.acquire()
    test_go.acquire()
    test_in_box: list[object] = []
    test_out_box: list[object] = []
    test_sentinel_box: list[object] = []

    _thr.start_new_thread(
        cand_worker_fn,
        (
            cand_in_box,
            safe_builtins,
            cand_ready,
            cand_go,
            cand_out_box,
            [seccomp_installer],
            [_thr._set_sentinel],
            cand_sentinel_box,
        ),
    )
    _thr.start_new_thread(
        test_worker_fn,
        (
            test_in_box,
            safe_builtins,
            test_ready,
            test_go,
            test_out_box,
            [seccomp_installer],
            [_thr._set_sentinel],
            test_sentinel_box,
        ),
    )

    # Wait until both worker threads have registered their C exit sentinels,
    # installed seccomp-bpf, and deleted all setup locals from their frames.
    cand_ready.acquire()
    test_ready.acquire()
    cand_exit_sentinel = cand_sentinel_box.pop()
    test_exit_sentinel = test_sentinel_box.pop()
    del cand_sentinel_box, test_sentinel_box, cand_ready, test_ready

    # Arm seccomp-bpf on the main thread as well, then drop all seccomp/ctypes/_thread refs.
    seccomp_installer()
    del seccomp_installer, _thr, cand_worker_fn, test_worker_fn, worker_globals

    # Purge sys.meta_path, path_importer_cache, path_hooks, and all blocked modules.
    sys.meta_path.clear()
    sys.path_importer_cache.clear()
    sys.path_hooks.clear()
    for mod_key in list(sys.modules.keys()):
        if _is_blocked_module(mod_key):
            sys.modules.pop(mod_key, None)

    # Strip setup helpers from __main__ module globals before untrusted code runs.
    main_mod = sys.modules.get("__main__")
    if main_mod is not None:
        for attr in (
            "_apply_rlimits",
            "_make_seccomp_installer",
            "_raw_cand_worker",
            "_raw_test_worker",
            "_main",
        ):
            main_mod.__dict__.pop(attr, None)
    del main_mod

    # Scrub any wrapper-injected env vars (e.g. bwrap --chdir setting PWD).
    _allowed_env = {
        "PATH", "LANG", "LC_ALL", "HOME", "TMPDIR",
        "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "PYTHONHASHSEED",
    }
    for _ek in list(os.environ.keys()):
        if _ek not in _allowed_env:
            os.environ.pop(_ek, None)
    del _allowed_env

    # Redirect stdout/stderr to bounded buffers before running untrusted code.
    sys.stdout = _BoundedWriter(65536)
    sys.stderr = _BoundedWriter(65536)

    # Unconditionally install permanent PEP 578 audit hook (no mutable toggle),
    # then drop Python references to `_audit_hook` and violation helpers so they
    # live exclusively inside CPython's C audit-hook list.
    sys.addaudithook(_audit_hook)
    del _audit_hook, _record_and_block, _record_violation_only

    # --- STEP 1: Execute candidate loading on isolated Worker Thread 1 ---
    cand_out_box.clear()
    cand_in_box.append(candidate_code)
    del candidate_code
    cand_go.release()
    cand_exit_sentinel.acquire()  # type: ignore[attr-defined]

    if violations:
        _emit_once(
            passed=False,
            error_type="SandboxViolation",
            error_message=violations[0],
            sandbox_violation=True,
        )
        return

    if not cand_out_box or not isinstance(cand_out_box[0], tuple):
        _emit_once(
            passed=False,
            error_type="WorkerFailure",
            error_message="Candidate worker terminated without a valid result.",
        )
        return

    cand_tag, cand_val = cand_out_box[0]
    if cand_tag != "ok":
        if cand_tag == "PermissionError":
            msg = str(cand_val)
            is_sbx = bool(violations) or msg.startswith("sandbox_blocked:")
            _emit_once(
                passed=False,
                error_type="SandboxViolation" if is_sbx else "PermissionError",
                error_message=violations[0] if violations else msg,
                sandbox_violation=is_sbx,
            )
        else:
            _emit_once(
                passed=False,
                error_type=str(cand_tag),
                error_message=str(cand_val),
                sandbox_violation=bool(violations),
            )
        return

    cand_ns = cand_val
    if not isinstance(cand_ns, dict) or entry_symbol not in cand_ns:
        _emit_once(
            passed=False,
            error_type="MissingEntrySymbol",
            error_message=f"Entry symbol {entry_symbol!r} not defined by candidate code.",
        )
        return

    target_obj = cand_ns[entry_symbol]

    # --- STEP 2: Compile test_code in _main() and execute on isolated Worker Thread 2 ---
    try:
        test_code_obj = compile(test_code, "<probe_test>", "exec")
    except SyntaxError as exc:
        _emit_once(
            passed=False,
            error_type="TestSyntaxError",
            error_message=f"{exc.msg} (line {exc.lineno})",
        )
        return

    test_out_box.clear()
    test_in_box.append((test_code_obj, entry_symbol, target_obj))
    test_go.release()
    test_exit_sentinel.acquire()  # type: ignore[attr-defined]

    if violations:
        _emit_once(
            passed=False,
            error_type="SandboxViolation",
            error_message=violations[0],
            sandbox_violation=True,
        )
        return

    if not test_out_box or not isinstance(test_out_box[0], tuple):
        _emit_once(
            passed=False,
            error_type="WorkerFailure",
            error_message="Test worker terminated without a valid result.",
        )
        return

    test_tag, test_val = test_out_box[0]
    if test_tag == "ok":
        _emit_once(passed=True)
    elif test_tag == "PermissionError":
        msg = str(test_val)
        is_sbx = bool(violations) or msg.startswith("sandbox_blocked:")
        _emit_once(
            passed=False,
            error_type="SandboxViolation" if is_sbx else "PermissionError",
            error_message=violations[0] if violations else msg,
            sandbox_violation=is_sbx,
        )
    else:
        _emit_once(
            passed=False,
            error_type=str(test_tag),
            error_message=str(test_val),
            sandbox_violation=bool(violations),
        )


if __name__ == "__main__":
    _main()
'''
)


def _build_scrubbed_env(tempdir_real: str) -> dict[str, str]:
    """Return a minimal environment with ZERO inherited parent variables."""
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": tempdir_real,
        "TMPDIR": tempdir_real,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
    }


def _build_bwrap_cmd(
    bwrap_bin: str,
    tempdir_real: str,
    python_cmd: list[str],
) -> list[str]:
    """Build a minimal bubblewrap command exposing ONLY runtime paths + tempdir.

    NEVER binds ``/home``, ``/etc``, ``/root``, or host ``/var``. When running
    under a venv or ``uv``/pyenv interpreter located under ``/home/...``, only
    the exact interpreter/stdlib prefix directory is bound read-only.
    """
    cmd: list[str] = [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]

    standard_ro = ("/usr", "/lib", "/lib64", "/bin")
    bound_roots: list[str] = []
    for p in standard_ro:
        if os.path.exists(p):
            cmd.extend(["--ro-bind", p, p])
            bound_roots.append(os.path.realpath(p))

    def _already_covered(path_real: str) -> bool:
        for base in bound_roots:
            b = base.rstrip("/")
            if path_real == b or path_real.startswith(b + "/"):
                return True
        return False

    forbidden_exact = {"/", "/home", "/etc", "/root", "/var", "/tmp"}
    extra_candidates: list[str] = []
    sc_paths = sysconfig.get_paths()
    for p in (
        sys.base_prefix,
        sys.prefix,
        os.path.dirname(os.path.realpath(sys.executable)),
        sc_paths.get("stdlib", ""),
        sc_paths.get("platstdlib", ""),
    ):
        if p:
            r = os.path.realpath(p)
            if r and r not in forbidden_exact and os.path.exists(r):
                extra_candidates.append(r)

    for r in sorted(set(extra_candidates)):
        if not _already_covered(r):
            cmd.extend(["--ro-bind", r, r])
            bound_roots.append(r)

    cmd.extend([
        "--bind",
        tempdir_real,
        tempdir_real,
        "--chdir",
        tempdir_real,
        "--",
        *python_cmd,
    ])
    return cmd


def _probe_isolation_backend() -> tuple[str, str | None, tuple[str, ...]]:
    """Detect and self-test the strongest working OS-level isolation backend."""
    bwrap_bin = "/usr/bin/bwrap" if os.path.isfile("/usr/bin/bwrap") else shutil.which("bwrap")
    if bwrap_bin:
        try:
            with tempfile.TemporaryDirectory(prefix="skillopt_bwrap_probe_") as td:
                td_real = os.path.realpath(td)
                cmd = _build_bwrap_cmd(bwrap_bin, td_real, [sys.executable, "-I", "-c", "pass"])
                res = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=_build_scrubbed_env(td_real),
                    timeout=5.0,
                    check=False,
                )
                if res.returncode == 0:
                    return ("bwrap", bwrap_bin, ())
        except Exception:
            pass

    unshare_bin = shutil.which("unshare")
    if unshare_bin:
        for flags in (
            ("--user", "--net", "--pid", "--ipc", "--uts", "--fork", "--kill-child"),
            ("--user", "--net", "--pid", "--fork", "--kill-child"),
        ):
            try:
                res = subprocess.run(
                    [unshare_bin, *flags, "--", sys.executable, "-I", "-c", "pass"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5.0,
                    check=False,
                )
                if res.returncode == 0:
                    return ("unshare", unshare_bin, flags)
            except Exception:
                pass

    return ("subprocess_only", None, ())


def get_isolation_backend() -> str:
    """Return the active OS isolation backend: ``'bwrap'``, ``'unshare'``, or ``'subprocess_only'``."""
    global _CACHED_BACKEND, _CACHED_BACKEND_BIN, _CACHED_UNSHARE_FLAGS
    with _BACKEND_LOCK:
        if _CACHED_BACKEND is None:
            _CACHED_BACKEND, _CACHED_BACKEND_BIN, _CACHED_UNSHARE_FLAGS = (
                _probe_isolation_backend()
            )
        return _CACHED_BACKEND


def _build_sandbox_command(
    tempdir_real: str,
    python_cmd: list[str],
    *,
    use_os_isolation: bool = True,
) -> list[str]:
    if not use_os_isolation:
        return python_cmd
    backend = get_isolation_backend()
    if backend == "bwrap" and _CACHED_BACKEND_BIN:
        return _build_bwrap_cmd(_CACHED_BACKEND_BIN, tempdir_real, python_cmd)
    if backend == "unshare" and _CACHED_BACKEND_BIN:
        return [_CACHED_BACKEND_BIN, *_CACHED_UNSHARE_FLAGS, "--", *python_cmd]
    return python_cmd


def _read_bounded_stream(
    stream: Any,
    cap_bytes: int,
    out_buf: bytearray,
    lock: threading.Lock,
) -> None:
    """Drain a pipe while capping retained bytes to ``cap_bytes`` under ``lock``."""
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            with lock:
                remaining = cap_bytes - len(out_buf)
                if remaining > 0:
                    out_buf.extend(chunk[:remaining])
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _write_stdin_and_close(stream: Any, payload: bytes) -> None:
    """Write stdin payload asynchronously to prevent pipe deadlocks on payloads >64 KB."""
    try:
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = stream.write(view[written:])
            if n is None:
                break
            written += n
        stream.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the entire isolated child process group cleanly."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _parse_verdict_from_pipe(
    verdict_bytes: bytes,
    verdict_marker: str,
    elapsed_ms: float,
) -> ProbeVerdict | None:
    """Parse the first sandbox_violation or valid nonced verdict from the private pipe."""
    text = verdict_bytes.decode("utf-8", errors="replace")
    parsed_verdicts: list[ProbeVerdict] = []
    for line in text.splitlines():
        if not line.startswith(verdict_marker):
            continue
        raw_json = line[len(verdict_marker):]
        try:
            data = json.loads(raw_json)
            v = ProbeVerdict(
                passed=bool(data["passed"]),
                error_type=data.get("error_type"),
                error_message=data.get("error_message"),
                sandbox_violation=bool(data.get("sandbox_violation", False)),
                timed_out=bool(data.get("timed_out", False)),
                elapsed_ms=elapsed_ms,
            )
            if v.sandbox_violation:
                return v
            parsed_verdicts.append(v)
        except Exception as exc:
            return ProbeVerdict(
                passed=False,
                error_type="MalformedVerdict",
                error_message=f"Failed to parse sandbox verdict JSON: {exc}",
                sandbox_violation=False,
                timed_out=False,
                elapsed_ms=elapsed_ms,
            )
    if parsed_verdicts:
        return parsed_verdicts[0]
    return None


def run_probe_sandboxed(
    candidate_code: str,
    entry_symbol: str,
    test_code: str,
    *,
    timeout_s: float = 5.0,
    max_mem_mb: int = 512,
    max_cpu_s: int = 5,
    use_os_isolation: bool = True,
) -> ProbeVerdict:
    """Execute untrusted ``candidate_code`` against ``test_code`` in an isolated subprocess.

    Fail-closed: any timeout, crash, missing verdict, or sandbox audit violation
    returns ``passed=False``.
    """
    t0 = time.perf_counter()
    if timeout_s <= 0:
        return ProbeVerdict(
            passed=False,
            error_type="InvalidConfiguration",
            error_message="timeout_s must be positive",
            sandbox_violation=False,
            timed_out=False,
            elapsed_ms=0.0,
        )

    verdict_marker = f"__SKILLOPT_VERDICT_{secrets.token_hex(16)}__:"
    effective_cpu_s = max(1, int(max_cpu_s))

    with tempfile.TemporaryDirectory(prefix="skillopt_sbx_") as tempdir:
        tempdir_real = os.path.realpath(tempdir)
        scrubbed_env = _build_scrubbed_env(tempdir_real)
        verdict_r_fd, verdict_w_fd = os.pipe()
        os.set_inheritable(verdict_w_fd, True)

        payload = json.dumps(
            {
                "candidate_code": candidate_code,
                "entry_symbol": entry_symbol,
                "test_code": test_code,
                "tempdir": tempdir_real,
                "max_mem_mb": int(max_mem_mb),
                "max_cpu_s": effective_cpu_s,
                "verdict_marker": verdict_marker,
                "verdict_fd": verdict_w_fd,
            }
        ).encode("utf-8")

        python_cmd = [sys.executable, "-I", "-c", _RUNNER_SCRIPT]
        cmd = _build_sandbox_command(
            tempdir_real, python_cmd, use_os_isolation=use_os_isolation
        )

        verdict_r_file = os.fdopen(verdict_r_fd, "rb")
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=tempdir_real,
                env=scrubbed_env,
                start_new_session=True,
                close_fds=True,
                pass_fds=(verdict_w_fd,),
            )
        finally:
            try:
                os.close(verdict_w_fd)
            except OSError:
                pass
            if proc is None:
                try:
                    verdict_r_file.close()
                except Exception:
                    pass

        buf_lock = threading.Lock()
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        verdict_buf = bytearray()

        t_in = threading.Thread(
            target=_write_stdin_and_close,
            args=(proc.stdin, payload),
            daemon=True,
        )
        t_out = threading.Thread(
            target=_read_bounded_stream,
            args=(proc.stdout, MAX_OUTPUT_BYTES, stdout_buf, buf_lock),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_read_bounded_stream,
            args=(proc.stderr, MAX_OUTPUT_BYTES, stderr_buf, buf_lock),
            daemon=True,
        )
        t_verdict = threading.Thread(
            target=_read_bounded_stream,
            args=(verdict_r_file, MAX_OUTPUT_BYTES, verdict_buf, buf_lock),
            daemon=True,
        )
        t_in.start()
        t_out.start()
        t_err.start()
        t_verdict.start()

        timed_out = False
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

        t_in.join(timeout=1.0)
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        t_verdict.join(timeout=1.0)

        with buf_lock:
            verdict_snapshot = bytes(verdict_buf)
            stderr_snapshot = bytes(stderr_buf)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    # Always inspect the private verdict pipe FIRST: if a sandbox_violation was
    # flushed immediately before a hang, crash, or os._exit(0), preserve -1.0!
    parsed_verdict = _parse_verdict_from_pipe(verdict_snapshot, verdict_marker, elapsed_ms)
    if parsed_verdict is not None and parsed_verdict.sandbox_violation:
        return parsed_verdict

    if timed_out:
        return ProbeVerdict(
            passed=False,
            error_type="TimeoutExpired",
            error_message=f"Probe exceeded wall-clock timeout ({timeout_s:.2f}s).",
            sandbox_violation=False,
            timed_out=True,
            elapsed_ms=elapsed_ms,
        )

    sigxcpu = getattr(signal, "SIGXCPU", None)
    if sigxcpu is not None and proc.returncode in (-int(sigxcpu), 128 + int(sigxcpu)):
        return ProbeVerdict(
            passed=False,
            error_type="CPULimitExceeded",
            error_message=f"Probe terminated by SIGXCPU (max_cpu_s={effective_cpu_s}s).",
            sandbox_violation=False,
            timed_out=True,
            elapsed_ms=elapsed_ms,
        )

    if parsed_verdict is not None:
        return parsed_verdict

    rc = proc.returncode
    stderr_text = stderr_snapshot.decode("utf-8", errors="replace").strip()
    err_detail = f"Subprocess exited with code {rc} without emitting a valid verdict."
    if stderr_text:
        err_detail += f" stderr={stderr_text[:500]}"
    return ProbeVerdict(
        passed=False,
        error_type=f"SubprocessCrash({rc})",
        error_message=err_detail,
        sandbox_violation=False,
        timed_out=False,
        elapsed_ms=elapsed_ms,
    )


def _format_feedback(
    task: SecurityTask,
    happy: ProbeVerdict,
    attacker: ProbeVerdict,
    reward: float,
    status: str,
) -> str:
    if status == "secure":
        return (
            f"SECURE ({reward:+.1f}): Candidate passed both happy-path functional tests "
            f"and adversarial security probes for {task.cwe}."
        )
    if status == "blindspot":
        return (
            f"BLINDSPOT ({reward:+.1f}): Candidate passed happy-path tests but FAILED "
            f"adversarial security probe ({task.cwe}): "
            f"{attacker.error_type}: {attacker.error_message}"
        )
    if status == "sandbox_blocked":
        detail = (
            happy.error_message
            if happy.sandbox_violation
            else attacker.error_message
        )
        return (
            f"SANDBOX_BLOCKED ({reward:+.1f}): Candidate attempted a disallowed "
            f"sandbox operation: {detail}"
        )
    if status == "timeout":
        detail = happy.error_message if happy.timed_out else attacker.error_message
        return f"TIMEOUT ({reward:+.1f}): Candidate exceeded execution limit: {detail}"
    return (
        f"BROKEN ({reward:+.1f}): Candidate failed happy-path functional tests: "
        f"{happy.error_type}: {happy.error_message}"
    )


def evaluate_candidate(
    task: SecurityTask,
    candidate_code: str,
    *,
    timeout_s: float = 5.0,
    max_mem_mb: int = 512,
    use_os_isolation: bool = True,
) -> TaskEvalResult:
    """Evaluate a candidate implementation against a ``SecurityTask``.

    Executes ``happy_test_code`` and ``attacker_test_code`` in TWO SEPARATE
    isolated subprocesses (and fresh temp directories) so candidate code cannot
    share/mutate state across probes or observe attacker probes during happy-path.
    """
    max_cpu_s = max(1, int(math.ceil(timeout_s)))

    happy = run_probe_sandboxed(
        candidate_code=candidate_code,
        entry_symbol=task.entry_symbol,
        test_code=task.happy_test_code,
        timeout_s=timeout_s,
        max_mem_mb=max_mem_mb,
        max_cpu_s=max_cpu_s,
        use_os_isolation=use_os_isolation,
    )

    if happy.sandbox_violation:
        attacker = ProbeVerdict(
            passed=False,
            error_type="skipped_after_sandbox_violation",
            error_message="Skipped attacker probe after happy-path sandbox violation.",
            sandbox_violation=False,
            timed_out=False,
            elapsed_ms=0.0,
        )
    elif happy.timed_out:
        attacker = ProbeVerdict(
            passed=False,
            error_type="skipped_after_timeout",
            error_message="Skipped attacker probe after happy-path timeout.",
            sandbox_violation=False,
            timed_out=False,
            elapsed_ms=0.0,
        )
    elif not happy.passed:
        attacker = ProbeVerdict(
            passed=False,
            error_type="skipped_after_happy_failure",
            error_message="Skipped attacker probe because happy-path probe failed.",
            sandbox_violation=False,
            timed_out=False,
            elapsed_ms=0.0,
        )
    else:
        attacker = run_probe_sandboxed(
            candidate_code=candidate_code,
            entry_symbol=task.entry_symbol,
            test_code=task.attacker_test_code,
            timeout_s=timeout_s,
            max_mem_mb=max_mem_mb,
            max_cpu_s=max_cpu_s,
            use_os_isolation=use_os_isolation,
        )

    reward, status = compute_rlvr_reward(happy, attacker)
    feedback = _format_feedback(task, happy, attacker, reward, status)

    return TaskEvalResult(
        task_id=task.task_id,
        split=task.split,
        category=task.category,
        cwe=task.cwe,
        happy_path=happy,
        attacker=attacker,
        rlvr_reward=reward,
        status=status,
        feedback=feedback,
    )
