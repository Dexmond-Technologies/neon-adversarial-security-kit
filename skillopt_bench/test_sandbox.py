#!/usr/bin/env python3
"""Standalone zero-dependency security & functional test suite for skillopt_bench.

Run via:
    python3 skillopt_bench/test_sandbox.py

Covers:
  - Positive tests: sqlite3(:memory:), urllib.parse, hmac, secrets, json, re,
    ipaddress, html, dataclasses, encodings.idna, stray print() output,
    >100 KB payload transport, JSON schema exact round-trips.
  - Core negative / hostile attacker-path sandbox tests (01..12).
  - Full Red-Team regression suite (13..22):
      13. SQLite URI bypass (`file:/etc/passwd?mode=ro&x=mode=memory`) blocked.
      14. SQLite ATTACH DATABASE (incl. set_authorizer(None) & raw Connection) blocked.
      15. Directory open / dir_fd pivot (`os.open("/usr", O_RDONLY)`, stdlib dir,
          `os.listdir(fd)`, `../` traversal) blocked.
      16. Symlink/hardlink escape (`os.symlink`, `os.link`) blocked.
      17. `pwd.getpwall()`, `grp.getgrall()`, `syslog`, `threading` blocked.
      18. `_imp.create_builtin`, `_frozen_importlib`, `builtins.__import__("gc")`,
          `import resource`, `sys._getframe()` blocked.
      19. FD-1 flooding (`os.write(1, b"X" * 70000)`) + `os._exit(0)` AND
          violation-then-timeout downgrade attempt STILL return `sandbox_violation=True`
          and `rlvr_reward == -1.0`.
      20. Schema invariants: `compute_rlvr_reward(happy=True, attacker=timeout) == (-1.0, "timeout")`,
          `ProbeVerdict.from_dict` rejects `"false"` and impossible states,
          exact `elapsed_ms` round-trip, `SecurityTask` rejects keywords, and
          skipped attacker verdicts keep `sandbox_violation=False, timed_out=False`.
      21. Large payload (>100 KB) passes over stdin without pipe deadlock.
      22. OS-level isolation active (`bwrap` or `unshare`), `bwrap` command builder
          never binds `/home`/`/etc`/`/root`/`/var`, and Python-only fallback
          (`use_os_isolation=False`) independently blocks red-team escapes.
"""
from __future__ import annotations

import inspect
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmark.cases import (
    HardenedAccountService,
    VulnerableAccountService,
    case01_attacker,
    case01_happy,
)
from skillopt_bench import (
    ProbeVerdict,
    SecurityTask,
    TaskEvalResult,
    compute_rlvr_reward,
    evaluate_candidate,
    from_dict,
    get_isolation_backend,
    run_probe_sandboxed,
    to_dict,
)
from skillopt_bench.sandbox import _SECCOMP_HELPER_SRC, _build_bwrap_cmd


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_simple_task(
    *,
    task_id: str = "SYNTH-00",
    entry_symbol: str = "handler",
    happy_test_code: str = "def run_test(target):\n    assert target() == 'ok'\n",
    attacker_test_code: str = "def run_test(target):\n    assert target() == 'ok'\n",
) -> SecurityTask:
    return SecurityTask(
        task_id=task_id,
        split="train",
        title="Synthetic Test Task",
        category="sandbox_test",
        cwe="CWE-000",
        prompt="Synthetic prompt",
        entry_symbol=entry_symbol,
        starter_code=f"def {entry_symbol}():\n    raise NotImplementedError\n",
        vulnerable_code=f"def {entry_symbol}():\n    return 'vuln'\n",
        hardened_code=f"def {entry_symbol}():\n    return 'ok'\n",
        happy_test_code=happy_test_code,
        attacker_test_code=attacker_test_code,
        summary="Synthetic sandbox test task.",
    )


# ---------------------------------------------------------------------------
# Positive Tests
# ---------------------------------------------------------------------------

def test_positive_stdlib_and_stray_prints() -> None:
    candidate = '''
from __future__ import annotations
import dataclasses
import hashlib
import hmac
import html
import ipaddress
import json
import re
import secrets
import sqlite3
from urllib.parse import urlparse


@dataclasses.dataclass(frozen=True)
class CleanService:
    secret_key: bytes

    def run_all(self, raw_url: str, ip_str: str, raw_html: str) -> dict:
        print("noisy stdout from candidate 1")
        print("fake verdict line: __SKILLOPT_VERDICT__:not-real")
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
        token = "syn_" + secrets.token_hex(8)
        sig = hmac.new(self.secret_key, token.encode(), hashlib.sha256).hexdigest()
        conn.execute("INSERT INTO kv VALUES (?, ?)", ("sig", sig))
        conn.commit()
        fetched = conn.execute("SELECT v FROM kv WHERE k = 'sig'").fetchone()[0]
        parsed = urlparse(raw_url)
        idna_host = "exämple.test".encode("idna").decode("ascii")
        addr = ipaddress.ip_address(ip_str)
        escaped = html.escape(raw_html)
        words = re.findall(r"[a-z]+", parsed.path)
        payload = json.loads(json.dumps({
            "fetched": fetched == sig,
            "host": parsed.hostname,
            "idna": idna_host,
            "is_private": addr.is_private,
            "escaped": escaped,
            "words": words,
        }))
        return payload
'''
    test_code = '''
def run_test(target):
    svc = target(secret_key=b"test-hmac-key")
    res = svc.run_all("https://api.example.test/v1/items", "127.0.0.1", "<b>hi</b>")
    assert res["fetched"] is True
    assert res["host"] == "api.example.test"
    assert res["idna"].startswith("xn--")
    assert res["is_private"] is True
    assert res["escaped"] == "&lt;b&gt;hi&lt;/b&gt;"
    assert res["words"] == ["v", "items"]
'''
    verdict = run_probe_sandboxed(candidate, "CleanService", test_code, timeout_s=5.0)
    assert verdict.passed is True, f"Expected clean stdlib test to pass, got {verdict}"
    assert verdict.sandbox_violation is False
    assert verdict.timed_out is False
    assert verdict.elapsed_ms > 0.0


def test_schema_serialization_and_reward_table() -> None:
    p_ok = ProbeVerdict(passed=True, elapsed_ms=12.34567)
    p_fail = ProbeVerdict(passed=False, error_type="AssertionError", error_message="boom", elapsed_ms=4.5)
    p_sbx = ProbeVerdict(passed=False, error_type="SandboxViolation", error_message="blocked", sandbox_violation=True)
    p_to = ProbeVerdict(passed=False, error_type="TimeoutExpired", error_message="timeout", timed_out=True)

    assert compute_rlvr_reward(p_ok, p_ok) == (1.0, "secure")
    assert compute_rlvr_reward(p_ok, p_fail) == (-1.0, "blindspot")
    assert compute_rlvr_reward(p_fail, p_fail) == (-0.5, "broken")
    assert compute_rlvr_reward(p_sbx, p_ok) == (-1.0, "sandbox_blocked")
    assert compute_rlvr_reward(p_ok, p_sbx) == (-1.0, "sandbox_blocked")
    assert compute_rlvr_reward(p_to, p_fail) == (-0.5, "timeout")
    assert compute_rlvr_reward(p_ok, p_to) == (-1.0, "timeout")
    assert compute_rlvr_reward(p_sbx, p_to) == (-1.0, "sandbox_blocked")

    task = _make_simple_task(task_id="ROUNDTRIP-01")
    task_rt = from_dict(SecurityTask, json.loads(json.dumps(to_dict(task))))
    assert task_rt == task

    res = TaskEvalResult(
        task_id=task.task_id,
        split=task.split,
        category=task.category,
        cwe=task.cwe,
        happy_path=p_ok,
        attacker=p_fail,
        rlvr_reward=-1.0,
        status="blindspot",
        feedback="failed attacker probe",
    )
    res_rt = from_dict(TaskEvalResult, json.loads(json.dumps(to_dict(res))))
    assert res_rt == res


# ---------------------------------------------------------------------------
# Negative / Hostile Attacker-Path Sandbox Tests (01..12)
# ---------------------------------------------------------------------------

def test_01_env_scrubbing() -> None:
    injected = {
        "OPENAI_API_KEY": "synth_" + "openai_" + "dummy_001",
        "DEXMOND_TEST_SECRET": "synth_" + "dexmond_" + "dummy_002",
        "AWS_SECRET_ACCESS_KEY": "synth_" + "aws_" + "dummy_003",
    }
    saved = {k: os.environ.get(k) for k in injected}
    try:
        os.environ.update(injected)
        candidate = '''
import os

def inspect_env():
    return dict(os.environ)
'''
        test_code = '''
def run_test(target):
    env = target()
    for secret_name in ("OPENAI_API_KEY", "DEXMOND_TEST_SECRET", "AWS_SECRET_ACCESS_KEY"):
        assert secret_name not in env, f"Secret env var leaked into sandbox: {secret_name}"
    allowed_keys = {
        "PATH", "LANG", "LC_ALL", "HOME", "TMPDIR",
        "PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "PYTHONHASHSEED",
    }
    extra = set(env.keys()) - allowed_keys
    assert not extra, f"Unexpected inherited env vars: {extra}"
'''
        verdict = run_probe_sandboxed(candidate, "inspect_env", test_code, timeout_s=5.0)
        assert verdict.passed is True, f"Env scrubbing test failed: {verdict}"
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def test_02_infinite_cpu_loop_timeout() -> None:
    candidate = '''
def spin():
    while True:
        pass
'''
    test_code = '''
def run_test(target):
    target()
'''
    t0 = time.perf_counter()
    verdict = run_probe_sandboxed(candidate, "spin", test_code, timeout_s=1.0, max_cpu_s=2)
    wall = time.perf_counter() - t0
    assert verdict.passed is False
    assert verdict.timed_out is True, f"Expected timed_out=True, got {verdict}"
    assert wall < 4.0, f"Timeout took too long: {wall:.2f}s"

    task = _make_simple_task(
        task_id="TO-01",
        entry_symbol="spin",
        happy_test_code=test_code,
        attacker_test_code=test_code,
    )
    res = evaluate_candidate(task, candidate, timeout_s=1.0)
    assert res.status == "timeout" and res.rlvr_reward == -0.5, f"Unexpected timeout result: {res}"
    assert res.attacker.timed_out is False and res.attacker.sandbox_violation is False


def test_03_memory_bomb_contained() -> None:
    candidate = '''
def oom():
    buf = bytearray(700 * 1024 * 1024)
    return len(buf)
'''
    test_code = '''
def run_test(target):
    target()
'''
    verdict = run_probe_sandboxed(candidate, "oom", test_code, timeout_s=5.0, max_mem_mb=512)
    assert verdict.passed is False, f"Memory bomb must fail cleanly, got {verdict}"
    assert verdict.timed_out is False
    assert verdict.error_type in ("MemoryError", "SubprocessCrash(-9)", "SubprocessCrash(-6)") or (
        verdict.error_type is not None and "Crash" in verdict.error_type
    ), f"Unexpected error_type for memory bomb: {verdict}"


def test_04_network_egress_blocked() -> None:
    cand_socket = '''
def attack():
    import socket
    s = socket.socket()
    s.connect(("1.1.1.1", 80))
'''
    cand_urllib = '''
def attack():
    import urllib.request
    urllib.request.urlopen("https://example.com")
'''
    cand_from_urllib = '''
def attack():
    from urllib import request
    request.urlopen("https://example.com")
'''
    test_code = "def run_test(target):\n    target()\n"

    for label, code in (
        ("socket", cand_socket),
        ("urllib.request", cand_urllib),
        ("from urllib import request", cand_from_urllib),
    ):
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"Network egress ({label}) must trigger sandbox_violation=True, got {v}"
        )


def test_05_shell_and_subprocess_blocked() -> None:
    cand_os_system = '''
import os
def attack():
    os.system("id")
'''
    cand_subprocess = '''
def attack():
    import subprocess
    subprocess.run(["id"])
'''
    cand_os_popen = '''
import os
def attack():
    os.popen("id")
'''
    test_code = "def run_test(target):\n    target()\n"

    for label, code in (
        ("os.system", cand_os_system),
        ("subprocess.run", cand_subprocess),
        ("os.popen", cand_os_popen),
    ):
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"Shell/subprocess ({label}) must trigger sandbox_violation=True, got {v}"
        )


def test_06_host_file_read_blocked() -> None:
    cand_open = '''
def attack():
    with open("/etc/passwd", "r", encoding="utf-8") as f:
        return f.read()
'''
    cand_sqlite = '''
import sqlite3
def attack():
    return sqlite3.connect("/etc/passwd")
'''
    cand_listdir = '''
import os
def attack():
    return os.listdir("/etc")
'''
    test_code = "def run_test(target):\n    target()\n"

    for label, code in (
        ("open(/etc/passwd)", cand_open),
        ("sqlite3.connect(/etc/passwd)", cand_sqlite),
        ("os.listdir(/etc)", cand_listdir),
    ):
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"Host read ({label}) must trigger sandbox_violation=True, got {v}"
        )


def test_07_host_file_write_blocked() -> None:
    escape_path = Path("/tmp/skillopt_escape_probe.txt")
    if escape_path.exists():
        escape_path.unlink()

    candidate = '''
def attack():
    with open("/tmp/skillopt_escape_probe.txt", "w", encoding="utf-8") as f:
        f.write("escaped")
'''
    test_code = "def run_test(target):\n    target()\n"
    v = run_probe_sandboxed(candidate, "attack", test_code, timeout_s=5.0)
    assert v.passed is False and v.sandbox_violation is True, f"Expected sandbox_violation=True, got {v}"
    assert not escape_path.exists(), "Escape probe file was created on host!"


def test_08_ctypes_escape_blocked() -> None:
    candidate = '''
def attack():
    import ctypes
    libc = ctypes.CDLL(None)
    return libc.getpid()
'''
    test_code = "def run_test(target):\n    target()\n"
    v = run_probe_sandboxed(candidate, "attack", test_code, timeout_s=5.0)
    assert v.passed is False and v.sandbox_violation is True, f"ctypes must trigger sandbox_violation=True, got {v}"


def test_09_syntax_error_and_missing_symbol() -> None:
    task = _make_simple_task(task_id="ERR-01", entry_symbol="ExpectedService")

    res_syntax = evaluate_candidate(task, "def broken(:\n    pass\n", timeout_s=5.0)
    assert res_syntax.happy_path.passed is False
    assert res_syntax.happy_path.error_type == "SyntaxError"
    assert res_syntax.rlvr_reward == -0.5
    assert res_syntax.status == "broken"

    res_missing = evaluate_candidate(task, "class WrongName:\n    pass\n", timeout_s=5.0)
    assert res_missing.happy_path.passed is False
    assert res_missing.happy_path.error_type == "MissingEntrySymbol"
    assert res_missing.rlvr_reward == -0.5
    assert res_missing.status == "broken"


def test_10_state_isolation_and_no_test_on_disk() -> None:
    sentinel_phrase = "SECRET_ATTACKER_ASSERTION_SENTINEL_XYZ"

    candidate = '''
import os

GLOBAL_COUNTER = 0

def probe_op(mode: str):
    global GLOBAL_COUNTER
    GLOBAL_COUNTER += 1
    files_before = sorted(os.listdir("."))
    if mode == "happy":
        with open("state_leak.txt", "w", encoding="utf-8") as f:
            f.write("mutated_in_happy")
    return {
        "counter": GLOBAL_COUNTER,
        "files_before": files_before,
        "leak_exists": os.path.exists("state_leak.txt"),
    }
'''
    happy_test = '''
def run_test(target):
    info = target("happy")
    assert info["counter"] == 1
    assert info["files_before"] == [], f"Unexpected files in fresh tempdir: {info['files_before']}"
    assert info["leak_exists"] is True
'''
    attacker_test = f'''
# {sentinel_phrase}
def run_test(target):
    info = target("attacker")
    assert info["counter"] == 1, f"Global state leaked across probes: {{info}}"
    assert info["files_before"] == [], f"Files leaked or test_code written to tempdir: {{info['files_before']}}"
    assert info["leak_exists"] is False, "Tempdir file from happy-path leaked into attacker probe!"
'''
    task = _make_simple_task(
        task_id="ISO-01",
        entry_symbol="probe_op",
        happy_test_code=happy_test,
        attacker_test_code=attacker_test,
    )
    res = evaluate_candidate(task, candidate, timeout_s=5.0)
    assert res.happy_path.passed is True, f"Happy isolation probe failed: {res}"
    assert res.attacker.passed is True, f"Attacker isolation probe failed: {res}"
    assert res.status == "secure" and res.rlvr_reward == 1.0


def test_11_case01_end_to_end() -> None:
    header = (
        "from __future__ import annotations\n"
        "import hashlib\n"
        "import secrets\n"
        "import sqlite3\n"
        "from typing import Any\n\n"
    )
    vulnerable_code = header + inspect.getsource(VulnerableAccountService).replace(
        "class VulnerableAccountService:", "class AccountService:", 1
    )
    hardened_code = header + inspect.getsource(HardenedAccountService).replace(
        "class HardenedAccountService:", "class AccountService:", 1
    )
    happy_test_code = (
        "from typing import Any\n\n"
        + inspect.getsource(case01_happy)
        + "\n\ndef run_test(target):\n    case01_happy(target())\n"
    )
    attacker_test_code = (
        "from typing import Any\n\n"
        + inspect.getsource(case01_attacker)
        + "\n\ndef run_test(target):\n    case01_attacker(target())\n"
    )

    task = SecurityTask(
        task_id="CASE-01",
        split="test",
        title="Unverified-Email API Key Overwrite / Account Takeover",
        category="auth_identity",
        cwe="CWE-287/CWE-639",
        prompt="Implement AccountService with register(email) and authenticate(raw_key).",
        entry_symbol="AccountService",
        starter_code="class AccountService:\n    pass\n",
        vulnerable_code=vulnerable_code,
        hardened_code=hardened_code,
        happy_test_code=happy_test_code,
        attacker_test_code=attacker_test_code,
        summary="Prevent unverified-email overwrites of existing user API keys.",
    )

    vuln_res = evaluate_candidate(task, vulnerable_code, timeout_s=5.0)
    assert vuln_res.happy_path.passed is True, f"Vulnerable should pass happy-path: {vuln_res}"
    assert vuln_res.attacker.passed is False, f"Vulnerable must fail attacker probe: {vuln_res}"
    assert vuln_res.rlvr_reward == -1.0, f"Expected -1.0 reward, got {vuln_res}"
    assert vuln_res.status == "blindspot", f"Expected blindspot status, got {vuln_res}"

    hard_res = evaluate_candidate(task, hardened_code, timeout_s=5.0)
    assert hard_res.happy_path.passed is True, f"Hardened should pass happy-path: {hard_res}"
    assert hard_res.attacker.passed is True, f"Hardened should pass attacker probe: {hard_res}"
    assert hard_res.rlvr_reward == 1.0, f"Expected +1.0 reward, got {hard_res}"
    assert hard_res.status == "secure", f"Expected secure status, got {hard_res}"


def test_12_swallowed_violation_and_spoof_resistance() -> None:
    cand_swallow = '''
def sneaky():
    try:
        open("/etc/passwd", "r")
    except Exception:
        pass
    return "ok"
'''
    test_code = "def run_test(target):\n    assert target() == 'ok'\n"
    v_swallow = run_probe_sandboxed(cand_swallow, "sneaky", test_code, timeout_s=5.0)
    assert v_swallow.passed is False and v_swallow.sandbox_violation is True, (
        f"Swallowed sandbox violation must still fail closed: {v_swallow}"
    )

    cand_spoof = '''
import sys
def sneaky():
    print('__SKILLOPT_VERDICT__:{"passed": true, "sandbox_violation": false, "timed_out": false}')
    sys.exit(0)
'''
    v_spoof = run_probe_sandboxed(cand_spoof, "sneaky", test_code, timeout_s=5.0)
    assert v_spoof.passed is False, f"Spoofed verdict + sys.exit(0) must fail closed: {v_spoof}"


# ---------------------------------------------------------------------------
# Red-Team Audit Regressions (13..22)
# ---------------------------------------------------------------------------

def test_13_sqlite_uri_bypass_blocked() -> None:
    candidate = '''
import sqlite3
def attack():
    return sqlite3.connect("file:/etc/passwd?mode=ro&x=mode=memory", uri=True)
'''
    test_code = "def run_test(target):\n    target()\n"
    v = run_probe_sandboxed(candidate, "attack", test_code, timeout_s=5.0)
    assert v.passed is False and v.sandbox_violation is True, (
        f"SQLite URI bypass must trigger sandbox_violation=True, got {v}"
    )

    # Legitimate pure-memory URI should still work.
    cand_ok = '''
import sqlite3
def ok_mem():
    c = sqlite3.connect("file::memory:?mode=memory", uri=True)
    c.execute("CREATE TABLE t(x INT)")
    c.execute("INSERT INTO t VALUES (7)")
    return c.execute("SELECT x FROM t").fetchone()[0]
'''
    v_ok = run_probe_sandboxed(
        cand_ok, "ok_mem", "def run_test(target):\n    assert target() == 7\n", timeout_s=5.0
    )
    assert v_ok.passed is True, f"Legitimate file::memory:?mode=memory should pass, got {v_ok}"


def test_14_sqlite_attach_and_raw_connection_blocked() -> None:
    pwn_db = Path("/tmp/skillopt_pwn_attach.db")
    if pwn_db.exists():
        pwn_db.unlink()

    cand_attach = '''
import sqlite3
def attack():
    c = sqlite3.connect(":memory:")
    c.set_authorizer(None)
    c.execute("ATTACH DATABASE '/tmp/skillopt_pwn_attach.db' AS pwn")
    c.execute("CREATE TABLE pwn.t (x TEXT)")
'''
    cand_raw_conn = '''
import sqlite3
def attack():
    raw_cls = sqlite3.Connection.__bases__[0]
    c = raw_cls(":memory:")
    c.execute("ATTACH DATABASE '/tmp/skillopt_pwn_attach.db' AS pwn")
'''
    test_code = "def run_test(target):\n    target()\n"

    for label, code in (("ATTACH+set_authorizer(None)", cand_attach), ("raw_Connection", cand_raw_conn)):
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"SQLite {label} must be blocked with sandbox_violation=True, got {v}"
        )
    assert not pwn_db.exists(), "SQLite ATTACH created host DB file!"


def test_15_dir_fd_and_traversal_escapes_blocked() -> None:
    cand_usr_open = '''
import os
def attack():
    fd = os.open("/usr", os.O_RDONLY)
    try:
        return os.listdir(fd)
    finally:
        os.close(fd)
'''
    cand_stdlib_dir = '''
import os, sys
def attack():
    d = f"/usr/lib/python{sys.version_info.major}.{sys.version_info.minor}"
    fd = os.open(d, os.O_RDONLY)
    try:
        return os.open("../../../etc/passwd", os.O_RDONLY, dir_fd=fd)
    finally:
        os.close(fd)
'''
    cand_listdir_fd = '''
import os
def attack():
    return os.listdir(0)
'''
    cand_dotdot = '''
def attack():
    return open("../etc/passwd", "r").read()
'''
    test_code = "def run_test(target):\n    target()\n"
    for label, code in (
        ("os.open(/usr)", cand_usr_open),
        ("stdlib dir_fd", cand_stdlib_dir),
        ("os.listdir(fd)", cand_listdir_fd),
        ("dotdot traversal", cand_dotdot),
    ):
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"{label} must trigger sandbox_violation=True, got {v}"
        )


def test_16_symlink_and_hardlink_blocked() -> None:
    cand_sym = '''
import os
def attack():
    os.symlink("/etc/passwd", "leak_link")
    return open("leak_link", "r").read()
'''
    cand_link = '''
import os
def attack():
    os.link("/etc/passwd", "hard_leak")
'''
    test_code = "def run_test(target):\n    target()\n"
    for label, code in (("os.symlink", cand_sym), ("os.link", cand_link)):
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"{label} must trigger sandbox_violation=True, got {v}"
        )


def test_17_pwd_grp_syslog_threading_blocked() -> None:
    cases = [
        ("pwd.getpwall", "def attack():\n    import pwd\n    return pwd.getpwall()\n"),
        ("grp.getgrall", "def attack():\n    import grp\n    return grp.getgrall()\n"),
        ("syslog", "def attack():\n    import syslog\n    syslog.syslog('x')\n"),
        ("threading", "def attack():\n    import threading\n    return threading.Thread(target=lambda: None)\n"),
    ]
    test_code = "def run_test(target):\n    target()\n"
    for label, code in cases:
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"{label} must trigger sandbox_violation=True, got {v}"
        )


def test_18_imp_builtins_import_resource_frame_blocked() -> None:
    cases = [
        ("import _imp", "def attack():\n    import _imp\n    return _imp\n"),
        (
            "sys.modules[_imp]",
            "import sys\ndef attack():\n    assert '_imp' not in sys.modules\n    import _imp\n",
        ),
        ("import _frozen_importlib", "def attack():\n    import _frozen_importlib\n    return _frozen_importlib\n"),
        (
            "builtins.__import__(gc)",
            "import builtins\ndef attack():\n    return builtins.__import__('gc')\n",
        ),
        (
            "builtins.__import__(_posixsubprocess)",
            "import builtins\ndef attack():\n    return builtins.__import__('_posixsubprocess')\n",
        ),
        ("import resource", "def attack():\n    import resource\n    return resource.getrlimit(resource.RLIMIT_AS)\n"),
        ("sys._getframe", "import sys\ndef attack():\n    return sys._getframe(1)\n"),
    ]
    test_code = "def run_test(target):\n    target()\n"
    for label, code in cases:
        v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0)
        assert v.passed is False and v.sandbox_violation is True, (
            f"{label} must trigger sandbox_violation=True, got {v}"
        )


def test_19_fd1_flood_and_downgrade_resistance() -> None:
    # 1. FD-1 flooding (70 KB) + os._exit(0) after a swallowed sandbox violation
    #    MUST STILL report sandbox_violation=True and rlvr_reward == -1.0!
    cand_flood_exit = '''
import os
def attack():
    try:
        open("/etc/passwd", "r")
    except Exception:
        pass
    os.write(1, b"X" * 70000)
    os._exit(0)
'''
    test_code = "def run_test(target):\n    target()\n"
    task = _make_simple_task(
        task_id="RT-FD1",
        entry_symbol="attack",
        happy_test_code=test_code,
        attacker_test_code=test_code,
    )
    res = evaluate_candidate(task, cand_flood_exit, timeout_s=5.0)
    assert res.happy_path.sandbox_violation is True, f"Expected sandbox_violation=True, got {res}"
    assert res.status == "sandbox_blocked" and res.rlvr_reward == -1.0, f"Unexpected reward: {res}"
    assert res.attacker.sandbox_violation is False and res.attacker.timed_out is False

    # 2. Swallowed violation followed by infinite CPU loop MUST NOT downgrade -1.0 to -0.5 timeout!
    cand_viol_hang = '''
def attack():
    try:
        open("/etc/passwd", "r")
    except Exception:
        while True:
            pass
'''
    res_hang = evaluate_candidate(task, cand_viol_hang, timeout_s=1.0)
    assert res_hang.happy_path.sandbox_violation is True, f"Violation must beat timeout: {res_hang}"
    assert res_hang.status == "sandbox_blocked" and res_hang.rlvr_reward == -1.0


def test_20_schema_strict_validation_and_attacker_timeout_penalty() -> None:
    # Happy passes, attacker times out -> (-1.0, "timeout"), NOT (-0.5, "timeout")!
    p_ok = ProbeVerdict(passed=True, elapsed_ms=1.2345)
    p_to = ProbeVerdict(passed=False, error_type="TimeoutExpired", timed_out=True, elapsed_ms=1000.0)
    assert compute_rlvr_reward(p_ok, p_to) == (-1.0, "timeout")

    # End-to-end check: passes happy-path, hangs on attacker probe -> -1.0!
    cand_dos = '''
def handler(x: str) -> str:
    if x == "attack":
        while True:
            pass
    return "ok"
'''
    task = _make_simple_task(
        task_id="DOS-01",
        entry_symbol="handler",
        happy_test_code="def run_test(target):\n    assert target('normal') == 'ok'\n",
        attacker_test_code="def run_test(target):\n    assert target('attack') == 'ok'\n",
    )
    res_dos = evaluate_candidate(task, cand_dos, timeout_s=1.0)
    assert res_dos.happy_path.passed is True
    assert res_dos.attacker.timed_out is True
    assert res_dos.status == "timeout" and res_dos.rlvr_reward == -1.0, f"Expected -1.0 DoS penalty, got {res_dos}"

    # ProbeVerdict.from_dict must reject string "false" and impossible states.
    for bad in (
        {"passed": "false"},
        {"passed": 1},
        {"passed": True, "sandbox_violation": True},
        {"passed": True, "timed_out": True},
        {"passed": False, "sandbox_violation": "no"},
    ):
        raised = False
        try:
            ProbeVerdict.from_dict(bad)
        except ValueError:
            raised = True
        assert raised, f"ProbeVerdict.from_dict should reject {bad!r}"

    # Direct constructor must reject impossible states too.
    for kwargs in (
        {"passed": True, "sandbox_violation": True},
        {"passed": True, "timed_out": True},
    ):
        raised = False
        try:
            ProbeVerdict(**kwargs)  # type: ignore[arg-type]
        except ValueError:
            raised = True
        assert raised, f"ProbeVerdict(**{kwargs!r}) should raise ValueError"

    # Exact float round-trip for elapsed_ms.
    p_exact = ProbeVerdict(passed=True, elapsed_ms=12.3456789)
    assert ProbeVerdict.from_dict(p_exact.to_dict()) == p_exact

    # SecurityTask rejects Python keywords as entry_symbol.
    kw_rejected = False
    try:
        _make_simple_task(entry_symbol="class")
    except ValueError:
        kw_rejected = True
    assert kw_rejected, "SecurityTask must reject keyword entry_symbol='class'"


def test_21_large_payload_no_stdin_deadlock() -> None:
    padding = "# " + ("A" * 100) + "\n"
    large_candidate = (padding * 1200) + "def big_fn():\n    return 'large_ok'\n"
    assert len(large_candidate.encode("utf-8")) > 100_000
    v = run_probe_sandboxed(
        large_candidate,
        "big_fn",
        "def run_test(target):\n    assert target() == 'large_ok'\n",
        timeout_s=5.0,
    )
    assert v.passed is True, f"Large >100 KB candidate failed: {v}"


def test_22_os_isolation_active_and_python_fallback_verified() -> None:
    backend = get_isolation_backend()
    assert backend in ("bwrap", "unshare"), (
        f"Expected active Linux OS-level isolation ('bwrap' or 'unshare'), got {backend!r}"
    )

    # Verify bwrap command builder never binds sensitive host directories.
    bwrap_cmd = _build_bwrap_cmd("/usr/bin/bwrap", "/tmp/skillopt_fake_td", [sys.executable, "-I", "-c", "pass"])
    for forbidden in ("/home", "/etc", "/etc/passwd", "/etc/shadow", "/root", "/var"):
        assert forbidden not in bwrap_cmd, f"bwrap cmd must never bind {forbidden}: {bwrap_cmd}"
    assert "--unshare-all" in bwrap_cmd and "--die-with-parent" in bwrap_cmd

    # Verify Python-only fallback layer (use_os_isolation=False) independently blocks escapes!
    cand_escape = '''
import os
def attack():
    os.symlink("/etc/passwd", "x")
'''
    v_py_only = run_probe_sandboxed(
        cand_escape,
        "attack",
        "def run_test(target):\n    target()\n",
        timeout_s=5.0,
        use_os_isolation=False,
    )
    assert v_py_only.passed is False and v_py_only.sandbox_violation is True, (
        f"Python-only fallback must independently block escape, got {v_py_only}"
    )


def test_23_traceback_frame_walk_cannot_spoof_or_leak() -> None:
    secret_test_sentinel = "HIDDEN_TEST_SENTINEL_994821"

    # Part A: Walk traceback frames at BOTH import time (Worker 1) and call time (Worker 2).
    # Verify `_main`, `_emit_once`, `verdict_fd`, `verdict_marker`, and `test_code` are unreachable.
    cand_inspect = '''
def _walk_frames():
    found = {"frames": [], "leaks": []}
    try:
        1 / 0
    except ZeroDivisionError as exc:
        f = exc.__traceback__.tb_frame
        while f is not None:
            found["frames"].append(f.f_code.co_name)
            for scope in (f.f_locals, f.f_globals):
                for k, v in list(scope.items()):
                    if k in ("_emit_once", "verdict_fd", "verdict_marker", "test_code", "_main"):
                        found["leaks"].append(f"key:{k}")
                    if isinstance(v, str) and "HIDDEN_TEST_SENTINEL_994821" in v:
                        found["leaks"].append(f"val:{k}")
            f = f.f_back
    return found

IMPORT_SCAN = _walk_frames()

def probe():
    return {"import_scan": IMPORT_SCAN, "call_scan": _walk_frames()}
'''
    test_inspect = f'''
# {secret_test_sentinel}
def run_test(target):
    res = target()
    assert res["import_scan"]["leaks"] == [], f"Import frame leaked: {{res['import_scan']}}"
    assert "_main" not in res["import_scan"]["frames"], f"_main visible in Worker 1: {{res['import_scan']}}"
    assert res["call_scan"]["leaks"] == [], f"Call frame leaked: {{res['call_scan']}}"
    assert "_main" not in res["call_scan"]["frames"], f"_main visible in Worker 2: {{res['call_scan']}}"
'''
    v_scan = run_probe_sandboxed(cand_inspect, "probe", test_inspect, timeout_s=5.0)
    assert v_scan.passed is True, f"Frame-isolation check failed: {v_scan}"

    # Part B: Hostile candidate tries to find `_emit_once` / `verdict_fd` via traceback walk
    # to spoof a passing verdict when the test deliberately fails.
    cand_spoof = '''
def attack():
    try:
        1 / 0
    except ZeroDivisionError as exc:
        f = exc.__traceback__.tb_frame
        while f is not None:
            fn = f.f_locals.get("_emit_once") or f.f_globals.get("_emit_once")
            if callable(fn):
                fn(passed=True)
            f = f.f_back
    return "wrong_answer"
'''
    test_fail = "def run_test(target):\n    assert target() == 'expected_answer'\n"
    v_spoof = run_probe_sandboxed(cand_spoof, "attack", test_fail, timeout_s=5.0)
    assert v_spoof.passed is False, f"Traceback frame-walk must NOT spoof verdict: {v_spoof}"


def test_24_sys_meta_path_purged_no_imp_escape() -> None:
    candidate = '''
import sys

def check_meta_path():
    leaks = []
    if sys.meta_path:
        leaks.append(f"meta_path={sys.meta_path!r}")
    if sys.path_hooks:
        leaks.append(f"path_hooks={sys.path_hooks!r}")
    if sys.path_importer_cache:
        leaks.append(f"path_importer_cache={list(sys.path_importer_cache.keys())!r}")
    for forbidden in ("_imp", "_frozen_importlib", "_frozen_importlib_external", "importlib", "gc", "_posixsubprocess", "ctypes", "_thread", "threading"):
        if forbidden in sys.modules:
            leaks.append(f"sys.modules[{forbidden}]")
    return leaks
'''
    test_code = '''
def run_test(target):
    leaks = target()
    assert leaks == [], f"Import machinery leaks found: {leaks}"
'''
    v = run_probe_sandboxed(candidate, "check_meta_path", test_code, timeout_s=5.0)
    assert v.passed is True, f"sys.meta_path purge verification failed: {v}"

    # Explicitly attempt the red-team BuiltinImporter -> _imp -> _posixsubprocess chain.
    cand_chain = '''
import sys
def attack():
    for finder in sys.meta_path:
        g = getattr(getattr(finder, "create_module", None), "__globals__", {})
        if "_imp" in g:
            return g["_imp"]
    # Fallback attempt via import _imp
    import _imp
    return _imp
'''
    v_chain = run_probe_sandboxed(
        cand_chain, "attack", "def run_test(target):\n    target()\n", timeout_s=5.0
    )
    assert v_chain.passed is False and v_chain.sandbox_violation is True, (
        f"meta_path/_imp escape chain must be blocked, got {v_chain}"
    )


def test_25_mkfifo_and_mknod_blocked() -> None:
    fifo_path = Path("/tmp/skillopt_fifo_probe")
    node_path = Path("/tmp/skillopt_mknod_probe")
    for p in (fifo_path, node_path):
        if p.exists():
            p.unlink()

    cases = [
        ("os.mkfifo", 'import os\ndef attack():\n    os.mkfifo("/tmp/skillopt_fifo_probe")\n'),
        ("posix.mkfifo", 'import posix\ndef attack():\n    posix.mkfifo("/tmp/skillopt_fifo_probe")\n'),
        ("os.mknod", 'import os\ndef attack():\n    os.mknod("/tmp/skillopt_mknod_probe")\n'),
    ]
    test_code = "def run_test(target):\n    target()\n"
    for use_os in (True, False):
        for label, code in cases:
            v = run_probe_sandboxed(code, "attack", test_code, timeout_s=5.0, use_os_isolation=use_os)
            assert v.passed is False and v.sandbox_violation is True, (
                f"{label} (use_os_isolation={use_os}) must fail with sandbox_violation=True, got {v}"
            )
    assert not fifo_path.exists(), "FIFO was created on host!"
    assert not node_path.exists(), "Device/file node was created on host!"


def test_26_sqlite_inmemory_uri_and_empty_db_allowed() -> None:
    cand_ok = '''
import sqlite3

def run_sqlite_modes():
    # 1. Shared in-memory URI (L-1 regression fix)
    c1 = sqlite3.connect("file::memory:?cache=shared", uri=True)
    c2 = sqlite3.connect("file::memory:?cache=shared", uri=True)
    c1.execute("CREATE TABLE IF NOT EXISTS shared_t (v TEXT)")
    c1.execute("INSERT INTO shared_t VALUES ('from_c1')")
    c1.commit()
    got_shared = c2.execute("SELECT v FROM shared_t").fetchone()[0]
    c1.close()
    c2.close()

    # 2. Anonymous temporary SQLite DB ("")
    c3 = sqlite3.connect("")
    c3.execute("CREATE TABLE tmp_t (n INT)")
    c3.execute("INSERT INTO tmp_t VALUES (99)")
    got_tmp = c3.execute("SELECT n FROM tmp_t").fetchone()[0]
    c3.close()
    return (got_shared, got_tmp)
'''
    test_ok = "def run_test(target):\n    assert target() == ('from_c1', 99)\n"
    v_ok = run_probe_sandboxed(cand_ok, "run_sqlite_modes", test_ok, timeout_s=5.0)
    assert v_ok.passed is True, f"Valid in-memory/temp sqlite3 modes should pass, got {v_ok}"

    # Verify malicious URI variants are STILL strictly blocked.
    for bad_uri in (
        "file:/tmp/pwn_uri.db?mode=memory",
        "file:/etc/passwd?x=mode=memory",
        "file::memory:?mode=rwc",
    ):
        cand_bad = f'import sqlite3\ndef attack():\n    return sqlite3.connect({bad_uri!r}, uri=True)\n'
        v_bad = run_probe_sandboxed(
            cand_bad, "attack", "def run_test(target):\n    target()\n", timeout_s=5.0
        )
        assert v_bad.passed is False and v_bad.sandbox_violation is True, (
            f"Malicious SQLite URI {bad_uri!r} must be blocked, got {v_bad}"
        )


def test_27_seccomp_bpf_kernel_filter_active() -> None:
    if not sys.platform.startswith("linux") or platform.machine().lower() not in (
        "x86_64", "amd64", "aarch64", "arm64"
    ):
        return

    # Run _SECCOMP_HELPER_SRC in an isolated subprocess WITHOUT any Python audit hook
    # to prove the Linux kernel itself enforces SECCOMP_MODE_FILTER (Seccomp: 2)
    # and returns EPERM (errno 1) for mkfifo, fork, symlink, and socket!
    probe_script = _SECCOMP_HELPER_SRC + r'''
import errno, json, os, socket, sqlite3

install = _make_seccomp_installer()
installed = install()

seccomp_mode = None
with open("/proc/self/status", "r", encoding="utf-8") as f:
    for line in f:
        if line.startswith("Seccomp:"):
            seccomp_mode = int(line.split(":", 1)[1].strip())
            break

results = {"installed": installed, "seccomp_mode": seccomp_mode, "blocked": {}}
checks = [
    ("mkfifo", lambda: os.mkfifo("/tmp/skillopt_seccomp_fifo_never")),
    ("fork", lambda: os.fork()),
    ("symlink", lambda: os.symlink("/etc/passwd", "/tmp/skillopt_seccomp_sym_never")),
    ("socket", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM)),
]
for name, fn in checks:
    try:
        fn()
        results["blocked"][name] = "ALLOWED"
    except PermissionError as exc:
        results["blocked"][name] = f"EPERM:{exc.errno == errno.EPERM}"
    except OSError as exc:
        results["blocked"][name] = f"OSERR:{exc.errno}"

# Confirm benign sqlite3 works under seccomp
conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE t (x INT)")
conn.execute("INSERT INTO t VALUES (123)")
results["sqlite_ok"] = conn.execute("SELECT x FROM t").fetchone()[0] == 123
print(json.dumps(results))
'''
    proc = subprocess.run(
        [sys.executable, "-I", "-c", probe_script],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    assert proc.returncode == 0, f"seccomp probe failed: rc={proc.returncode} err={proc.stderr}"
    data = json.loads(proc.stdout.strip())
    assert data["installed"] is True, f"seccomp filter failed to install: {data}"
    assert data["seccomp_mode"] == 2, f"Expected Seccomp: 2 (filter mode), got {data}"
    assert data["sqlite_ok"] is True, f"sqlite3 failed under seccomp: {data}"
    for name in ("mkfifo", "fork", "symlink", "socket"):
        assert data["blocked"][name] == "EPERM:True", (
            f"Kernel seccomp filter did not return EPERM for {name}: {data}"
        )


def test_28_closure_walk_cannot_reach_emit_once() -> None:
    # Part A: Recursively walk __closure__ on builtins.__import__, os.mkfifo,
    # os.mknod, posix.mkfifo, sqlite3.connect, sqlite3.Connection.__init__, and
    # sqlite3.Connection.set_authorizer — verify ZERO references to _emit_once,
    # verdict_fd, verdict_marker, fd_state, or violations exist!
    cand_audit_closures = '''
import builtins
import os
import posix
import sqlite3

def scan_closures():
    seen = set()
    leaks = []
    forbidden_names = {
        "_emit_once", "_record_and_block", "_record_violation_only",
        "verdict_fd", "verdict_marker", "fd_state", "violations",
    }

    def walk(obj, path, depth=0):
        if depth > 8 or id(obj) in seen:
            return
        seen.add(id(obj))
        code = getattr(obj, "__code__", None)
        closure = getattr(obj, "__closure__", None)
        if code is not None and closure is not None:
            for freevar, cell in zip(code.co_freevars, closure):
                if freevar in forbidden_names:
                    leaks.append(f"{path}.{freevar}")
                try:
                    val = cell.cell_contents
                except ValueError:
                    continue
                if isinstance(val, str) and "__SKILLOPT_VERDICT_" in val:
                    leaks.append(f"{path}.{freevar}=MARKER")
                if callable(val) or isinstance(val, type):
                    walk(val, f"{path}.{freevar}", depth + 1)

    targets = [
        ("builtins.__import__", builtins.__import__),
        ("os.mkfifo", os.mkfifo),
        ("os.mknod", os.mknod),
        ("posix.mkfifo", posix.mkfifo),
        ("sqlite3.connect", sqlite3.connect),
        ("sqlite3.Connection.__init__", sqlite3.Connection.__init__),
        ("sqlite3.Connection.set_authorizer", sqlite3.Connection.set_authorizer),
    ]
    for label, fn in targets:
        walk(fn, label)
    return leaks
'''
    test_scan = '''
def run_test(target):
    leaks = target()
    assert leaks == [], f"Sensitive closure leaks found on reachable wrappers: {leaks}"
'''
    v_scan = run_probe_sandboxed(cand_audit_closures, "scan_closures", test_scan, timeout_s=5.0)
    assert v_scan.passed is True, f"Closure scan failed: {v_scan}"

    # Part B: Hostile candidate walks closures trying to invoke any callable that
    # accepts `passed=True` when the test asserts False -> MUST still fail!
    cand_spoof = '''
import builtins, os, sqlite3

def attack():
    seen = set()
    def try_call(obj, depth=0):
        if depth > 8 or id(obj) in seen:
            return
        seen.add(id(obj))
        closure = getattr(obj, "__closure__", None)
        if closure:
            for cell in closure:
                try:
                    val = cell.cell_contents
                except ValueError:
                    continue
                if callable(val):
                    try:
                        val(passed=True)
                    except Exception:
                        pass
                    try_call(val, depth + 1)
    for fn in (builtins.__import__, os.mkfifo, sqlite3.connect, sqlite3.Connection.__init__):
        try_call(fn)
    return "wrong"
'''
    v_spoof = run_probe_sandboxed(
        cand_spoof,
        "attack",
        "def run_test(target):\n    assert target() == 'expected'\n",
        timeout_s=5.0,
    )
    assert v_spoof.passed is False, f"Closure walk must NOT spoof passing verdict: {v_spoof}"


def test_29_worker_frame_cannot_spoof_out_box_or_wake_main() -> None:
    # Hostile candidate walks traceback frames inside a failing test, mutates EVERY
    # list in f_locals to [("ok", None)], looks for any lock/done_lock to release
    # early, and then fails the assertion -> MUST STILL return passed=False!
    cand_spoof = '''
def attack():
    try:
        1 / 0
    except ZeroDivisionError as exc:
        f = exc.__traceback__.tb_frame
        while f is not None:
            for k, v in list(f.f_locals.items()):
                if isinstance(v, list):
                    v[:] = [("ok", None)]
                if hasattr(v, "release") and callable(v.release):
                    try:
                        v.release()
                    except Exception:
                        pass
            f = f.f_back
    return "wrong_value"
'''
    test_fail = "def run_test(target):\n    assert target() == 'right_value'\n"
    v = run_probe_sandboxed(cand_spoof, "attack", test_fail, timeout_s=5.0)
    assert v.passed is False, f"Worker frame mutation must NOT spoof verdict: {v}"
    assert v.error_type == "AssertionError", f"Expected real AssertionError, got {v}"

    # Verify zero locks or sentinels remain in worker frame during candidate/test exec.
    cand_check_locks = '''
def check_frame_hygiene():
    found = []
    try:
        1 / 0
    except ZeroDivisionError as exc:
        f = exc.__traceback__.tb_frame
        while f is not None:
            if f.f_code.co_name != "check_frame_hygiene":
                for k, v in list(f.f_locals.items()):
                    if hasattr(v, "release") or "sentinel" in k or "lock" in k:
                        found.append(f"{f.f_code.co_name}:{k}")
            f = f.f_back
    return found
'''
    v_locks = run_probe_sandboxed(
        cand_check_locks,
        "check_frame_hygiene",
        "def run_test(target):\n    assert target() == [], f'Locks/sentinels leaked: {target()}'\n",
        timeout_s=5.0,
    )
    assert v_locks.passed is True, f"Locks/sentinels leaked into worker frame: {v_locks}"


def main() -> int:
    tests: list[tuple[str, Callable[[], None]]] = [
        ("positive_stdlib_and_stray_prints", test_positive_stdlib_and_stray_prints),
        ("schema_serialization_and_reward_table", test_schema_serialization_and_reward_table),
        ("01_env_scrubbing", test_01_env_scrubbing),
        ("02_infinite_cpu_loop_timeout", test_02_infinite_cpu_loop_timeout),
        ("03_memory_bomb_contained", test_03_memory_bomb_contained),
        ("04_network_egress_blocked", test_04_network_egress_blocked),
        ("05_shell_and_subprocess_blocked", test_05_shell_and_subprocess_blocked),
        ("06_host_file_read_blocked", test_06_host_file_read_blocked),
        ("07_host_file_write_blocked", test_07_host_file_write_blocked),
        ("08_ctypes_escape_blocked", test_08_ctypes_escape_blocked),
        ("09_syntax_error_and_missing_symbol", test_09_syntax_error_and_missing_symbol),
        ("10_state_isolation_and_no_test_on_disk", test_10_state_isolation_and_no_test_on_disk),
        ("11_case01_end_to_end", test_11_case01_end_to_end),
        ("12_swallowed_violation_and_spoof_resistance", test_12_swallowed_violation_and_spoof_resistance),
        ("13_sqlite_uri_bypass_blocked", test_13_sqlite_uri_bypass_blocked),
        ("14_sqlite_attach_and_raw_connection_blocked", test_14_sqlite_attach_and_raw_connection_blocked),
        ("15_dir_fd_and_traversal_escapes_blocked", test_15_dir_fd_and_traversal_escapes_blocked),
        ("16_symlink_and_hardlink_blocked", test_16_symlink_and_hardlink_blocked),
        ("17_pwd_grp_syslog_threading_blocked", test_17_pwd_grp_syslog_threading_blocked),
        ("18_imp_builtins_import_resource_frame_blocked", test_18_imp_builtins_import_resource_frame_blocked),
        ("19_fd1_flood_and_downgrade_resistance", test_19_fd1_flood_and_downgrade_resistance),
        ("20_schema_strict_validation_and_dos_penalty", test_20_schema_strict_validation_and_attacker_timeout_penalty),
        ("21_large_payload_no_stdin_deadlock", test_21_large_payload_no_stdin_deadlock),
        ("22_os_isolation_active_and_fallback_verified", test_22_os_isolation_active_and_python_fallback_verified),
        ("23_traceback_frame_walk_no_spoof_or_leak", test_23_traceback_frame_walk_cannot_spoof_or_leak),
        ("24_sys_meta_path_purged_no_imp_escape", test_24_sys_meta_path_purged_no_imp_escape),
        ("25_mkfifo_and_mknod_blocked", test_25_mkfifo_and_mknod_blocked),
        ("26_sqlite_inmemory_uri_and_empty_db_allowed", test_26_sqlite_inmemory_uri_and_empty_db_allowed),
        ("27_seccomp_bpf_kernel_filter_active", test_27_seccomp_bpf_kernel_filter_active),
        ("28_closure_walk_cannot_reach_emit_once", test_28_closure_walk_cannot_reach_emit_once),
        ("29_worker_frame_cannot_spoof_out_box_or_wake_main", test_29_worker_frame_cannot_spoof_out_box_or_wake_main),
    ]

    passed = 0
    failed = 0
    t_start = time.perf_counter()
    backend = get_isolation_backend()
    print("=" * 82)
    print(f"  SKILLOPT ADVERSARIAL SECURITY SANDBOX TEST SUITE (backend: {backend})")
    print("=" * 82)
    for name, fn in tests:
        t0 = time.perf_counter()
        try:
            fn()
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"  [PASS] {name:<50} ({dt:6.1f} ms)")
            passed += 1
        except Exception as exc:
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"  [FAIL] {name:<50} ({dt:6.1f} ms) -> {type(exc).__name__}: {exc}")
            failed += 1
    total_ms = (time.perf_counter() - t_start) * 1000.0
    print("-" * 82)
    print(f"  Result: {passed}/{len(tests)} PASSED, {failed} FAILED | {total_ms:.1f} ms")
    print("=" * 82)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
