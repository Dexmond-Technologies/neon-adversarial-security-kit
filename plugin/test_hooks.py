#!/usr/bin/env python3
"""
Self-test suite for the portable Antigravity `adversarial-security-gate` plugin.

Verifies:
  1. Plugin manifest & required file structure.
  2. All 12 deterministic PreToolUse deny rules (ASG-01A/B/C, ASG-02..ASG-10)
     across write_file and edit_file.
  3. Zero false positives on safe production code, test files, docs, and
     non-write tools (all returning explicit {"decision": "allow"}).
  4. PostToolUse sensitive-file tracking and test-run state clearing.
  5. Stop hook single-reminder continuation and strict loop-free guarantees.

Zero third-party dependencies — Python 3 stdlib only.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent / "adversarial-security-gate"
PRE_HOOK = PLUGIN_DIR / "hooks" / "pre_tool_security_gate.py"
POST_HOOK = PLUGIN_DIR / "hooks" / "post_tool_tracker.py"
STOP_HOOK = PLUGIN_DIR / "hooks" / "stop_adversarial_gate.py"


def run_hook(script: Path, payload: dict) -> tuple[dict, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(script)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
        timeout=10,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise AssertionError(
            f"Hook {script.name} exited with {proc.returncode}: stderr={proc.stderr!r}"
        )
    try:
        parsed = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"Hook {script.name} returned non-JSON stdout: {proc.stdout!r}"
        ) from exc
    return parsed, elapsed_ms


def make_write(path: str, content: str) -> dict:
    return {
        "toolCall": {
            "name": "write_file",
            "args": {"Path": path, "Content": content},
        }
    }


def make_edit(path: str, replacement: str | None = None, edits: list[dict] | None = None) -> dict:
    args: dict = {"Path": path}
    if replacement is not None:
        args["Replacement"] = replacement
    if edits is not None:
        args["Edits"] = edits
    return {"toolCall": {"name": "edit_file", "args": args}}


def main() -> int:
    passed = 0
    failed = 0
    latencies: list[float] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if condition:
            passed += 1
            print(f"  [PASS] {name}")
        else:
            failed += 1
            print(f"  [FAIL] {name}" + (f" -> {detail}" if detail else ""))

    print("=== Antigravity adversarial-security-gate Plugin Self-Test ===\n")

    # ------------------------------------------------------------------
    # 0. Plugin manifest integrity
    # ------------------------------------------------------------------
    print("0. Plugin Manifest & Structure")
    for rel in [
        "plugin.json",
        "hooks.json",
        "rules/AGENTS.md",
        "skills/adversarial-red-team/SKILL.md",
        "hooks/pre_tool_security_gate.py",
        "hooks/post_tool_tracker.py",
        "hooks/stop_adversarial_gate.py",
    ]:
        p = PLUGIN_DIR / rel
        check(f"Exists: {rel}", p.is_file(), f"missing {p}")
    plugin_json = json.loads((PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
    hooks_json = json.loads((PLUGIN_DIR / "hooks.json").read_text(encoding="utf-8"))
    check("plugin.json name == adversarial-security-gate", plugin_json.get("name") == "adversarial-security-gate")
    check(
        "hooks.json declares PreToolUse/PostToolUse/Stop",
        all(k in hooks_json.get("adversarial-security-gate", {}) for k in ("PreToolUse", "PostToolUse", "Stop")),
    )

    # ------------------------------------------------------------------
    # 1. All 12 PreToolUse DENY rules
    # ------------------------------------------------------------------
    print("\n1. PreToolUse Deny Rules (all 12 rules must block with exact rule ID)")

    # Synthetic tokens constructed dynamically so secret scanners & bytecode do not flag test fixtures.
    fake_stripe_live = "".join(["sk", "_", "live", "_", "99SyntheticTestToken001122"])
    fake_gemini_key = "".join(["AI", "za", "SySyntheticTestKey012345678901234567"])

    deny_cases: list[tuple[str, str, dict]] = [
        (
            "ASG-01A",
            "ON CONFLICT (email) DO UPDATE SET api_key_hash",
            make_write(
                "/srv/app/src/auth/register.sql",
                "INSERT INTO users (email, api_key_hash) VALUES ($1, $2) "
                "ON CONFLICT (email) DO UPDATE SET api_key_hash = EXCLUDED.api_key_hash;",
            ),
        ),
        (
            "ASG-01B",
            "ON DUPLICATE KEY UPDATE password_hash",
            make_write(
                "/srv/app/src/auth/mysql_upsert.py",
                'sql = "INSERT INTO users (email, password_hash) VALUES (%s, %s) '
                'ON DUPLICATE KEY UPDATE password_hash = VALUES(password_hash)"',
            ),
        ),
        (
            "ASG-01C",
            "UPDATE users SET api_key_hash WHERE email (no user_id)",
            make_edit(
                "/srv/app/src/auth/rotate_key.ts",
                replacement="await db.query('UPDATE users SET api_key_hash = $1 WHERE email = $2', [hash, email]);",
            ),
        ),
        (
            "ASG-02",
            "API key interpolated in URL query string (?key=${...})",
            make_write(
                "/srv/app/src/clients/gemini.ts",
                "const url = `https://generativelanguage.googleapis.com/v1beta/models?key=${apiKey}`;",
            ),
        ),
        (
            "ASG-03",
            "Client-side localStorage paid/pro gating",
            make_write(
                "/srv/app/src/frontend/paywall.js",
                "const unlocked = localStorage.getItem('app_pro_paid') === 'true';",
            ),
        ),
        (
            "ASG-04",
            "Hardcoded live secret literal via edit_file Edits array",
            make_edit(
                "/srv/app/src/billing/stripe_client.py",
                edits=[{"Target": "KEY = ''", "Replacement": f"KEY = '{fake_stripe_live}'"}],
            ),
        ),
        (
            "ASG-04",
            "Hardcoded provider API key literal via write_file",
            make_write(
                "/srv/app/src/clients/provider.py",
                f'GEMINI_KEY = "{fake_gemini_key}"\n',
            ),
        ),
        (
            "ASG-05",
            "Unparameterized SQL interpolation from req.body",
            make_write(
                "/srv/app/src/users/lookup.js",
                "const q = `SELECT id, email FROM users WHERE email = '${req.body.email}'`;",
            ),
        ),
        (
            "ASG-01A",
            "ON CONFLICT (LOWER(email)) DO UPDATE SET api_key_hash",
            make_write(
                "/srv/app/src/auth/register_lower.sql",
                "INSERT INTO users (email, api_key_hash) VALUES ($1, $2) "
                "ON CONFLICT (LOWER(email)) DO UPDATE SET api_key_hash = EXCLUDED.api_key_hash;",
            ),
        ),
        (
            "ASG-06",
            "Standing connection-wide auto-approval header/config",
            make_write(
                "/srv/app/config/mcp_client.json",
                '{"headers": {"X-Auto-Approve": "true"}, "autoApprove": ["*"]}',
            ),
        ),
        (
            "ASG-07",
            "Scheme-relative new URL(req.url, base) SSRF without origin guard",
            make_write(
                "/srv/app/src/proxy/worker.js",
                "export async function handle(req) { const target = new URL(req.url, 'https://api.internal'); return fetch(target); }",
            ),
        ),
        (
            "ASG-08",
            "Unpinned GitHub Action mutable @v4 tag in workflow",
            make_write(
                "/srv/app/.github/workflows/ci.yml",
                "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n",
            ),
        ),
        (
            "ASG-09",
            "Dynamic .innerHTML template-literal XSS sink",
            make_write(
                "/srv/app/src/ui/banner.js",
                "function render(msg) { document.getElementById('out').innerHTML = `<p>${msg}</p>`; }",
            ),
        ),
        (
            "ASG-10",
            "Cleartext protocol: ftp in deploy workflow",
            make_write(
                "/srv/app/.github/workflows/deploy.yml",
                "      - uses: SamKirkland/FTP-Deploy-Action@8e83cea8672e3fbcbb9fdafff34debf6ae4c5f65\n        with:\n          protocol: ftp\n",
            ),
        ),
    ]

    for expected_rule, desc, payload in deny_cases:
        out, ms = run_hook(PRE_HOOK, payload)
        latencies.append(ms)
        ok = out.get("decision") == "deny" and f"[{expected_rule} " in str(out.get("reason", ""))
        check(f"{expected_rule}: {desc}", ok, f"got={out}")

    # ------------------------------------------------------------------
    # 2. Zero False Positives on Safe Production & Test/Doc Files
    # ------------------------------------------------------------------
    print("\n2. PreToolUse Zero-False-Positive Checks (explicit allow)")

    allow_cases: list[tuple[str, dict]] = [
        (
            "Safe ON CONFLICT (email) DO NOTHING",
            make_write(
                "/srv/app/src/auth/register.sql",
                "INSERT INTO users (id, email, api_key_hash) VALUES ($1, $2, $3) "
                "ON CONFLICT (email) DO NOTHING;",
            ),
        ),
        (
            "Safe UPDATE scoped by authenticated user_id",
            make_write(
                "/srv/app/src/auth/rotate.ts",
                "await db.query('UPDATE users SET api_key_hash = $1 WHERE id = $2', [hash, session.userId]);",
            ),
        ),
        (
            "Safe header-only API key forwarding",
            make_write(
                "/srv/app/src/clients/gemini.ts",
                "fetch(endpoint, { headers: { 'x-goog-api-key': process.env.GEMINI_API_KEY } });",
            ),
        ),
        (
            "Safe non-privilege localStorage UI theme & user_profile preference",
            make_write(
                "/srv/app/src/frontend/theme.js",
                "const theme = localStorage.getItem('ui_color_theme') || localStorage.getItem('user_profile_progress') || 'dark';",
            ),
        ),
        (
            "Safe new URL(req.url, base) WITH strict origin check",
            make_write(
                "/srv/app/src/proxy/safe_worker.js",
                "const base = new URL('https://api.internal');\nconst target = new URL(req.url, base);\nif (target.origin !== base.origin) throw new Error('SSRF');\n",
            ),
        ),
        (
            "Safe SHA-pinned GitHub Action in workflow",
            make_write(
                "/srv/app/.github/workflows/ci.yml",
                "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
            ),
        ),
        (
            "Safe .innerHTML empty clear, textContent, and DOMPurify.sanitize()",
            make_write(
                "/srv/app/src/ui/safe_banner.js",
                "el.innerHTML = '';\nel.textContent = userMsg;\nbox.innerHTML = DOMPurify.sanitize(html);\n",
            ),
        ),
        (
            "Safe encrypted protocol: ftps in deploy workflow",
            make_write(
                "/srv/app/.github/workflows/deploy.yml",
                "      - uses: SamKirkland/FTP-Deploy-Action@8e83cea8672e3fbcbb9fdafff34debf6ae4c5f65\n        with:\n          protocol: ftps\n",
            ),
        ),
        (
            "Safe parameterized SQL query",
            make_write(
                "/srv/app/src/users/lookup.js",
                "await db.query('SELECT id, email FROM users WHERE email = $1', [req.body.email]);",
            ),
        ),
        (
            "Safe test file exempt from PreToolUse deny (negative test authoring)",
            make_write(
                "/srv/app/tests/auth_attacker.test.js",
                "const badSql = 'INSERT INTO users (email, api_key) VALUES ($1,$2) ON CONFLICT (email) DO UPDATE SET api_key = $2';",
            ),
        ),
        (
            "Safe markdown documentation exempt from PreToolUse deny",
            make_write(
                "/srv/app/docs/security_notes.md",
                "Never write `ON CONFLICT (email) DO UPDATE SET api_key_hash = EXCLUDED.api_key_hash`.",
            ),
        ),
        (
            "Safe non-write tool passthrough (read_file)",
            {"toolCall": {"name": "read_file", "args": {"Path": "/srv/app/src/auth/register.sql"}}},
        ),
    ]

    for desc, payload in allow_cases:
        out, ms = run_hook(PRE_HOOK, payload)
        latencies.append(ms)
        check(f"ALLOW: {desc}", out == {"decision": "allow"}, f"unexpected decision={out}")

    # ------------------------------------------------------------------
    # 3. PostToolUse + Stop Lifecycle & Loop-Free Guarantees
    # ------------------------------------------------------------------
    print("\n3. PostToolUse & Stop Gate Lifecycle (Loop-Free Guarantee)")

    with tempfile.TemporaryDirectory(prefix="asg_test_") as tmpdir:
        conv = "conv-test-001"
        state_path = Path(tmpdir) / "scratch" / ".asg_state.json"

        # 3a. Non-sensitive file edit should NOT trigger Stop reminder
        out, _ = run_hook(
            POST_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": "/srv/app/src/ui/button.tsx", "Content": "export const Btn = () => null;"},
                },
            },
        )
        check("PostToolUse ignores non-sensitive UI file", out == {} and not state_path.exists())

        # 3b. Sensitive file edit WITH tool error should NOT record state
        out, _ = run_hook(
            POST_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "error": "PreToolUse denied write",
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": "/srv/app/src/auth/register.py", "Content": "..."},
                },
            },
        )
        check("PostToolUse ignores errored tool call", out == {} and not state_path.exists())

        # 3c. Sensitive production file edit records pending file
        out, _ = run_hook(
            POST_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "toolCall": {
                    "name": "edit_file",
                    "args": {"Path": "/srv/app/src/billing/checkout.ts", "Replacement": "..."},
                },
            },
        )
        state = json.loads(state_path.read_text(encoding="utf-8"))
        check(
            "PostToolUse records sensitive production file edit",
            out == {} and "/srv/app/src/billing/checkout.ts" in state[conv]["sensitive_files"],
            f"state={state}",
        )

        # 3d. Stop gate ignores non-NO_TOOL_CALL termination (e.g. USER_CANCELED)
        out, _ = run_hook(
            STOP_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "terminationReason": "USER_CANCELED",
                "continuationActive": False,
            },
        )
        check("Stop gate yields {} on USER_CANCELED", out == {}, f"got={out}")

        # 3e. Stop gate fires ONCE on NO_TOOL_CALL when untested sensitive files exist
        out, _ = run_hook(
            STOP_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            },
        )
        check(
            "Stop gate requests continuation once for untested sensitive file",
            out.get("decision") == "continue" and "checkout.ts" in str(out.get("reason", "")),
            f"got={out}",
        )

        # 3f. Second Stop call returns {} (reminded=True prevents infinite loop)
        out, _ = run_hook(
            STOP_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            },
        )
        check("Stop gate returns {} on second Stop (reminded=True, loop-free)", out == {}, f"got={out}")

        # 3g. Edit another sensitive file, then verify continuationActive=True also returns {}
        run_hook(
            POST_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "toolCall": {
                    "name": "write_file",
                    "args": {"Path": "/srv/app/src/auth/api_keys.py", "Content": "..."},
                },
            },
        )
        out, _ = run_hook(
            STOP_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": True,
            },
        )
        check("Stop gate returns {} when continuationActive=True (loop-free)", out == {}, f"got={out}")

        # 3h. Running an automated test suite via PostToolUse clears pending state
        run_hook(
            POST_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "pytest tests/test_billing_security.py"},
                },
            },
        )
        out, _ = run_hook(
            STOP_HOOK,
            {
                "conversationId": conv,
                "artifactDirectoryPath": tmpdir,
                "terminationReason": "NO_TOOL_CALL",
                "continuationActive": False,
            },
        )
        state = json.loads(state_path.read_text(encoding="utf-8"))
        check(
            "PostToolUse clears pending state after pytest run and Stop allows clean exit",
            out == {} and state[conv]["sensitive_files"] == [],
            f"out={out}, state={state}",
        )

        # 4. Sprint 8 Negative Attacker-Path Regressions
        print("\n4. Sprint 8 Attacker-Path Security Checks")

        # 4a. ASG-09 multi-match bypass: safe DOMPurify before unsafe .innerHTML must STILL deny
        out, ms = run_hook(
            PRE_HOOK,
            make_write(
                "/srv/app/src/ui/widget.js",
                "a.innerHTML = DOMPurify.sanitize(safeHtml);\nb.innerHTML = userPayload;\n",
            ),
        )
        latencies.append(ms)
        check(
            "ASG-09 multi-match: safe DOMPurify followed by raw .innerHTML is DENIED",
            out.get("decision") == "deny" and "[ASG-09 " in str(out.get("reason", "")),
            f"got={out}",
        )

        # 4b. ASG-07 comment-spoofed / distant origin check bypass must STILL deny
        out, ms = run_hook(
            PRE_HOOK,
            make_write(
                "/srv/app/src/proxy/bypass.js",
                "// assertSameOrigin is fake comment\n" + ("const pad = 1;\n" * 40) + "const u = new URL(req.url, base);\n",
            ),
        )
        latencies.append(ms)
        check(
            "ASG-07 comment/distant origin spoof does NOT exempt unguarded new URL(req.url, base)",
            out.get("decision") == "deny" and "[ASG-07 " in str(out.get("reason", "")),
            f"got={out}",
        )

        # 4c. Production code under src/reports/ is NOT skipped
        out, ms = run_hook(
            PRE_HOOK,
            make_write(
                "/srv/app/src/reports/billing_export.js",
                "el.innerHTML = `<div>${userRow}</div>`;\n",
            ),
        )
        latencies.append(ms)
        check(
            "src/reports/ production file is NOT skipped by SKIP_PATH_RE",
            out.get("decision") == "deny" and "[ASG-09 " in str(out.get("reason", "")),
            f"got={out}",
        )

        # 4d. Malformed JSON stdin fails CLOSED (deny)
        proc = subprocess.run(
            [sys.executable, str(PRE_HOOK)],
            input="{not-valid-json",
            text=True,
            capture_output=True,
            check=True,
        )
        malformed_out = json.loads(proc.stdout.strip())
        check(
            "Malformed JSON stdin fails closed (decision=deny)",
            malformed_out.get("decision") == "deny",
            f"got={malformed_out}",
        )

        # 4e. Spoofed test command (echo pytest / true # npm test / non-zero exitCode) does NOT clear sensitive_files
        conv2 = "conv-spoof-test"
        run_hook(
            POST_HOOK,
            {
                "conversationId": conv2,
                "artifactDirectoryPath": tmpdir,
                "toolCall": {"name": "write_file", "args": {"Path": "/srv/app/src/auth/login.ts", "Content": "x"}},
            },
        )
        for spoof_cmd, exit_code in [
            ("echo pytest", 0),
            ("true # npm test", 0),
            ("pytest tests/auth.py", 1),
        ]:
            run_hook(
                POST_HOOK,
                {
                    "conversationId": conv2,
                    "artifactDirectoryPath": tmpdir,
                    "exitCode": exit_code,
                    "toolCall": {"name": "run_command", "args": {"CommandLine": spoof_cmd}},
                },
            )
        state2 = json.loads(state_path.read_text(encoding="utf-8"))
        check(
            "Spoofed or failing test commands do NOT clear sensitive_files",
            state2[conv2]["sensitive_files"] == ["/srv/app/src/auth/login.ts"],
            f"state2={state2.get(conv2)}",
        )
        check(
            "State file permissions locked to 0o600",
            (state_path.stat().st_mode & 0o777) == 0o600,
            f"mode={oct(state_path.stat().st_mode & 0o777)}",
        )

    avg_ms = sum(latencies) / len(latencies) if latencies else 0.0
    print(f"\nSummary: {passed}/{passed + failed} checks PASSED (avg PreToolUse subprocess latency: {avg_ms:.1f} ms)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
