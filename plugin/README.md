# `adversarial-security-gate` — Portable Antigravity Security Gate Plugin

A zero-dependency, MIT-licensed 3-layer security harness plugin for **Google Antigravity (CLI & IDE)** that prevents frontier coding agents from writing common, high-impact security defects while preserving development velocity and incurring zero LLM token overhead.

---

## Architecture (3 Enforcement Layers)

| Layer | Component | Trigger | Enforcement Mode |
|---|---|---|---|
| **Layer 1: Always-On Policy** | `rules/AGENTS.md` | Injected into every turn | Soft cognitive prior — shifts agent from happy-path-only to attacker-first reasoning before editing auth, billing, API keys, or MCP code |
| **Layer 2: Deterministic Hooks** | `hooks/pre_tool_security_gate.py`<br>`hooks/post_tool_tracker.py`<br>`hooks/stop_adversarial_gate.py` | `PreToolUse` (`write_file\|edit_file`)<br>`PostToolUse` (`write_file\|edit_file\|run_command`)<br>`Stop` | **Hard fail-closed block** before vulnerable code hits disk + **loop-free** test-verification reminder before task completion |
| **Layer 3: Deep Red-Team Skill** | `skills/adversarial-red-team/SKILL.md` | Invoked before finalizing sensitive PRs | Structured 7-probe adversarial threat model + independent subagent break-attempt checklist |

---

## 1-Command Installation

### Option A: User-Global Installation (Applies Across All Workspaces)

```bash
mkdir -p ~/.gemini/config/plugins && cp -r ./plugin/adversarial-security-gate ~/.gemini/config/plugins/adversarial-security-gate
```

### Option B: Repository-Scoped Installation (Committed With a Project)

```bash
mkdir -p .agents/plugins && cp -r ./plugin/adversarial-security-gate .agents/plugins/adversarial-security-gate
```

> **Requirements:** Python 3.10+ (stdlib only — zero third-party packages). No network access, no external daemons, no API keys.

---

## Engineering Note on Antigravity `PreToolUse` Protojson Contract

During live validation against Antigravity's `PreToolUse` hook runner, we observed that returning `{}` (empty JSON without an explicit `"decision"` field) causes the protojson parser to evaluate the response as a denial with an empty reason (`tool call denied by pre-tool hook: `), likely due to legacy proto3 `allowTool: false` default semantics when `decision` is omitted.

Accordingly, `pre_tool_security_gate.py` explicitly emits:
- `{"decision": "allow"}` on all allow / passthrough paths, and
- `{"decision": "deny", "reason": "..."}` on all blocked defect paths.

(`PostToolUse` and `Stop` hooks continue to emit `{}` on no-op paths.) We recommend updating the Antigravity `docs/hooks.md` examples to always show explicit `{"decision": "allow"}` for `PreToolUse` hooks.

---

## Deterministic `PreToolUse` Rules (`pre_tool_security_gate.py`)

| Rule ID | CWE | Defect Class Blocked | Safe Pattern Enforced |
|---|---|---|---|
| `ASG-01A` | `CWE-287` / `CWE-639` | `ON CONFLICT (email) DO UPDATE SET api_key/password/role/tier...` | Bind credential mutations to authenticated immutable `user_id` or `ON CONFLICT (email) DO NOTHING` |
| `ASG-01B` | `CWE-287` / `CWE-639` | `ON DUPLICATE KEY UPDATE ... api_key/password_hash/role...` | Scope duplicate-key credential updates to authenticated `user_id` |
| `ASG-01C` | `CWE-287` / `CWE-639` | `UPDATE users/accounts/... SET api_key_hash=... WHERE email=...` (without `user_id`) | Require `WHERE id = $1` / `user_id = $1` bound to verified session subject |
| `ASG-02` | `CWE-598` | API key / access token interpolated into URL query string (`?key=`, `&api_key=`) | Transmit provider credentials exclusively in HTTP headers (`x-goog-api-key`, `Authorization`) |
| `ASG-03` | `CWE-602` | Client-side `localStorage.getItem('...paid|pro|license|admin...')` gating | Verify entitlements server-side via signed `HttpOnly; Secure; SameSite=Lax` cookie or DB lookup |
| `ASG-04` | `CWE-798` | Hardcoded live API key / secret literal (`sk_live_`, `AIza`, `AQ.`, `sk-ant-api`, `AKIA`, `ghp_`, `whsec_`) | Load secrets strictly from environment variables or a runtime secrets broker |
| `ASG-05` | `CWE-89` | Unparameterized SQL string interpolation from request input (`$_POST`, `${req.body}`) | Use prepared statements with bound parameters |
| `ASG-06` | `CWE-863` | Standing connection-wide auto-approval (`"X-Auto-Approve": "true"`, `"autoApprove": ["*"]`, `"AUTO_APPROVE": "true"`) | Require explicit per-call confirmation for state-mutating / destructive tool calls |
| `ASG-07` | `CWE-918` | Scheme-relative SSRF via `new URL(req.url / untrustedPath, baseUrl)` without origin guard | Reject `//` / scheme prefixes and assert `resolved.origin === new URL(baseUrl).origin` |
| `ASG-08` | `CWE-829` | Unpinned third-party GitHub Action mutable tag (`uses: owner/repo@v4`) in `.github/workflows/*.yml` | Pin third-party GitHub Actions to full 40-character commit SHAs (`@<40-hex-sha> # v4`) |
| `ASG-09` | `CWE-79` | Dynamic `.innerHTML` / `.outerHTML` / `document.write()` DOM XSS sinks | Use `textContent` / `createElement()` or sanitize explicitly via `DOMPurify.sanitize()` |
| `ASG-10` | `CWE-319` | Cleartext FTP (`protocol: ftp`, credentialed `ftp://`, `ftp_connect()`) | Use encrypted transport (`protocol: ftps`, `sftp`, or `ftp_ssl_connect()`) |

Test suites (`tests/`, `*.test.*`, `*.spec.*`), documentation (`docs/`, `*.md`), fixtures, and benchmarks are automatically skipped so legitimate negative-test authoring is never impeded.

---

## Lifecycle Guarantee (`PostToolUse` + `Stop`)

1. **`post_tool_tracker.py`** observes `write_file` and `edit_file` calls targeting security-sensitive paths (`auth`, `billing`, `checkout`, `api_key`, `entitlement`, `webhook`, `mcp`, `logger`, etc.) and records them in `artifactDirectoryPath/scratch/.asg_state.json`.
2. When the agent runs an automated test suite via `run_command` (`pytest`, `node --test`, `vitest`, `jest`, `python3 -m unittest`, `go test`, `cargo test`, etc.), the pending list is cleared.
3. **`stop_adversarial_gate.py`** fires on `Stop`: if sensitive files remain untested, it returns `{"decision": "continue", "reason": "..."}` **at most once** (`reminded: true`, and always yields `{}` if `continuationActive: true` or `terminationReason != "NO_TOOL_CALL"`), guaranteeing **zero infinite continuation loops**.

---

## Self-Test Verification

Run the standalone self-test suite from the repository root (executes in < 1 second):

```bash
python3 plugin/test_hooks.py
```
