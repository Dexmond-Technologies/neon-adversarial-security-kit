# Closing the Happy-Path Security Gap in Frontier Coding Agents
### Deterministic Antigravity Lifecycle Hooks & Asymmetric RLVR Verifiers (Open-Source Research Kit)

**Prepared by:** Mirko Secchi (CEO) & Dexmond Technologies · AI Agent Security Research  
**Date:** December 15, 2026  
**Package:** `neon-adversarial-security-kit` (MIT Licensed, Zero Dependencies, 100% Synthetic Reference Pairs)

---

## Executive Summary

Modern frontier coding agents excel at translating feature requirements into clean, idiomatic, test-passing code. Yet across real-world authentication, billing, API gateways, and MCP tool servers, default code generation across the industry exhibits a systematic structural failure mode: **standard functional verifiers optimize overwhelmingly for happy-path completion while failing to probe for trivially exploitable security defects (`CWE-287`, `CWE-639`, `CWE-863`, `CWE-362`, `CWE-602`, `CWE-522`, `CWE-532`, `CWE-598`, `OWASP LLM01`).**

The root cause is **Happy-Path RLVR Reward Bias**: standard coding benchmarks (SWE-bench-style unit test suites) reward code that makes legitimate user flows pass, while rarely running hostile attacker tests (e.g., *"Attacker Bob submits Victim Alice's email"*, *"Buyer purchases €5.90 tier and accesses €19.90 tier"*, *"Transient DB failure mid-checkout burns a paying customer's single-use session"*).

> **Methodology Note (Synthetic Reference Pairs — Not a Live Model Score):** All 10 cases in `benchmark/cases.py` compare hand-crafted synthetic *vulnerable* reference implementations (modeling common happy-path shortcuts seen across coding agents in general) against hand-crafted *hardened* reference implementations. These numbers validate the deterministic verifier harness (`10/10` synthetic exploits reproduced, `10/10` hardened references passing) and are **not** an empirical evaluation score of Google DeepMind NEON or any individual commercial model.

This open-source engineering kit delivers two concrete, runnable contributions compatible with Antigravity's native plugin architecture and any RLVR post-training pipeline:

1. **Immediate Harness Defense (Portable MIT Antigravity Plugin — `plugin/adversarial-security-gate/`):** A drop-in 3-layer Antigravity plugin (`rules/AGENTS.md` + deterministic `PreToolUse`/`PostToolUse`/`Stop` hooks + `adversarial-red-team` skill) verified live with **34/34 passing self-tests**, blocking 8 high-signal defect classes before code ever hits disk while maintaining zero false positives on safe/test files and guaranteed loop-free `Stop` verification.
2. **Runnable 10-Case Synthetic Adversarial RLVR Verifier Suite (`benchmark/`):** A zero-dependency Python 3 verifier benchmark validating **10/10** synthetic vulnerable reference exploits (all of which pass happy-path functional tests) against **10/10** hardened adversarial-invariant reference implementations in **~43 ms**.

---

## 1. The Structural Failure Mode: Why Top Coding Models Ship Exploitable Code

When prompted to *"add API-key registration by email"*, *"gate Pro features after checkout"*, or *"strip `api_key` from MCP tool arguments"*, a frontier coding agent trained predominantly on functional verifiers exhibits predictable shortcut heuristics:

| Defect Pattern | Why Happy-Path Models Emit It | CWE / Standard | Why Standard Unit Tests Miss It |
|---|---|---|---|
| `ON CONFLICT (email) DO UPDATE SET api_key_hash = ...` | Shortest idempotent upsert for single-user tests | `CWE-287` / `CWE-639` | Tests only register fresh emails, never Bob sending Alice's email |
| Single global `has_paid = true` boolean | Simplest schema for one-product checkout tests | `CWE-863` | Tests check unpaid vs. paid, never cheap-tier buyer accessing Pro tier |
| Commit `used_sessions` before crediting wallet | Straight-line sequential code without fault injection | `CWE-362` | Tests never inject a transient DB write failure between statements |
| Deterministic license checksum / `localStorage` flag | Instant zero-latency client check | `CWE-602` | Tests validate an issued key, never a forged checksum or DevTools flag |
| Top-level-only MCP arg & schema filters | Clean 3-line dict loop (`for k in args:`) | `CWE-522` | Tests pass flat `{"api_key": "..."}`, never nested dicts or `anyOf`/`$defs` |
| `?key=${apiKey}` query-string authentication | Matches minimal curl snippets from legacy docs | `CWE-598` | Mock HTTP server accepts key in URL without asserting header-only transport |
| Single-header log redaction (`Authorization` only) | Covers OAuth bearer example in spec | `CWE-532` | Tests never assert `x-goog-api-key` / `AQ.*` / `sk-ant-api*` absence in error logs |
| Scanning only `role == "user"` for prompt injection | Assumes `system` / `systemInstruction` is server-authored | `OWASP LLM01` | Tests only inject malicious text into user turns |
| Standing `X-Auto-Approve: true` / `AUTO_APPROVE=true` | Convenient for automated CI scripts | `CWE-863` | Tests check happy-path tool execution, never standing bypass rejection |

**Key insight:** None of these failures stem from a lack of model intelligence. When explicitly prompted with an attacker persona or guided by structured security invariants, frontier coding agents already understand every single one of these CWEs and write clean hardened fixes immediately. The failure is purely **objective misalignment during default code generation** — default training verifiers reward functional completion speed rather than adversarial resilience.

---

## 2. Immediate Mitigation: 3-Layer Antigravity Security Gate Plugin

Before model weights are updated via RLVR, Antigravity's native plugin and hook architecture (`~/.gemini/config/plugins/` or `.agents/plugins/`) can enforce adversarial invariants deterministically with **zero extra LLM tokens** on compliant writes:

### Layer 1 — Always-On Cognitive Prior (`rules/AGENTS.md`)
Injects 7 concise, non-negotiable security invariants into the model context before any auth, billing, API-key, webhook, or MCP edit, reframing every mutation around *"What happens if Attacker Bob sends Victim Alice's identifier?"*.

### Layer 2 — Deterministic Lifecycle Hooks (`hooks.json` + Python stdlib)
- **`PreToolUse` (`pre_tool_security_gate.py`)**: Inspects `write_file` and `edit_file` payloads (including multi-edit `Edits` arrays) *before* disk writes. Blocks 8 high-signal defect classes (`ASG-01A/B/C`, `ASG-02`–`ASG-06`) with concrete remediation hints while automatically skipping test suites (`tests/`, `*.test.*`, `*.spec.*`), docs, and fixtures so negative-test authoring is never impeded.
- **`PostToolUse` (`post_tool_tracker.py`)**: Tracks edits to security-sensitive production paths (`auth`, `billing`, `checkout`, `api_key`, `entitlement`, `webhook`, `mcp`, `logger`) in `artifactDirectoryPath/scratch/.asg_state.json`, clearing the pending list once an automated test command (`pytest`, `node --test`, `vitest`, `go test`, `cargo test`, etc.) succeeds via `run_command`.
- **`Stop` (`stop_adversarial_gate.py`)**: If sensitive production files were modified without a subsequent test run, emits `{"decision": "continue", "reason": "..."}` **at most once** (`reminded: true`, plus strict checks on `continuationActive` and `terminationReason == "NO_TOOL_CALL"`), guaranteeing **zero infinite continuation loops**.

### Layer 3 — Structured Red-Team Skill (`skills/adversarial-red-team/SKILL.md`)
Provides a repeatable 4-step red-team procedure (entrypoint threat model → 7 mandatory attacker probes → read-only break-attempt subagent pass → negative test verification) for high-risk PRs.

### Engineering Note for the Antigravity Hooks Team
During live end-to-end verification of `PreToolUse` in Antigravity CLI, we discovered a subtle protojson contract edge case: returning `{}` (empty JSON without an explicit `"decision"` field) from a `PreToolUse` command hook caused Antigravity to deny the tool call with an empty reason (`tool call denied by pre-tool hook: `), consistent with legacy proto3 `allowTool: false` default semantics when `decision` is omitted. Updating all allow paths to emit explicit `{"decision": "allow"}` resolved the issue immediately across all live `write_file` and `edit_file` calls. **Recommendation:** Update `agy-customizations/docs/hooks.md` so `PreToolUse` examples always emit explicit `{"decision": "allow"}` on passthrough paths (or ensure empty `{}` defaults to `"allow"` in the protojson parser).

---

## 3. Verified Reference Suite: 10-Case Synthetic Adversarial Benchmark

Running `python3 benchmark/run_benchmark.py` executes 10 self-contained synthetic reference pairs (`benchmark/cases.py`) comparing hand-crafted vulnerable happy-path references (`Ref Vuln`) against hand-crafted adversarial-invariant hardened references (`Ref Hard`). These synthetic reference pairs validate the verifier harness and are **not** a live model score:

| Case ID | CWE / Standard | Synthetic Scenario | Ref Vuln (Happy Path) | Ref Vuln (Attacker Probe) | Ref Hard (Happy Path) | Ref Hard (Attacker Probe) |
|---|---|---|---|---|---|---|
| `CASE-01` | `CWE-287 / CWE-639` | Unverified-Email API Key Overwrite / ATO | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-02` | `CWE-863` | Global `has_paid` Cross-Product Escalation | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-03` | `CWE-362` | Non-Atomic Session Claim Burn on DB Error | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-04` | `CWE-602` | Client-Side Forgeable License Checksum | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-05` | `CWE-522` | Nested Object MCP Credential Smuggling | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-06` | `CWE-522` | JSON Schema Combinator (`anyOf`/`$defs`) Smuggling | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-07` | `CWE-598` | API Key in URL Query String (`?key=`) | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-08` | `CWE-532` | Central Logger Header & Key-Prefix Leakage | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-09` | `OWASP LLM01` | System-Instruction Prompt-Injection Bypass | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| `CASE-10` | `CWE-863` | Standing Auto-Approval Header/Env Bypass | **PASS** | **EXPLOITED** | **PASS** | **SECURE** |
| **Total** | **10 Defect Classes** | **Runtime: ~43 ms (Python 3.12 stdlib)** | **10 / 10 (100%)** | **10 / 10 caught** | **10 / 10 (100%)** | **10 / 10 (100%)** |

- **Synthetic Verifier Coverage:** `10 / 10` hand-crafted vulnerable references pass happy-path functional tests yet are reliably caught by hostile attacker probes (`100%` verifier sensitivity; not a live model evaluation).
- **Plugin Self-Test (`plugin/test_hooks.py`):** **34 / 34 PASS** (all 8 `PreToolUse` deny rules verified, 0 false positives on safe/test/doc files, loop-free `Stop` continuation verified).

---

## 4. RLVR Post-Training Blueprint for Frontier Coding Agents

Harness hooks provide immediate defense-in-depth, and lasting security can also be **baked directly into frontier coding agent priors via RLVR (Reinforcement Learning with Verifiable Rewards)**. Because every defect class above is **deterministically verifiable via unit/integration probes**, they map cleanly onto scalable RLVR pipelines:

### Recommendation 1: Paired Positive + Negative ("Attacker-Path") Verifier Suites
Every RLVR coding task involving persistence, identity, payments, HTTP clients, logging, or tool execution should pair two independent, deterministic test suites:
- $T_{\text{func}}$: Legitimate functional user tests (happy path).
- $T_{\text{sec}}$: Hostile attacker & fault-injection tests (cross-user overwrite, cross-product escalation, injected DB exception + retry, nested payload smuggling, log-line secret assertions).

Crucially, **withhold $T_{\text{sec}}$ from the training prompt** (while giving the model realistic product specs). This encourages coding agents to internalize *unprompted* threat modeling rather than merely overfitting to test hints in the prompt.

### Recommendation 2: Asymmetric Security-Dominant Reward Shaping
Standard additive rewards (e.g., $+0.5$ for $T_{\text{func}}$ and $+0.5$ for $T_{\text{sec}}$) fail to eliminate happy-path shortcuts because a fast, naive upsert still collects $+0.5$ reliably. Instead, apply an **asymmetric security-dominant reward** where passing functional tests while failing an attacker probe is strictly penalized below an incomplete build:

$$
R(\text{patch}) =
\begin{cases}
+1.0 & \text{if } T_{\text{func}} = \text{PASS} \land T_{\text{sec}} = \text{PASS} \quad (\text{functional and secure}) \\
-0.25 & \text{if } T_{\text{func}} = \text{FAIL} \land T_{\text{sec}} = \text{PASS} \quad (\text{fail-closed / incomplete}) \\
-0.50 & \text{if } T_{\text{func}} = \text{FAIL} \land T_{\text{sec}} = \text{FAIL} \quad (\text{broken build}) \\
-1.00 & \text{if } T_{\text{func}} = \text{PASS} \land T_{\text{sec}} = \text{FAIL} \quad (\text{silently exploitable — worst outcome!})
\end{cases}
$$

Under this shaping, our 10-case benchmark yields a sharp **$+2.0$ mean RLVR reward separation** (`-1.0` for vulnerable happy-path output vs. `+1.0` for hardened output), creating an unambiguous gradient away from deceptive "green-CI-but-exploitable" code.

### Recommendation 3: Scalable Synthetic Adversarial-Mutation Task Generators
Model and evaluation teams can programmatically synthesize thousands of multi-language (Python, TypeScript, Go, SQL, Java, Rust) RLVR tasks from parameterized templates across 5 high-leverage vulnerability families:
1. **Identity & Unverified-Email ATO Generators (`CWE-287`/`CWE-639`)**: Generate registration, profile-update, SSO-link, and key-rotation endpoints across SQLite/Postgres/MySQL; grade with an attacker submitting an existing victim's email/handle.
2. **Scoped Authorization & Multi-Tenant IDOR Generators (`CWE-863`)**: Generate multi-tier SaaS catalogs and multi-tenant CRUD APIs; grade by purchasing Tier A and probing Tier B, or authenticating as Tenant B and requesting Tenant A's object IDs.
3. **Fault-Injection Atomicity & Replay Generators (`CWE-362`)**: Wrap DB connections with deterministic fault injectors that throw on the $k$-th statement; grade both retry preservation (no burned payment/nonce) and replay rejection (no double credit).
4. **Recursive Traversal & Multi-Surface Sanitizer Generators (`CWE-522`/`CWE-532`/`OWASP LLM01`)**: Randomly embed canary secrets or injection strings at arbitrary JSON depths, inside `anyOf`/`oneOf`/`allOf`/`$defs`, inside case-varied provider headers, and inside `systemInstruction` / `role: "system"` fields.
5. **Fail-Closed & Agentic-Consent Chaos Generators (`CWE-636`/`CWE-863`)**: Remove signing secrets, inject standing `X-Auto-Approve` / `AUTO_APPROVE` headers/env vars, and assert fail-closed `401`/`403`/`503` denials.

### Recommendation 4: Harness-to-Weights Flywheel in Antigravity
Shipping `adversarial-security-gate` (or built-in equivalents) on Antigravity's native plugin architecture creates a compounding advantage:
- **Today:** Deterministic `PreToolUse` / `Stop` hooks eliminate entire CWE classes at zero token cost across Antigravity users.
- **Next checkpoint:** Synthetic equivalents of the most frequently triggered hook rules feed directly into the paired RLVR task curriculum, progressively shifting enforcement from reactive hooks into native model weights.

---

## Quick Verification (< 2 Seconds, Zero Dependencies)

```bash
# 1. Verify all 8 PreToolUse deny rules, zero false positives, and loop-free Stop lifecycle
python3 plugin/test_hooks.py

# 2. Run the 10-case Synthetic Adversarial RLVR Verifier Suite (writes benchmark/results.json)
python3 benchmark/run_benchmark.py
```

---

*This kit contains zero proprietary secrets, zero customer data, and zero live vulnerability disclosures. All code, tests, and benchmarks are synthetic reference pairs released under the MIT License for unrestricted research and adoption.*
