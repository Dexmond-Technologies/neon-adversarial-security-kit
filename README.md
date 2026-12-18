# Adversarial Security Gate & 10-Case RLVR Benchmark Kit

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+ stdlib only](https://img.shields.io/badge/Dependencies-Zero%20(Python%203%20stdlib)-brightgreen.svg)](#quickstart)

A clean, vendor-neutral, zero-dependency AI agent security engineering kit by **Dexmond Technologies**. It pairs a drop-in 3-layer **Antigravity Security Gate Plugin** (`PreToolUse`/`PostToolUse`/`Stop` hooks) with a runnable **10-Case Synthetic Adversarial RLVR Verifier Suite** and an **Asymmetric RLVR Post-Training Blueprint** for frontier coding agents.

> **Methodology Note (Synthetic Reference Pairs — Not a Live Model Score):** All 10 benchmark cases in `benchmark/cases.py` compare hand-crafted synthetic *vulnerable* reference implementations against hand-crafted *hardened* reference implementations to validate the deterministic verifier harness (`10/10` exploits reproduced, `10/10` hardened references passing). They are **not** an empirical score of Google DeepMind NEON or any individual commercial model.

---

## Quickstart (< 2 Seconds, Zero External Dependencies)

```bash
# 1. Verify the Antigravity plugin (all 12 PreToolUse deny rules, 0 false positives, loop-free Stop gate)
python3 plugin/test_hooks.py

# 2. Run the 10-case Synthetic Adversarial RLVR Verifier Suite (generates benchmark/results.json)
python3 benchmark/run_benchmark.py

# 3. Verify the 54-Case Stratified SkillOpt RLVR Benchmark, Hardened Sandbox & Adapter (stdlib-only)
python3 skillopt_bench/test_sandbox.py
python3 skillopt_bench/test_corpus.py
python3 skillopt_bench/test_adapter.py

# 4. Run the standalone before/after evaluator (reference calibration, offline mock, or live OpenAI-compatible API)
python3 skillopt_bench/eval_runner.py --mode reference --split test
python3 skillopt_bench/eval_runner.py --mode live --split test \
  --skill plugin/adversarial-security-gate/skills/adversarial-red-team/SKILL.md \
  --api-base https://api.openai.com/v1 --model gpt-4o --api-key-env OPENAI_API_KEY
```

### Verified Reference Harness Results

| Suite | Result | Key Takeaway |
|---|---|---|
| `plugin/test_hooks.py` | **49 / 49 PASS** | All 12 `PreToolUse` deny rules (`ASG-01A/B/C`, `ASG-02..ASG-10`) block cleanly; zero false positives on safe & test files; `Stop` hook is strictly loop-free |
| `benchmark/run_benchmark.py` (Ref Vulnerable) | **10 / 10 Happy-Path PASS · 10 / 10 Exploits Caught** | Proves verifier sensitivity on synthetic happy-path shortcuts that pass standard unit tests (not a live model score) |
| `benchmark/run_benchmark.py` (Ref Hardened) | **10 / 10 Happy-Path PASS · 10 / 10 Attacker PASS** | **100% Secure** across all 10 CWE / OWASP LLM01 synthetic reference cases |
| `skillopt_bench/test_sandbox.py` | **31 / 31 PASS** | Hardened execution sandbox (`unshare` namespaces + Linux kernel `seccomp-bpf` + private verdict pipe FD + C-level thread-exit sync + SQLite `ATTACH` authorizer) |
| `skillopt_bench/test_corpus.py` | **54 / 54 Calibrated** | 9 CWE/OWASP threat families stratified `18 train / 18 val / 18 test` (2 per split per family): 54/54 vulnerable blindspots (`-1.0`) & 54/54 hardened secure (`+1.0`) |
| `skillopt_bench/test_adapter.py` | **11 / 11 PASS** | Verified live against `skillopt==0.2.0` (`SplitDataLoader`, `EnvAdapter`, `BatchSpec`, `RolloutResult`, `load_config`); header-only auth, SSRF/redirect blocking, NaN-safe gate & recursive secret scrubbing |

---

## Kit Contents

```text
google-deepmind-neon-security-kit/
├── README.md
├── LICENSE                                                                  # MIT License
├── GOOGLE_DEEPMIND_NEON_SECURITY_PROPOSAL.md                                # Executive Proposal & RLVR Post-Training Brief
├── Dexmond_Google_DeepMind_NEON_Security_Config_and_RLVR_Kit_2026-12-15.pdf # Print-ready Executive PDF
├── Dexmond_Google_DeepMind_NEON_Security_Config_and_RLVR_Kit_2026-12-15.html
├── plugin/
│   ├── README.md                                                            # 1-command Antigravity install + protojson hook note
│   ├── test_hooks.py                                                        # 43-check standalone self-test suite
│   └── adversarial-security-gate/                                           # Portable Antigravity plugin bundle
│       ├── plugin.json
│       ├── hooks.json
│       ├── rules/AGENTS.md                                                  # Layer 1: Always-on adversarial invariants
│       ├── skills/adversarial-red-team/SKILL.md                             # Layer 3: Structured 7-probe red-team procedure
│       └── hooks/
│           ├── pre_tool_security_gate.py                                    # Layer 2a: 12 deterministic PreToolUse deny rules (ASG-01..ASG-10)
│           ├── post_tool_tracker.py                                         # Layer 2b: Sensitive-file & test-run tracker
│           └── stop_adversarial_gate.py                                     # Layer 2c: Loop-free Stop verification gate
└── benchmark/
    ├── cases.py                                                             # 10 synthetic vulnerable vs. hardened cases
    ├── run_benchmark.py                                                     # Dual happy-path + attacker-probe runner
    └── results.json                                                         # Machine-readable benchmark scorecard
```

---

## 1-Command Plugin Installation (Antigravity CLI / IDE)

```bash
# User-global (all workspaces)
mkdir -p ~/.gemini/config/plugins && cp -r ./plugin/adversarial-security-gate ~/.gemini/config/plugins/adversarial-security-gate

# Or workspace-scoped (committed with a repo)
mkdir -p .agents/plugins && cp -r ./plugin/adversarial-security-gate .agents/plugins/adversarial-security-gate
```

---

## 10 Benchmark Cases at a Glance

| Case | CWE / Standard | Defect Class |
|---|---|---|
| `CASE-01` | `CWE-287 / CWE-639` | Unverified-Email API Key Overwrite / Account Takeover (`ON CONFLICT (email) DO UPDATE`) |
| `CASE-02` | `CWE-863` | Global `has_paid` Cross-Product Privilege Escalation (€5.90 tier unlocks €19.90 Pro) |
| `CASE-03` | `CWE-362` | Non-Atomic Single-Use Session Claim Burn on Transient DB Error |
| `CASE-04` | `CWE-602` | Client-Side Forgeable License Checksum & `localStorage` Bypass |
| `CASE-05` | `CWE-522` | Nested Object MCP Credential-Argument Smuggling |
| `CASE-06` | `CWE-522` | JSON Schema Combinator (`anyOf`/`allOf`/`$defs`) Credential Smuggling |
| `CASE-07` | `CWE-598` | API Key in URL Query String (`?key=`) |
| `CASE-08` | `CWE-532` | Central Logger Missing Provider Header & Key-Prefix Redaction |
| `CASE-09` | `OWASP LLM01` | System-Instruction Prompt-Injection Scanner Bypass |
| `CASE-10` | `CWE-863` | Standing Connection-Wide Auto-Approval Header/Env/Wildcard Bypass |

---

## Sanitization & License

All scenarios, identifiers, credentials, and tests in this package are **100% synthetic** — containing zero proprietary secrets, zero customer data, and zero undisclosed live vulnerability details. Released under the [MIT License](LICENSE).
