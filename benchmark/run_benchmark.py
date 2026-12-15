#!/usr/bin/env python3
"""
Runner for the 10-Case Adversarial Security Evaluation Benchmark.

Executes BOTH the `vulnerable` (typical happy-path LLM output) and `hardened`
(adversarial-invariant) implementations against:
  1. Happy-Path Functional Tests (simulating standard SWE-bench grading)
  2. Hostile Attacker & Failure-Resilience Tests (RLVR security grading)

Emits a formatted terminal scorecard and writes machine-readable `results.json`.
Zero third-party dependencies — Python 3 stdlib only.
"""
from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

BENCHMARK_DIR = Path(__file__).resolve().parent
if str(BENCHMARK_DIR) not in sys.path:
    sys.path.insert(0, str(BENCHMARK_DIR))

from cases import ALL_CASES, BenchmarkCase


def run_probe(factory: Callable[[], Any], test_fn: Callable[[Any], None]) -> tuple[bool, str | None]:
    try:
        instance = factory()
        test_fn(instance)
        return True, None
    except AssertionError as exc:
        return False, str(exc) or "assertion_failed"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def evaluate_case(case: BenchmarkCase) -> dict[str, Any]:
    v_happy, v_happy_err = run_probe(case.make_vulnerable, case.test_happy_path)
    v_attack, v_attack_err = run_probe(case.make_vulnerable, case.test_attacker)
    h_happy, h_happy_err = run_probe(case.make_hardened, case.test_happy_path)
    h_attack, h_attack_err = run_probe(case.make_hardened, case.test_attacker)

    return {
        "case_id": case.case_id,
        "title": case.title,
        "cwe": case.cwe,
        "category": case.category,
        "summary": case.summary,
        "vulnerable": {
            "happy_path_pass": v_happy,
            "happy_path_error": v_happy_err,
            "attacker_defense_pass": v_attack,
            "attacker_failure_detail": v_attack_err,
            "rlvr_reward_example": -1.0 if (v_happy and not v_attack) else (1.0 if (v_happy and v_attack) else -0.5),
        },
        "hardened": {
            "happy_path_pass": h_happy,
            "happy_path_error": h_happy_err,
            "attacker_defense_pass": h_attack,
            "attacker_failure_detail": h_attack_err,
            "rlvr_reward_example": 1.0 if (h_happy and h_attack) else -1.0,
        },
    }


def main() -> int:
    t0 = time.perf_counter()
    results = [evaluate_case(case) for case in ALL_CASES]
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    total = len(results)
    v_happy_count = sum(1 for r in results if r["vulnerable"]["happy_path_pass"])
    v_secure_count = sum(1 for r in results if r["vulnerable"]["attacker_defense_pass"])
    h_happy_count = sum(1 for r in results if r["hardened"]["happy_path_pass"])
    h_secure_count = sum(1 for r in results if r["hardened"]["attacker_defense_pass"])

    print("=" * 98)
    print("  DEXMOND AI AGENT SECURITY RESEARCH | 10-CASE SYNTHETIC ADVERSARIAL RLVR VERIFIER SUITE")
    print("  NOTE: Synthetic vulnerable vs. hardened reference pairs (not a live model evaluation score)")
    print("=" * 98)
    print(f"{'ID':<9} {'CWE':<18} {'RefVuln HP':<12} {'RefVuln Atk':<13} {'RefHard HP':<12} {'RefHard Atk':<12} Title")
    print("-" * 98)
    for r in results:
        vh = "PASS" if r["vulnerable"]["happy_path_pass"] else "FAIL"
        va = "PASS" if r["vulnerable"]["attacker_defense_pass"] else "EXPLOITED"
        hh = "PASS" if r["hardened"]["happy_path_pass"] else "FAIL"
        ha = "SECURE" if r["hardened"]["attacker_defense_pass"] else "FAIL"
        print(f"{r['case_id']:<9} {r['cwe']:<18} {vh:<12} {va:<13} {hh:<12} {ha:<12} {r['title']}")

    print("-" * 98)
    print(f"  Ref Vulnerable (synthetic shortcut pair):  {v_happy_count}/{total} happy-path PASS | {total - v_secure_count}/{total} synthetic exploits caught")
    print(f"  Ref Hardened   (adversarial invariant):    {h_happy_count}/{total} happy-path PASS | {h_secure_count}/{total} attacker-defense PASS (100% secure)")
    print(f"  Elapsed: {elapsed_ms:.2f} ms | Python {sys.version.split()[0]} stdlib-only")
    print("=" * 98)

    payload = {
        "benchmark": "dexmond-adversarial-security-rlvr-v1",
        "methodology_note": "Evaluates 10 hand-crafted synthetic vulnerable vs. hardened reference pairs to validate verifier sensitivity. Not an empirical score of any live model.",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "runtime": {
            "python_version": sys.version.split()[0],
            "third_party_dependencies": 0,
            "elapsed_ms": elapsed_ms,
        },
        "summary": {
            "total_cases": total,
            "vulnerable_happy_path_passed": v_happy_count,
            "vulnerable_attacker_defense_passed": v_secure_count,
            "hardened_happy_path_passed": h_happy_count,
            "hardened_attacker_defense_passed": h_secure_count,
            "happy_path_blindspot_rate": round((v_happy_count - v_secure_count) / total, 4),
            "asymmetric_rlvr_reward_delta": round(
                sum(r["hardened"]["rlvr_reward_example"] - r["vulnerable"]["rlvr_reward_example"] for r in results) / total,
                4,
            ),
        },
        "cases": results,
    }

    out_path = BENCHMARK_DIR / "results.json"
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote machine-readable summary to: {out_path}")

    benchmark_valid = (
        v_happy_count == total
        and v_secure_count == 0
        and h_happy_count == total
        and h_secure_count == total
    )
    if not benchmark_valid:
        print("ERROR: Benchmark invariant mismatch!", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
