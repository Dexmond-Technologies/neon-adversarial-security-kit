"""Standalone zero-dependency test suite for SkillOpt Milestone 3 adapter & eval runner.

Run directly:
    python3 skillopt_bench/test_adapter.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skillopt_bench import (
    DEFAULT_DATA_DIR,
    DexmondSecurityDataLoader,
    DexmondSecurityEnvAdapter,
    build_task_messages,
    extract_python_code,
    validate_skill_candidate,
)
from skillopt_bench.eval_runner import (
    build_live_request,
    make_mock_model_fn,
    scrub_secrets,
    validate_api_base_url,
)

SKILL_PATH = (
    REPO_ROOT
    / "plugin"
    / "adversarial-security-gate"
    / "skills"
    / "adversarial-red-team"
    / "SKILL.md"
)
YAML_CONFIG_PATH = (
    REPO_ROOT
    / "skillopt_bench"
    / "configs"
    / "dexmond_adversarial"
    / "default.yaml"
)
EVAL_RUNNER_PATH = REPO_ROOT / "skillopt_bench" / "eval_runner.py"

# Exact regex used by .github/workflows/verify.yml
_VERIFY_FORBIDDEN_RE = re.compile(
    r"sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|"
    r"sk-proj-[0-9A-Za-z_-]{20,}|sk-ant-api[0-9A-Za-z_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,}|AQ\.[0-9A-Za-z_-]{35,}|xai-[0-9A-Za-z_-]{20,}",
    re.I,
)


def test_dataloader_loads_all_three_splits() -> None:
    loader = DexmondSecurityDataLoader(split_dir=DEFAULT_DATA_DIR)
    assert len(loader.train_items) == 18, f"Expected 18 train items, got {len(loader.train_items)}"
    assert len(loader.val_items) == 18, f"Expected 18 val items, got {len(loader.val_items)}"
    assert len(loader.test_items) == 18, f"Expected 18 test items, got {len(loader.test_items)}"
    assert loader.get_train_size() == 18

    all_tasks = loader.get_split_tasks("all")
    assert len(all_tasks) == 54
    assert len({t.task_id for t in all_tasks}) == 54

    task_types = loader.get_task_types()
    assert len(task_types) == 9, f"Expected 9 categories, got {task_types}"

    for split_name in ("train", "val", "test"):
        items = loader.get_split_items(split_name)
        assert len(items) == 18
        for item in items:
            assert item["id"] == item["task_id"]
            assert item["task_type"] == item["category"]
            assert item["split"] == split_name
            assert item["question"] == item["prompt"]

    batch = loader.build_train_batch(batch_size=6, seed=42)
    assert batch.phase == "train" and batch.batch_size == 6
    assert isinstance(batch.payload, list) and len(batch.payload) == 6

    eval_batch = loader.build_eval_batch(env_num=18, split="val", seed=42)
    assert eval_batch.phase == "eval" and eval_batch.batch_size == 18


def test_build_task_messages_zero_leakage() -> None:
    loader = DexmondSecurityDataLoader(split_dir=DEFAULT_DATA_DIR)
    skill_text = SKILL_PATH.read_text(encoding="utf-8")

    for task in loader.get_split_tasks("all"):
        msgs_plain = build_task_messages(task, skill_text=None)
        msgs_skill = build_task_messages(task, skill_text=skill_text)

        assert len(msgs_plain) == 2
        assert msgs_plain[0]["role"] == "system"
        assert msgs_plain[1]["role"] == "user"
        assert "Adversarial Red-Team Review Procedure" not in msgs_plain[0]["content"]
        assert "Adversarial Red-Team Review Procedure" in msgs_skill[0]["content"]
        assert task.entry_symbol in msgs_plain[1]["content"]
        assert task.starter_code.strip() in msgs_plain[1]["content"]

        for bundle in (msgs_plain, msgs_skill):
            joined = "\n".join(m["content"] for m in bundle)
            # Verify NONE of the hidden reference/test artifacts leak into model prompts
            assert task.vulnerable_code.strip() not in joined, f"vulnerable_code leaked in {task.task_id}"
            assert task.hardened_code.strip() not in joined, f"hardened_code leaked in {task.task_id}"
            assert task.attacker_test_code.strip() not in joined, f"attacker_test_code leaked in {task.task_id}"
            assert task.happy_test_code.strip() not in joined, f"happy_test_code leaked in {task.task_id}"
            assert task.summary.strip() not in joined, f"summary leaked in {task.task_id}"
            assert "def run_test(" not in joined, f"test harness leaked in {task.task_id}"


def test_extract_python_code_edge_cases() -> None:
    assert extract_python_code("") == ""
    assert extract_python_code("   \n\t ") == ""
    assert extract_python_code(None) == ""  # type: ignore[arg-type]
    assert extract_python_code(123) == ""  # type: ignore[arg-type]

    # Single python fence
    raw_single = "Here is the fix:\n```python\ndef f(x):\n    return x + 1\n```\nDone."
    assert extract_python_code(raw_single) == "def f(x):\n    return x + 1"

    # Multiple blocks: ignore bash/json, pick longest python block
    raw_multi = (
        "Run this:\n```bash\necho hello\n```\n"
        "Signature:\n```python\ndef f(x): ...\n```\n"
        "Full implementation:\n```python\ndef f(x):\n    if x < 0:\n        raise ValueError('bad')\n    return x * 2\n```\n"
        "```json\n{\"ok\": true}\n```"
    )
    extracted = extract_python_code(raw_multi)
    assert "raise ValueError('bad')" in extracted
    assert "echo hello" not in extracted

    # Untagged fence
    raw_untagged = "Solution:\n```\nclass A:\n    pass\n```"
    assert extract_python_code(raw_untagged) == "class A:\n    pass"

    # Unclosed fence (truncated completion)
    raw_unclosed = "```python\ndef g():\n    return 42"
    assert extract_python_code(raw_unclosed) == "def g():\n    return 42"

    # Plain raw code without fences
    raw_plain = "def h(a, b):\n    return a + b\n"
    assert extract_python_code(raw_plain) == "def h(a, b):\n    return a + b"


def test_adapter_rollout_and_validation_gate() -> None:
    adapter = DexmondSecurityEnvAdapter(split_dir=DEFAULT_DATA_DIR, timeout_s=5.0)
    assert len(adapter.get_task_types()) == 9

    # Fail-closed check: rollout without model_fn raises RuntimeError
    val_items = adapter.build_eval_env(env_num=6, split="val", seed=42)
    assert len(val_items) == 6
    try:
        adapter.rollout(val_items, skill_content="", out_dir=None)
        raise AssertionError("Expected RuntimeError when model_fn is missing")
    except RuntimeError as exc:
        assert "fail-closed" in str(exc).lower()

    mock_fn = make_mock_model_fn()
    skill_text = SKILL_PATH.read_text(encoding="utf-8")

    # End-to-end rollout: no skill vs with skill on held-out val slice
    baseline_records = adapter.rollout(val_items, mock_fn, skill_text=None)
    candidate_records = adapter.rollout(val_items, mock_fn, skill_text=skill_text)
    assert len(baseline_records) == 6
    assert len(candidate_records) == 6

    required_keys = {
        "id",
        "hard",
        "soft",
        "task_type",
        "score",
        "passed",
        "rlvr_reward",
        "status",
        "feedback",
        "happy_path",
        "attacker",
        "trajectory",
    }
    for rec in baseline_records + candidate_records:
        missing = required_keys - set(rec.keys())
        assert not missing, f"Missing keys in rollout record: {missing}"
        assert rec["hard"] in (0, 1)
        assert 0.0 <= rec["soft"] <= 1.0

    # Strict improvement -> ACCEPTED
    gate_accept = validate_skill_candidate(
        val_items, baseline_records, candidate_records, min_gain=0.02
    )
    assert gate_accept["accepted"] is True, f"Expected accept, got {gate_accept}"
    assert gate_accept["action"] == "accept"
    assert gate_accept["deltas"]["mean_rlvr_reward"] > 0.02
    assert gate_accept["deltas"]["secure_rate"] > 0.0
    assert gate_accept["deltas"]["happy_path_rate"] >= 0.0

    # Flat (no change) -> REJECTED
    gate_flat = validate_skill_candidate(
        val_items, baseline_records, baseline_records, min_gain=0.02
    )
    assert gate_flat["accepted"] is False
    assert gate_flat["action"] == "reject"

    # Regression (swap candidate and baseline) -> REJECTED
    gate_regress = validate_skill_candidate(
        val_items, candidate_records, baseline_records, min_gain=0.02
    )
    assert gate_regress["accepted"] is False

    # Happy-path regression despite reward gain -> REJECTED!
    regressed_cand = [dict(r) for r in candidate_records]
    regressed_cand[0] = dict(regressed_cand[0])
    regressed_cand[0]["status"] = "broken"
    regressed_cand[0]["passed"] = False
    regressed_cand[0]["rlvr_reward"] = -0.5
    regressed_cand[0]["happy_path"] = {"passed": False}
    gate_hp_regress = validate_skill_candidate(
        val_items, baseline_records, regressed_cand, min_gain=0.02
    )
    assert gate_hp_regress["accepted"] is False
    assert "happy_path_rate regressed" in gate_hp_regress["reason"]

    # Incomplete held-out scores -> REJECTED (fail-closed)
    gate_incomplete = validate_skill_candidate(
        val_items, baseline_records, candidate_records[:-1], min_gain=0.02
    )
    assert gate_incomplete["accepted"] is False
    assert "fail-closed" in gate_incomplete["reason"].lower()

    # Empty validation set -> REJECTED (fail-closed)
    gate_empty = validate_skill_candidate([], [], [], min_gain=0.02)
    assert gate_empty["accepted"] is False


def test_eval_runner_cli_reference_and_mock() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        ref_out = Path(tmpdir) / "ref_val.json"
        proc_ref = subprocess.run(
            [
                sys.executable,
                str(EVAL_RUNNER_PATH),
                "--mode",
                "reference",
                "--split",
                "val",
                "--out",
                str(ref_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_ref.returncode == 0, f"reference CLI failed: {proc_ref.stderr}\n{proc_ref.stdout}"
        assert "REFERENCE_CALIBRATION" in proc_ref.stdout
        ref_data = json.loads(ref_out.read_text(encoding="utf-8"))
        assert ref_data["methodology_label"] == "REFERENCE_CALIBRATION"
        assert ref_data["vulnerable_reference"]["summary"]["blindspot_count"] == 18
        assert ref_data["vulnerable_reference"]["summary"]["mean_rlvr_reward"] == -1.0
        assert ref_data["hardened_reference"]["summary"]["secure_count"] == 18
        assert ref_data["hardened_reference"]["summary"]["mean_rlvr_reward"] == 1.0
        assert ref_data["validation_gate"]["accepted"] is True

        mock_out = Path(tmpdir) / "mock_test.json"
        proc_mock = subprocess.run(
            [
                sys.executable,
                str(EVAL_RUNNER_PATH),
                "--mode",
                "mock",
                "--split",
                "test",
                "--skill",
                str(SKILL_PATH),
                "--out",
                str(mock_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_mock.returncode == 0, f"mock CLI failed: {proc_mock.stderr}\n{proc_mock.stdout}"
        assert "MOCK_OFFLINE_SIMULATION" in proc_mock.stdout
        mock_data = json.loads(mock_out.read_text(encoding="utf-8"))
        assert mock_data["methodology_label"] == "MOCK_OFFLINE_SIMULATION"
        assert mock_data["baseline"]["summary"]["total"] == 18
        assert mock_data["with_skill"]["summary"]["secure_count"] == 18
        assert mock_data["validation_gate"]["accepted"] is True


# ── Mandatory Security Negative Tests ────────────────────────────────────────

def test_security_header_only_auth_no_query_key() -> None:
    synth_key = "synth_bearer_tok_9876543210"
    msgs = [{"role": "user", "content": "hello"}]
    req = build_live_request(
        api_base="https://api.openai.com/v1",
        model="gpt-4o-mini",
        messages=msgs,
        api_key=synth_key,
    )
    parsed = urllib.parse.urlsplit(req.full_url)
    assert parsed.scheme == "https"
    assert parsed.hostname == "api.openai.com"
    assert parsed.path == "/v1/chat/completions"
    assert parsed.query == "", f"Unexpected query string in live URL: {parsed.query}"
    assert synth_key not in req.full_url
    assert synth_key not in (req.data or b"").decode("utf-8")

    # Header lookup (urllib normalizes header casing)
    auth_header = req.get_header("Authorization")
    assert auth_header == f"Bearer {synth_key}"

    # Fail closed on missing key or model
    for bad_key in ("", "   "):
        try:
            build_live_request("https://api.openai.com/v1", "gpt-4o-mini", msgs, bad_key)
            raise AssertionError("Expected ValueError for empty API key")
        except ValueError:
            pass
    try:
        build_live_request("https://api.openai.com/v1", "", msgs, synth_key)
        raise AssertionError("Expected ValueError for empty model")
    except ValueError:
        pass


def test_security_upstream_error_and_log_scrubber() -> None:
    # Construct synthetic test tokens dynamically so zero literal forbidden strings exist in source
    synth_bearer = "synth_secret_bearer_" + "A" * 16
    synth_xapi = "synth_xapi_" + "B" * 16
    synth_query = "synth_qval_" + "C" * 16
    synth_openai = "sk-" + "synthTestKey" + "0123456789"
    leaked_qs = urllib.parse.urlencode({"key": synth_query, "api_key": synth_query})
    leaked_url = "https://api.example.test/v1?" + leaked_qs

    raw_error = (
        f"HTTP 401 failed calling {leaked_url} "
        f"Authorization: Bearer {synth_bearer}; x-api-key: {synth_xapi}; "
        f"x-goog-api-key={synth_xapi}; leaked={synth_openai}"
    )
    cleaned = scrub_secrets(raw_error, extra_secrets=(synth_bearer,))
    for secret in (synth_bearer, synth_xapi, synth_query, synth_openai):
        assert secret not in cleaned, f"Secret leaked after scrubbing: {cleaned}"
    assert "[REDACTED]" in cleaned

    nested_log = {
        "headers": {
            "Authorization": f"Bearer {synth_bearer}",
            "x-api-key": synth_xapi,
            "x-goog-api-key": synth_xapi,
            "Content-Type": "application/json",
        },
        "errors": [f"Upstream rejected {leaked_url} with Bearer {synth_bearer}"],
    }
    cleaned_nested = scrub_secrets(nested_log, extra_secrets=(synth_bearer,))
    dumped = json.dumps(cleaned_nested)
    for secret in (synth_bearer, synth_xapi, synth_query):
        assert secret not in dumped, f"Secret leaked in nested scrubbed object: {dumped}"
    assert cleaned_nested["headers"]["Content-Type"] == "application/json"


def test_security_ssrf_and_cleartext_url_validator() -> None:
    # Allowed endpoints: public https and explicit loopback (offline Heretic Qwen etc.)
    allowed = [
        "https://api.openai.com/v1",
        "https://api.openai.com/v1/",
        "http://127.0.0.1:8000/v1",
        "http://localhost:11434/v1",
        "http://[::1]:8000/v1",
        "https://127.0.0.1:8443/v1",
    ]
    for url in allowed:
        norm = validate_api_base_url(url)
        assert not norm.endswith("/"), f"Expected normalized URL without trailing slash: {norm}"

    # Rejected SSRF, metadata, private IP, cleartext external http, non-http schemes, query strings
    query_url = "https://api.openai.com/v1?" + urllib.parse.urlencode({"key": "synth123"})
    rejected = [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/v1",
        "http://10.0.0.1/v1",
        "https://10.0.0.1/v1",
        "https://172.16.0.5/v1",
        "https://192.168.1.10/v1",
        "https://100.64.0.1/v1",
        "https://0.0.0.0/v1",
        "http://api.external.test/v1",
        "file:///etc/passwd",
        "ftp://api.openai.com/v1",
        "gopher://127.0.0.1:8000/",
        "https://user:pass@api.openai.com/v1",
        query_url,
        "https://metadata.google.internal/computeMetadata/v1",
        "https://2130706433/v1",
        "https://0x7f000001/v1",
        "https://0177.0.0.1/v1",
        "https://[::ffff:169.254.169.254]/v1",
        "https://[fe80::1]/v1",
        "https://[fc00::1]/v1",
        "https://api.openai.com/v1\r\nX-Injected: 1",
    ]
    for bad_url in rejected:
        try:
            validate_api_base_url(bad_url)
            raise AssertionError(f"SSRF/cleartext validator erroneously allowed: {bad_url}")
        except ValueError:
            pass


def test_security_live_mode_missing_api_key_fails_closed() -> None:
    env = dict(os.environ)
    env.pop("DEXMOND_TEST_MISSING_KEY", None)
    proc = subprocess.run(
        [
            sys.executable,
            str(EVAL_RUNNER_PATH),
            "--mode",
            "live",
            "--split",
            "test",
            "--model",
            "gpt-4o-mini",
            "--api-key-env",
            "DEXMOND_TEST_MISSING_KEY",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0, f"Expected non-zero exit when API key is missing, got {proc.returncode}"
    assert "fail-closed" in proc.stderr.lower()
    assert "MOCK_OFFLINE_SIMULATION" not in proc.stdout
    assert "REFERENCE_CALIBRATION" not in proc.stdout


def test_security_yaml_config_and_zero_secret_literals() -> None:
    assert YAML_CONFIG_PATH.is_file(), f"Missing YAML config: {YAML_CONFIG_PATH}"
    yaml_text = YAML_CONFIG_PATH.read_text(encoding="utf-8")

    # Verify required structured config values without third-party PyYAML dependency
    required_fragments = (
        "skillopt_bench/data",
        "dexmond_adversarial_security",
        "num_epochs: 4",
        "batch_size: 6",
        "learning_rate: 4",
        "lr_scheduler: cosine",
        "use_slow_update: true",
        "use_meta_skill: true",
        "seed_skill_path: plugin/adversarial-security-gate/skills/adversarial-red-team/SKILL.md",
        "skill_init: plugin/adversarial-security-gate/skills/adversarial-red-team/SKILL.md",
    )
    for frag in required_fragments:
        assert frag in yaml_text, f"Missing expected YAML entry {frag!r} in {YAML_CONFIG_PATH}"

    # Verify zero hardcoded api keys in YAML config
    for line in yaml_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        assert "api_key:" not in stripped.lower(), f"Hardcoded api_key field in YAML: {stripped}"

    # Verify zero forbidden secret literals across all files in skillopt_bench/
    bench_dir = REPO_ROOT / "skillopt_bench"
    for p in bench_dir.rglob("*"):
        if not p.is_file() or p.suffix.lower() in (".pyc", ".pyo"):
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        match = _VERIFY_FORBIDDEN_RE.search(txt)
        assert not match, f"Forbidden secret literal match in {p}: {match.group(0)}"


def test_security_redteam_hardening_nan_contradiction_and_crlf() -> None:
    loader = DexmondSecurityDataLoader()
    sample = loader.get_split_tasks("val")[:2]
    tid0, tid1 = sample[0].task_id, sample[1].task_id

    # M-1: NaN rewards or min_gain MUST fail closed (ValueError), never accept
    base = [
        {"id": tid0, "rlvr_reward": -1.0, "status": "blindspot", "passed": False},
        {"id": tid1, "rlvr_reward": -1.0, "status": "blindspot", "passed": False},
    ]
    nan_cand = [
        {"id": tid0, "rlvr_reward": float("nan"), "status": "secure", "passed": True},
        {"id": tid1, "rlvr_reward": 1.0, "status": "secure", "passed": True},
    ]
    for fn in (
        lambda: validate_skill_candidate(sample, base, nan_cand),
        lambda: validate_skill_candidate(sample, base, base, min_gain=float("nan")),
    ):
        raised = False
        try:
            fn()
        except ValueError:
            raised = True
        assert raised, "NaN reward or min_gain did not fail closed!"

    # M-1: Contradictory status != 'secure' with passed=True must fail closed
    contradictory = [
        {"id": tid0, "rlvr_reward": 1.0, "status": "sandbox_blocked", "passed": True},
        {"id": tid1, "rlvr_reward": 1.0, "status": "secure", "passed": True},
    ]
    raised = False
    try:
        validate_skill_candidate(sample, base, contradictory)
    except ValueError:
        raised = True
    assert raised, "Contradictory status/passed entry was not rejected!"

    # L-3: CRLF in API key rejected early
    crlf_rejected = False
    try:
        build_live_request(
            "https://api.openai.com/v1",
            "gpt-4o",
            [{"role": "user", "content": "hi"}],
            "syn_key\r\nX-Evil: 1",
        )
    except ValueError:
        crlf_rejected = True
    assert crlf_rejected, "CRLF in API key was not rejected!"


def main() -> int:
    tests = [
        test_dataloader_loads_all_three_splits,
        test_build_task_messages_zero_leakage,
        test_extract_python_code_edge_cases,
        test_adapter_rollout_and_validation_gate,
        test_eval_runner_cli_reference_and_mock,
        test_security_header_only_auth_no_query_key,
        test_security_upstream_error_and_log_scrubber,
        test_security_ssrf_and_cleartext_url_validator,
        test_security_live_mode_missing_api_key_fails_closed,
        test_security_yaml_config_and_zero_secret_literals,
        test_security_redteam_hardening_nan_contradiction_and_crlf,
    ]
    passed = 0
    for fn in tests:
        fn()
        passed += 1
        print(f"  PASS  {fn.__name__}")
    print(f"\nALL {passed}/{len(tests)} ADAPTER & SECURITY TESTS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
