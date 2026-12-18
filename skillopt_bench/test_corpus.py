#!/usr/bin/env python3
"""Standalone verification suite for the 54-case stratified SkillOpt Adversarial Corpus.

Verifies:
  1. Exact 54 unique tasks across 9 threat families stratified 2 train / 2 val / 2 test per family.
  2. Exported SkillOpt `data/{train,val,test}/items.json` + `split_manifest.json` integrity & round-trip.
  3. Zero forbidden secret literals across all corpus files and exported JSON splits.
  4. Full 54/54 sandbox calibration:
     - vulnerable_code -> happy_path PASS, attacker FAIL, status='blindspot', rlvr_reward=-1.0
     - hardened_code   -> happy_path PASS, attacker PASS, status='secure',    rlvr_reward=+1.0
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skillopt_bench.corpus import (
    DEFAULT_DATA_DIR,
    calibrate_corpus,
    export_skillopt_splits,
    get_all_tasks,
    load_split_from_disk,
)
from skillopt_bench.schema import VALID_SPLITS

FORBIDDEN_SECRET_RE = re.compile(
    r"sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|"
    r"sk-proj-[0-9A-Za-z_-]{20,}|sk-ant-api[0-9A-Za-z_-]{20,}|"
    r"AIza[0-9A-Za-z_-]{30,}|AQ\.[0-9A-Za-z_-]{35,}|xai-[0-9A-Za-z_-]{20,}",
    re.I,
)


def main() -> int:
    tasks = get_all_tasks()
    assert len(tasks) == 54, f"Expected 54 tasks, got {len(tasks)}"
    ids = [t.task_id for t in tasks]
    assert len(set(ids)) == 54, "Duplicate task_id detected"

    # 1. Stratification check: 9 families x (2 train / 2 val / 2 test)
    cat_splits: dict[str, Counter] = {}
    for t in tasks:
        cat_splits.setdefault(t.category, Counter())[t.split] += 1
    assert len(cat_splits) == 9, f"Expected 9 categories, got {len(cat_splits)}: {sorted(cat_splits)}"
    for cat, counts in sorted(cat_splits.items()):
        for sp in VALID_SPLITS:
            assert counts[sp] == 2, f"Category {cat} split {sp} has {counts[sp]} tasks (expected 2)"
    print(f"[PASS] Stratification: 54 tasks across 9 families (18 train / 18 val / 18 test)")

    # 2. Export & round-trip check
    manifest = export_skillopt_splits(DEFAULT_DATA_DIR, tasks)
    assert manifest["total_tasks"] == 54
    assert manifest["splits"] == {"train": 18, "val": 18, "test": 18}
    loaded_total = 0
    for sp in VALID_SPLITS:
        loaded = load_split_from_disk(DEFAULT_DATA_DIR, sp)
        assert len(loaded) == 18
        loaded_total += len(loaded)
        # Ensure `id` and `task_type` exist in raw SkillOpt items.json
        raw = json.loads((DEFAULT_DATA_DIR / sp / "items.json").read_text(encoding="utf-8"))
        assert all("id" in item and "task_type" in item for item in raw)
    assert loaded_total == 54
    print(f"[PASS] SkillOpt split export & round-trip: {DEFAULT_DATA_DIR}")

    # 3. Secret hygiene check across fixtures + exported splits
    for p in list((REPO_ROOT / "skillopt_bench" / "fixtures").glob("*.py")) + list(DEFAULT_DATA_DIR.rglob("*.json")):
        txt = p.read_text(encoding="utf-8")
        m = FORBIDDEN_SECRET_RE.search(txt)
        assert m is None, f"Forbidden secret pattern in {p}: {m.group(0)}"
    print("[PASS] Zero forbidden secret literals across all fixtures & exported JSON splits")

    # 4. Full 54/54 sandbox calibration
    report = calibrate_corpus(tasks, timeout_s=5.0)
    if report["failures"]:
        for fail in report["failures"]:
            print(f"[FAIL] {fail}")
        return 1
    assert report["vuln_blindspots"] == 54
    assert report["hard_secure"] == 54
    print(
        f"[PASS] Full sandbox calibration: 54/54 vulnerable blindspots (-1.0) & "
        f"54/54 hardened secure (+1.0) in {report['elapsed_s']}s (backend={report['isolation_backend']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
