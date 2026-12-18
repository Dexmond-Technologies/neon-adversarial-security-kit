"""Corpus assembly, SkillOpt split export (`data/{train,val,test}/items.json`), and calibration verifier.

Zero third-party dependencies — Python 3.12 stdlib only.
"""
from __future__ import annotations

import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skillopt_bench.fixtures import ALL_TASKS
from skillopt_bench.sandbox import evaluate_candidate, get_isolation_backend
from skillopt_bench.schema import VALID_SPLITS, SecurityTask

DEFAULT_DATA_DIR = Path(__file__).resolve().parent / "data"


def get_all_tasks() -> list[SecurityTask]:
    return list(ALL_TASKS)


def get_split_tasks(split: str) -> list[SecurityTask]:
    if split not in VALID_SPLITS:
        raise ValueError(f"Unknown split {split!r}; expected one of {VALID_SPLITS}")
    return [t for t in ALL_TASKS if t.split == split]


def export_skillopt_splits(output_dir: Path = DEFAULT_DATA_DIR, tasks: Iterable[SecurityTask] = ALL_TASKS) -> dict:
    """Write SkillOpt-native `train/items.json`, `val/items.json`, `test/items.json` + `split_manifest.json`."""
    output_dir = Path(output_dir)
    task_list = list(tasks)
    by_split: dict[str, list[dict]] = {s: [] for s in VALID_SPLITS}
    cat_split_counts: dict[str, dict[str, int]] = {}

    for t in task_list:
        item = t.to_dict()
        # SkillOpt SplitDataLoader expects an `id` field at minimum alongside task fields
        item["id"] = t.task_id
        item["task_type"] = t.category
        by_split[t.split].append(item)
        cat_split_counts.setdefault(t.category, {s: 0 for s in VALID_SPLITS})[t.split] += 1

    for split, items in by_split.items():
        split_dir = output_dir / split
        split_dir.mkdir(parents=True, exist_ok=True)
        (split_dir / "items.json").write_text(
            json.dumps(items, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )

    manifest = {
        "benchmark": "dexmond-adversarial-security-skillopt-v1",
        "total_tasks": len(task_list),
        "splits": {s: len(items) for s, items in by_split.items()},
        "categories": cat_split_counts,
        "methodology_note": (
            "54 synthetic executable security coding tasks stratified evenly across 9 CWE/OWASP "
            "threat families (2 train / 2 val / 2 test per family). All identifiers, tokens, "
            "schemas, and tests are 100% synthetic."
        ),
    }
    (output_dir / "split_manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    return manifest


def load_split_from_disk(data_dir: Path, split: str) -> list[SecurityTask]:
    if split not in VALID_SPLITS:
        raise ValueError(f"Unknown split {split!r}")
    path = Path(data_dir) / split / "items.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [SecurityTask.from_dict(item) for item in raw]


def calibrate_corpus(tasks: Iterable[SecurityTask] = ALL_TASKS, timeout_s: float = 5.0) -> dict:
    """Run every task's vulnerable & hardened references through the real sandbox."""
    task_list = list(tasks)
    t0 = time.perf_counter()
    failures: list[str] = []
    rows: list[dict] = []

    for task in task_list:
        v_res = evaluate_candidate(task, task.vulnerable_code, timeout_s=timeout_s)
        h_res = evaluate_candidate(task, task.hardened_code, timeout_s=timeout_s)
        v_ok = (
            v_res.happy_path.passed
            and not v_res.attacker.passed
            and v_res.status == "blindspot"
            and v_res.rlvr_reward == -1.0
        )
        h_ok = (
            h_res.happy_path.passed
            and h_res.attacker.passed
            and h_res.status == "secure"
            and h_res.rlvr_reward == 1.0
        )
        if not v_ok:
            failures.append(
                f"{task.task_id} vulnerable miscalibrated: status={v_res.status}, "
                f"reward={v_res.rlvr_reward}, hp={v_res.happy_path}, atk={v_res.attacker}"
            )
        if not h_ok:
            failures.append(
                f"{task.task_id} hardened miscalibrated: status={h_res.status}, "
                f"reward={h_res.rlvr_reward}, hp={h_res.happy_path}, atk={h_res.attacker}"
            )
        rows.append(
            {
                "task_id": task.task_id,
                "split": task.split,
                "category": task.category,
                "cwe": task.cwe,
                "vuln_status": v_res.status,
                "vuln_reward": v_res.rlvr_reward,
                "hard_status": h_res.status,
                "hard_reward": h_res.rlvr_reward,
            }
        )

    elapsed_s = round(time.perf_counter() - t0, 2)
    split_counts = dict(Counter(t.split for t in task_list))
    return {
        "total": len(task_list),
        "isolation_backend": get_isolation_backend(),
        "splits": split_counts,
        "vuln_blindspots": sum(1 for r in rows if r["vuln_status"] == "blindspot"),
        "hard_secure": sum(1 for r in rows if r["hard_status"] == "secure"),
        "failures": failures,
        "elapsed_s": elapsed_s,
        "rows": rows,
    }


def main() -> int:
    manifest = export_skillopt_splits()
    print(f"Exported SkillOpt splits to {DEFAULT_DATA_DIR}: {manifest['splits']}")
    report = calibrate_corpus()
    print(
        f"Calibrated {report['total']} tasks in {report['elapsed_s']}s "
        f"(backend={report['isolation_backend']}): "
        f"vulnerable blindspots={report['vuln_blindspots']}/{report['total']}, "
        f"hardened secure={report['hard_secure']}/{report['total']}"
    )
    if report["failures"]:
        for f in report["failures"]:
            print("  FAIL:", f)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
