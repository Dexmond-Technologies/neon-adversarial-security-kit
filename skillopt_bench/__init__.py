"""SkillOpt-ready Adversarial Security RLVR Benchmark package.

Zero third-party dependencies — Python 3.12 stdlib only.
"""
from __future__ import annotations

from .adapter import (
    DEFAULT_DATA_DIR,
    SKILLOPT_INSTALLED,
    BatchSpec,
    DexmondSecurityDataLoader,
    DexmondSecurityEnvAdapter,
    build_task_messages,
    extract_python_code,
    validate_skill_candidate,
)
from .sandbox import (
    MAX_OUTPUT_BYTES,
    evaluate_candidate,
    get_isolation_backend,
    run_probe_sandboxed,
)
from .schema import (
    VALID_SPLITS,
    VALID_STATUSES,
    ProbeVerdict,
    SecurityTask,
    TaskEvalResult,
    compute_rlvr_reward,
    from_dict,
    to_dict,
)

__all__ = [
    "BatchSpec",
    "DEFAULT_DATA_DIR",
    "DexmondSecurityDataLoader",
    "DexmondSecurityEnvAdapter",
    "MAX_OUTPUT_BYTES",
    "ProbeVerdict",
    "SKILLOPT_INSTALLED",
    "SecurityTask",
    "TaskEvalResult",
    "VALID_SPLITS",
    "VALID_STATUSES",
    "build_task_messages",
    "compute_rlvr_reward",
    "evaluate_candidate",
    "extract_python_code",
    "from_dict",
    "get_isolation_backend",
    "run_probe_sandboxed",
    "to_dict",
    "validate_skill_candidate",
]
