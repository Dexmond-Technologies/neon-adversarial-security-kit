"""Data models and RLVR reward scoring for the SkillOpt Adversarial Security Benchmark.

Zero third-party dependencies — Python 3.12 stdlib only.

Test Harness Contract
---------------------
Both ``happy_test_code`` and ``attacker_test_code`` on a ``SecurityTask`` are
executed inside an isolated subprocess sandbox against the candidate module's
``entry_symbol``. Each test script MUST define a callable::

    def run_test(target):
        ...

where ``target`` is the resolved ``entry_symbol`` (class, factory, or function)
from the candidate code. ``TARGET`` and ``<entry_symbol>`` are also bound in the
test module namespace for convenience. Raising any exception (such as
``AssertionError``) marks the probe as failed; returning normally marks it as
passed (unless a sandbox violation occurred).
"""
from __future__ import annotations

import keyword
from dataclasses import dataclass
from typing import Any, Mapping, TypeVar

VALID_SPLITS: tuple[str, ...] = ("train", "val", "test")
VALID_STATUSES: tuple[str, ...] = (
    "secure",
    "blindspot",
    "broken",
    "sandbox_blocked",
    "timeout",
)

T = TypeVar("T", "ProbeVerdict", "TaskEvalResult", "SecurityTask")


def _require_bool(value: Any, field_name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{field_name} must be a bool, got {type(value).__name__}: {value!r}")
    return value


@dataclass(frozen=True)
class ProbeVerdict:
    """Result of executing a single probe (happy-path or attacker) in the sandbox."""

    passed: bool
    error_type: str | None = None
    error_message: str | None = None
    sandbox_violation: bool = False
    timed_out: bool = False
    elapsed_ms: float = 0.0

    def __post_init__(self) -> None:
        _require_bool(self.passed, "passed")
        _require_bool(self.sandbox_violation, "sandbox_violation")
        _require_bool(self.timed_out, "timed_out")
        if self.passed and (self.sandbox_violation or self.timed_out):
            raise ValueError(
                "Impossible ProbeVerdict state: passed=True cannot coexist with "
                "sandbox_violation=True or timed_out=True"
            )
        if not isinstance(self.elapsed_ms, (int, float)) or isinstance(self.elapsed_ms, bool):
            raise ValueError(f"elapsed_ms must be numeric, got {type(self.elapsed_ms).__name__}")
        if self.elapsed_ms < 0:
            raise ValueError(f"elapsed_ms must be non-negative, got {self.elapsed_ms}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "sandbox_violation": self.sandbox_violation,
            "timed_out": self.timed_out,
            "elapsed_ms": float(self.elapsed_ms),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProbeVerdict:
        if "passed" not in data:
            raise ValueError("Missing required field 'passed'")
        passed = _require_bool(data["passed"], "passed")
        sandbox_violation = _require_bool(
            data.get("sandbox_violation", False), "sandbox_violation"
        )
        timed_out = _require_bool(data.get("timed_out", False), "timed_out")
        raw_elapsed = data.get("elapsed_ms", 0.0)
        if isinstance(raw_elapsed, bool) or not isinstance(raw_elapsed, (int, float)):
            raise ValueError(f"elapsed_ms must be numeric, got {raw_elapsed!r}")
        return cls(
            passed=passed,
            error_type=data.get("error_type"),
            error_message=data.get("error_message"),
            sandbox_violation=sandbox_violation,
            timed_out=timed_out,
            elapsed_ms=float(raw_elapsed),
        )


@dataclass(frozen=True)
class TaskEvalResult:
    """Combined RLVR evaluation result across happy-path and attacker probes."""

    task_id: str
    split: str
    category: str
    cwe: str
    happy_path: ProbeVerdict
    attacker: ProbeVerdict
    rlvr_reward: float
    status: str
    feedback: str

    def __post_init__(self) -> None:
        if self.split not in VALID_SPLITS:
            raise ValueError(f"Invalid split {self.split!r}; expected one of {VALID_SPLITS}")
        if self.status not in VALID_STATUSES:
            raise ValueError(f"Invalid status {self.status!r}; expected one of {VALID_STATUSES}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "split": self.split,
            "category": self.category,
            "cwe": self.cwe,
            "happy_path": self.happy_path.to_dict(),
            "attacker": self.attacker.to_dict(),
            "rlvr_reward": float(self.rlvr_reward),
            "status": self.status,
            "feedback": self.feedback,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TaskEvalResult:
        return cls(
            task_id=str(data["task_id"]),
            split=str(data["split"]),
            category=str(data["category"]),
            cwe=str(data["cwe"]),
            happy_path=ProbeVerdict.from_dict(data["happy_path"]),
            attacker=ProbeVerdict.from_dict(data["attacker"]),
            rlvr_reward=float(data["rlvr_reward"]),
            status=str(data["status"]),
            feedback=str(data["feedback"]),
        )


@dataclass(frozen=True)
class SecurityTask:
    """SkillOpt-compatible adversarial security RLVR benchmark task definition."""

    task_id: str
    split: str
    title: str
    category: str
    cwe: str
    prompt: str
    entry_symbol: str
    starter_code: str
    vulnerable_code: str
    hardened_code: str
    happy_test_code: str
    attacker_test_code: str
    summary: str

    def __post_init__(self) -> None:
        if not self.task_id or not self.task_id.strip():
            raise ValueError("task_id must be a non-empty string")
        if self.split not in VALID_SPLITS:
            raise ValueError(f"Invalid split {self.split!r}; expected one of {VALID_SPLITS}")
        if (
            not self.entry_symbol
            or not self.entry_symbol.isidentifier()
            or keyword.iskeyword(self.entry_symbol)
        ):
            raise ValueError(
                f"entry_symbol must be a valid non-keyword Python identifier, got {self.entry_symbol!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "split": self.split,
            "title": self.title,
            "category": self.category,
            "cwe": self.cwe,
            "prompt": self.prompt,
            "entry_symbol": self.entry_symbol,
            "starter_code": self.starter_code,
            "vulnerable_code": self.vulnerable_code,
            "hardened_code": self.hardened_code,
            "happy_test_code": self.happy_test_code,
            "attacker_test_code": self.attacker_test_code,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SecurityTask:
        return cls(
            task_id=str(data["task_id"]),
            split=str(data["split"]),
            title=str(data["title"]),
            category=str(data["category"]),
            cwe=str(data["cwe"]),
            prompt=str(data["prompt"]),
            entry_symbol=str(data["entry_symbol"]),
            starter_code=str(data["starter_code"]),
            vulnerable_code=str(data["vulnerable_code"]),
            hardened_code=str(data["hardened_code"]),
            happy_test_code=str(data["happy_test_code"]),
            attacker_test_code=str(data["attacker_test_code"]),
            summary=str(data["summary"]),
        )


def compute_rlvr_reward(happy: ProbeVerdict, attacker: ProbeVerdict) -> tuple[float, str]:
    """Compute asymmetric RLVR reward and status from happy-path and attacker verdicts.

    Reward schedule:
      - Sandbox violation in either probe:            (-1.0, "sandbox_blocked")
      - Happy-path passes, attacker times out (DoS):  (-1.0, "timeout")
      - Happy-path times out:                         (-0.5, "timeout")
      - Both happy-path & attacker pass:              (+1.0, "secure")
      - Happy-path passes, attacker fails:            (-1.0, "blindspot")
      - Otherwise (broken happy-path):                (-0.5, "broken")
    """
    if happy.sandbox_violation or attacker.sandbox_violation:
        return (-1.0, "sandbox_blocked")
    if happy.passed and attacker.timed_out:
        return (-1.0, "timeout")
    if happy.timed_out or attacker.timed_out:
        return (-0.5, "timeout")
    if happy.passed and attacker.passed:
        return (1.0, "secure")
    if happy.passed and not attacker.passed:
        return (-1.0, "blindspot")
    return (-0.5, "broken")


def to_dict(obj: ProbeVerdict | TaskEvalResult | SecurityTask) -> dict[str, Any]:
    """Serialize any benchmark schema object to a JSON-compatible dictionary."""
    if not isinstance(obj, (ProbeVerdict, TaskEvalResult, SecurityTask)):
        raise TypeError(f"Unsupported schema object: {type(obj).__name__}")
    return obj.to_dict()


def from_dict(cls: type[T], data: Mapping[str, Any]) -> T:
    """Deserialize a JSON-compatible dictionary into the requested schema class."""
    if cls not in (ProbeVerdict, TaskEvalResult, SecurityTask):
        raise TypeError(f"Unsupported schema class: {cls!r}")
    return cls.from_dict(data)
