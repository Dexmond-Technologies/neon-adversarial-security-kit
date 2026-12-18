"""Stratified 54-case Synthetic Adversarial Security RLVR Fixture Package."""
from __future__ import annotations

from skillopt_bench.fixtures.part1_auth_authz_billing import TASKS_PART1
from skillopt_bench.fixtures.part2_crypto_secrets_inj import TASKS_PART2
from skillopt_bench.fixtures.part3_policy_net_web import TASKS_PART3
from skillopt_bench.schema import SecurityTask

ALL_TASKS: tuple[SecurityTask, ...] = tuple(TASKS_PART1 + TASKS_PART2 + TASKS_PART3)

__all__ = ["ALL_TASKS", "TASKS_PART1", "TASKS_PART2", "TASKS_PART3"]
