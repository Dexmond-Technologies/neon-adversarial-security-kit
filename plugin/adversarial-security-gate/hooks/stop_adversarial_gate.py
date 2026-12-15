#!/usr/bin/env python3
"""
Antigravity Stop Gate (adversarial-security-gate).

If security-sensitive production files were modified in the current conversation
without running an automated test command afterward, asks the agent to continue
once and execute negative/attacker-path verification tests before stopping.
Never loops (checks continuationActive and sets reminded=True).
"""
import json
import os
import sys
from pathlib import Path


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print("{}")
        return 0

    if payload.get("continuationActive"):
        print("{}")
        return 0

    if payload.get("terminationReason") not in ("NO_TOOL_CALL", None, ""):
        print("{}")
        return 0

    art_dir = payload.get("artifactDirectoryPath")
    conv_id = str(payload.get("conversationId") or "default")
    if not art_dir:
        print("{}")
        return 0

    sf = Path(art_dir) / "scratch" / ".asg_state.json"
    if not sf.is_file():
        print("{}")
        return 0

    try:
        state = json.loads(sf.read_text(encoding="utf-8"))
    except Exception:
        print("{}")
        return 0

    entry = state.get(conv_id) or {}
    files = entry.get("sensitive_files") or []
    if not files or entry.get("reminded"):
        print("{}")
        return 0

    entry["reminded"] = True
    state[conv_id] = entry
    tmp = sf.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.replace(tmp, sf)

    short_files = ", ".join(os.path.basename(f) for f in files[:5])
    reason = (
        f"Adversarial Security Gate: you modified security-sensitive production code ({short_files}) "
        "without running an automated test suite afterward. Before stopping, run negative/attacker-path tests "
        "(e.g., cross-user email overwrite, replay, cross-product/tenant isolation, fail-closed checks) "
        "and confirm they pass."
    )
    print(json.dumps({"decision": "continue", "reason": reason}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
