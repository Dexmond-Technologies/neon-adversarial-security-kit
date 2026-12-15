#!/usr/bin/env python3
"""
Antigravity PostToolUse Tracker (adversarial-security-gate).

Tracks security-sensitive production source edits per conversationId inside
artifactDirectoryPath/scratch/.asg_state.json, and clears the pending-test flag
when an automated test suite succeeds via run_command.
"""
import json
import os
import re
import sys
from pathlib import Path

SENSITIVE_PATH_RE = re.compile(
    r"(auth|login|register|signup|session|cookie|api[_-]?key|keys?|token|"
    r"payment|billing|checkout|stripe|entitlement|license|webhook|"
    r"permission|rbac|acl|mcp|adapter|logger|shield)",
    re.IGNORECASE,
)
SKIP_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|benchmark|docs?|reports?|adversarial-security-gate|google-deepmind-neon-security-kit)(/|$)|"
    r"(\.test\.|_test\.|\.spec\.|\.md$)",
    re.IGNORECASE,
)
CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".php", ".sql", ".go", ".rb", ".java", ".rs"}
TEST_CMD_RE = re.compile(
    r"\b(pytest|phpunit|vitest|jest|mocha|npm\s+test|npm\s+run\s+test|node\s+--test|"
    r"php\s+tests/|python3?\s+-m\s+unittest|cargo\s+test|go\s+test|bash\s+tests/)\b",
    re.IGNORECASE,
)


def state_file_for(payload: dict) -> Path | None:
    art_dir = payload.get("artifactDirectoryPath")
    if not art_dir:
        return None
    scratch = Path(art_dir) / "scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    return scratch / ".asg_state.json"


def load_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(path: Path, data: dict) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print("{}")
        return 0

    sf = state_file_for(payload)
    conv_id = str(payload.get("conversationId") or "default")
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    error = payload.get("error")

    if not sf or error:
        print("{}")
        return 0

    state = load_state(sf)
    entry = state.get(conv_id) or {"sensitive_files": [], "reminded": False}

    if tool_name in ("write_file", "edit_file") and isinstance(args, dict):
        p = str(args.get("Path") or args.get("path") or "").replace("\\", "/")
        ext = Path(p).suffix.lower()
        if p and ext in CODE_EXTS and not SKIP_PATH_RE.search(p) and SENSITIVE_PATH_RE.search(p):
            files = entry.get("sensitive_files") or []
            if p not in files:
                files.append(p)
            entry["sensitive_files"] = files[-20:]
            entry["reminded"] = False
            state[conv_id] = entry
            save_state(sf, state)

    elif tool_name == "run_command" and isinstance(args, dict):
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        if cmd and TEST_CMD_RE.search(cmd) and entry.get("sensitive_files"):
            entry["sensitive_files"] = []
            entry["reminded"] = False
            state[conv_id] = entry
            save_state(sf, state)

    print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
