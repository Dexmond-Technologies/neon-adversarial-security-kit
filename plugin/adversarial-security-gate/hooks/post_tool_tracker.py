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
import tempfile
from pathlib import Path

SENSITIVE_PATH_RE = re.compile(
    r"(auth|login|register|signup|session|cookie|api[_-]?key|keys?|token|"
    r"payment|billing|checkout|stripe|entitlement|license|webhook|"
    r"permission|rbac|acl|mcp|adapter|logger|shield)",
    re.IGNORECASE,
)
SKIP_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|benchmark|docs?|adversarial-security-gate|google-deepmind-neon-security-kit)(/|$)|"
    r"(\.test\.|_test\.|\.spec\.|\.md$)",
    re.IGNORECASE,
)
CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".php", ".sql", ".go", ".rb", ".java", ".rs"}
TEST_CMD_SEGMENT_RE = re.compile(
    r"^\s*(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S+)\s+)*"
    r"(?:env\s+(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*)?)"
    r"(?:pytest|phpunit|vitest|jest|mocha|npm\s+test|npm\s+run\s+test|node\s+--test|"
    r"php\s+tests/|python3?\s+-m\s+(?:unittest|pytest)|cargo\s+test|go\s+test|bash\s+tests/)\b",
    re.IGNORECASE,
)
CMD_SPLIT_RE = re.compile(r"(?:&&|\|\||;|\n)")


def is_real_test_command(cmd: str) -> bool:
    for seg in CMD_SPLIT_RE.split(cmd):
        # Strip inline shell comments before matching command position
        uncommented = seg.split("#", 1)[0].strip()
        if uncommented and TEST_CMD_SEGMENT_RE.match(uncommented):
            return True
    return False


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
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".asg_state.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2))
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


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
        exit_code = payload.get("exitCode")
        if exit_code is None and isinstance(payload.get("result"), dict):
            exit_code = payload["result"].get("exitCode")
        succeeded = exit_code in (None, 0)
        if succeeded and cmd and is_real_test_command(cmd) and entry.get("sensitive_files"):
            entry["sensitive_files"] = []
            entry["reminded"] = False
            state[conv_id] = entry
            save_state(sf, state)

    print("{}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
