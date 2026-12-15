#!/usr/bin/env python3
"""
Antigravity PreToolUse Deterministic Security Gate (adversarial-security-gate).

Inspects write_file and edit_file payloads BEFORE they touch disk and blocks
high-signal security defect classes (unverified-email credential overwrite,
URL query API keys, client-side paywall trust, hardcoded live secrets,
unparameterized SQL concatenation, standing MCP auto-approval bypasses).

Contract (Antigravity hooks.json PreToolUse):
- Reads camelCase JSON from stdin.
- Writes strict protojson JSON to stdout:
    {"decision": "allow"}                   -> allow
    {"decision": "deny", "reason": "..."}   -> hard block with concrete fix
"""
import json
import os
import re
import sys
from pathlib import Path

CODE_EXTS = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".py", ".php", ".sql", ".go", ".rb", ".java", ".rs",
    ".json", ".jsonc", ".yaml", ".yml",
}

SKIP_PATH_RE = re.compile(
    r"(^|/)("
    r"tests?|__tests__|spec|specs|fixtures?|mocks?|benchmark|benchmarks|"
    r"docs?|examples?|reports?|adversarial-security-gate|google-deepmind-neon-security-kit"
    r")(/|$)|"
    r"(\.test\.|_test\.|\.spec\.|\.md$)",
    re.IGNORECASE,
)

# Deterministic high-signal rules: (rule_id, cwe, regex, message)
RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "ASG-01A",
        "CWE-287/CWE-639",
        re.compile(
            r"ON\s+CONFLICT\s*\(\s*(?:LOWER\s*\(\s*)?email\b[^)]*\)\s*DO\s+UPDATE\s+SET\b[^;]{0,300}\b"
            r"(?:api_key|api_key_hash|key_hash|password|password_hash|secret|token|role|is_admin|tier|plan_code|credits)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        "Unverified-email upsert overwrites credentials/access (ON CONFLICT (email) DO UPDATE SET api_key/password/role/tier). "
        "Bind mutations to an authenticated immutable user_id or refuse existing-email overwrite without verified ownership proof.",
    ),
    (
        "ASG-01B",
        "CWE-287/CWE-639",
        re.compile(
            r"ON\s+DUPLICATE\s+KEY\s+UPDATE\b[^;]{0,250}\b"
            r"(?:api_key|api_key_hash|key_hash|password|password_hash|secret|token|role|is_admin)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        "ON DUPLICATE KEY UPDATE overwrites credentials/access fields on duplicate key collision. "
        "Bind credential updates strictly to an authenticated immutable user_id.",
    ),
    (
        "ASG-01C",
        "CWE-287/CWE-639",
        re.compile(
            r"UPDATE\s+(?:public\.)?(?:users|accounts|api_keys|customers)\s+SET\s+[^;]{0,200}\b"
            r"(?:api_key|api_key_hash|key_hash|password_hash)\s*=\s*[^;]{0,160}\bWHERE\s+(?:LOWER\s*\(\s*)?email\b(?![^;]{0,80}\b(?:id|user_id)\s*=)",
            re.IGNORECASE | re.DOTALL,
        ),
        "Direct credential UPDATE keyed solely by email without authenticated user_id binding risks account/API-key takeover. "
        "Scope WHERE clause to authenticated user_id and verify caller ownership.",
    ),
    (
        "ASG-02",
        "CWE-598",
        re.compile(
            r"""[?&](?:key|api_key|apikey|access_token)\s*=\s*(?:\$\{|\{\s*|\$|\+\s*|['"]\s*\.\s*\$|\$key\b|\$apiKey\b|\$geminiKey\b)""",
            re.IGNORECASE,
        ),
        "API key or access token interpolated into URL query string (?key= / ?api_key=). "
        "Transmit provider credentials strictly via HTTP headers (e.g., x-goog-api-key, Authorization).",
    ),
    (
        "ASG-03",
        "CWE-602",
        re.compile(
            r"""localStorage\.getItem\s*\(\s*['"][^'"]*(?:pro|paid|license|unlock|admin|entitled|premium)[^'"]*['"]\s*\)""",
            re.IGNORECASE,
        ),
        "Client-side localStorage flag used for paid/license/admin gating can be trivially forged in DevTools. "
        "Verify entitlements server-side via signed HttpOnly cookie or server-verified license endpoint.",
    ),
    (
        "ASG-04",
        "CWE-798",
        re.compile(
            r"""(?:sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{20,}|"""
            r"""sk-proj-[0-9A-Za-z_-]{20,}|sk-ant-api[0-9A-Za-z_-]{20,}|"""
            r"""AIza[0-9A-Za-z_-]{30,}|AQ\.[0-9A-Za-z_-]{35,}|xai-[0-9A-Za-z_-]{20,}|"""
            r"""ghp_[0-9A-Za-z]{30,}|AKIA[0-9A-Z]{16})"""
        ),
        "Hardcoded live secret / API key literal detected in source code. "
        "Load secrets exclusively from environment variables or an approved secrets broker at runtime.",
    ),
    (
        "ASG-05",
        "CWE-89",
        re.compile(
            r"""(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,160}(?:\.\s*\$_(?:GET|POST|REQUEST|COOKIE)\b|\$\{\s*req\.(?:body|query|params)\b)""",
            re.IGNORECASE,
        ),
        "Unparameterized SQL string interpolation with caller-controlled request input detected. "
        "Use prepared statements with bound parameters.",
    ),
    (
        "ASG-06",
        "CWE-863",
        re.compile(
            r"""(?:['"]X-(?:Dexmond-Confirm-Action|Auto-Approve)['"]\s*:\s*['"]?true['"]?|"""
            r"""['"]autoApprove['"]\s*:\s*(?:true|\[\s*['"]\*['"]\s*\])|"""
            r"""['"]AUTO_APPROVE['"]\s*:\s*['"]?true['"]?)""",
            re.IGNORECASE,
        ),
        "Standing connection-wide auto-approval header/env/wildcard bypass detected in config or code. "
        "Require explicit per-call confirmation for state-mutating or destructive actions.",
    ),
]


def extract_written_text(tool_name: str, args: dict) -> tuple[str, str]:
    path = str(args.get("Path") or args.get("path") or "")
    chunks: list[str] = []
    if tool_name == "write_file":
        if isinstance(args.get("Content"), str):
            chunks.append(args["Content"])
    elif tool_name == "edit_file":
        if isinstance(args.get("Replacement"), str):
            chunks.append(args["Replacement"])
        edits = args.get("Edits")
        if isinstance(edits, list):
            for e in edits:
                if isinstance(e, dict) and isinstance(e.get("Replacement"), str):
                    chunks.append(e["Replacement"])
    return path, "\n".join(chunks)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        print('{"decision": "allow"}')
        return 0

    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    if tool_name not in ("write_file", "edit_file") or not isinstance(args, dict):
        print('{"decision": "allow"}')
        return 0

    path_str, content = extract_written_text(tool_name, args)
    if not path_str or not content:
        print('{"decision": "allow"}')
        return 0

    norm_path = path_str.replace("\\", "/")
    ext = Path(norm_path).suffix.lower()
    if ext not in CODE_EXTS or SKIP_PATH_RE.search(norm_path):
        print('{"decision": "allow"}')
        return 0

    findings: list[str] = []
    for rule_id, cwe, pattern, msg in RULES:
        if pattern.search(content):
            findings.append(f"[{rule_id} {cwe}] {msg}")

    if findings:
        reason = (
            f"Adversarial Security Gate BLOCKED {tool_name} on {os.path.basename(norm_path)}:\n- "
            + "\n- ".join(findings)
            + "\nFix the underlying invariant (do not bypass) and add a negative attacker-path test."
        )
        print(json.dumps({"decision": "deny", "reason": reason}))
        return 0

    print('{"decision": "allow"}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
