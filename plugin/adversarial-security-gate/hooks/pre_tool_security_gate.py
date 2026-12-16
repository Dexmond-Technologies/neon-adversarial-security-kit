#!/usr/bin/env python3
"""
Antigravity PreToolUse Deterministic Security Gate (adversarial-security-gate).

Inspects write_file and edit_file payloads BEFORE they touch disk and blocks
12 high-signal security defect classes across 10 rule families:
  - ASG-01A/B/C (CWE-287/639): Unverified-email credential/access overwrites
  - ASG-02      (CWE-598):     API keys interpolated in URL query strings
  - ASG-03      (CWE-602):     Client-side localStorage paywall/privilege trust
  - ASG-04      (CWE-798):     Hardcoded live secret / API key literals
  - ASG-05      (CWE-89):      Unparameterized SQL request-input interpolation
  - ASG-06      (CWE-863):     Standing connection-wide auto-approval bypasses
  - ASG-07      (CWE-918):     Scheme-relative new URL(untrusted, base) SSRF
  - ASG-08      (CWE-829):     Unpinned GitHub Actions mutable @tag references
  - ASG-09      (CWE-79):      Dynamic .innerHTML / .outerHTML / document.write XSS
  - ASG-10      (CWE-319):     Cleartext FTP transport in workflows or code

Contract (Antigravity hooks.json PreToolUse):
- Reads camelCase JSON from stdin.
- Writes strict protojson JSON to stdout:
    {"decision": "allow"}                   -> allow
    {"decision": "deny", "reason": "..."}   -> hard block with concrete fix
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Callable

CODE_EXTS = {
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".py", ".php", ".sql", ".go", ".rb", ".java", ".rs",
    ".json", ".jsonc", ".yaml", ".yml", ".html", ".htm",
}

JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
WEB_EXTS = JS_EXTS | {".html", ".htm"}
YAML_EXTS = {".yml", ".yaml"}

SKIP_PATH_RE = re.compile(
    r"(^|/)("
    r"tests?|__tests__|spec|specs|fixtures?|mocks?|benchmark|benchmarks|"
    r"docs?|examples?|adversarial-security-gate|google-deepmind-neon-security-kit"
    r")(/|$)|"
    r"(\.test\.|_test\.|\.spec\.|\.md$)",
    re.IGNORECASE,
)

SYNTHETIC_SECRET_MARKER_RE = re.compile(
    r"(EXAMPLE|DUMMY|PLACEHOLDER|FAKE|REDACTED|YOUR_|xxxx|00000000|12345678|abcdef12)",
    re.IGNORECASE,
)

# Guard patterns for context-aware checks (zero false positives on properly hardened code)
URL_ORIGIN_GUARD_RE = re.compile(
    r"(?:\.origin\s*(?:!==|!=|===|==)|startsWith\s*\(\s*['\"]//['\"]\s*\)|"
    r"^\s*if\s*\([^)]*['\"]//['\"]|isSafeRelativePath|assertSameOrigin)",
    re.IGNORECASE | re.MULTILINE,
)
JS_COMMENT_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/")
DOMPURIFY_GUARD_RE = re.compile(r"DOMPurify\.sanitize\s*\(", re.IGNORECASE)


def _has_local_origin_guard(content: str, m: re.Match[str]) -> bool:
    win_start = max(0, m.start() - 400)
    win_end = min(len(content), m.end() + 600)
    window = JS_COMMENT_RE.sub(" ", content[win_start:win_end])
    return bool(URL_ORIGIN_GUARD_RE.search(window))

# Rule tuple: (rule_id, cwe, regex, message, path_ext_predicate, content_exemption_predicate)
Rule = tuple[
    str,
    str,
    re.Pattern[str],
    str,
    Callable[[str, str], bool] | None,
    Callable[[str, re.Match[str]], bool] | None,
]

RULES: list[Rule] = [
    (
        "ASG-01A",
        "CWE-287/CWE-639",
        re.compile(
            r"ON\s+CONFLICT\s*\(\s*(?:LOWER\s*\(\s*)?email\b[^)]*\)(?:\s*\))?\s*DO\s+UPDATE\s+SET\b[^;]{0,300}\b"
            r"(?:api_key|api_key_hash|key_hash|password|password_hash|secret|token|role|is_admin|tier|plan_code|credits)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        "Unverified-email upsert overwrites credentials/access (ON CONFLICT (email) DO UPDATE SET api_key/password/role/tier). "
        "Bind mutations to an authenticated immutable user_id or refuse existing-email overwrite without verified ownership proof.",
        None,
        None,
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
        None,
        None,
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
        None,
        None,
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
        None,
        None,
    ),
    (
        "ASG-03",
        "CWE-602",
        re.compile(
            r"""localStorage\.getItem\s*\(\s*['"][^'"]*(?:(?:^|[_.-])pro(?:$|[_.-])|isPro\b|proUser\b|paid|license|unlock|admin|entitled|premium)[^'"]*['"]\s*\)""",
            re.IGNORECASE,
        ),
        "Client-side localStorage flag used for paid/license/admin gating can be trivially forged in DevTools. "
        "Verify entitlements server-side via signed HttpOnly cookie or server-verified license endpoint.",
        lambda _p, ext: ext in WEB_EXTS,
        None,
    ),
    (
        "ASG-04",
        "CWE-798",
        re.compile(
            r"""(?:sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{20,}|"""
            r"""sk-proj-[0-9A-Za-z_-]{20,}|sk-ant-api[0-9A-Za-z_-]{20,}|"""
            r"""AIza[0-9A-Za-z_-]{30,}|AQ\.[0-9A-Za-z_-]{35,}|xai-[0-9A-Za-z_-]{20,}|"""
            r"""ghp_[0-9A-Za-z]{30,}|(?!AKIAIOSFODNN7EXAMPLE\b|AKIAI44QH8DHBEXAMPLE\b)AKIA[0-9A-Z]{16})"""
        ),
        "Hardcoded live secret / API key literal detected in source code. "
        "Load secrets exclusively from environment variables or an approved secrets broker at runtime.",
        None,
        None,
    ),
    (
        "ASG-05",
        "CWE-89",
        re.compile(
            r"""(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,160}\$\{\s*req\.(?:body|query|params)\b""",
            re.IGNORECASE,
        ),
        "Unparameterized SQL string interpolation with caller-controlled request input detected. "
        "Use prepared statements with bound parameters.",
        None,
        None,
    ),
    (
        "ASG-05",
        "CWE-89",
        re.compile(
            r"""(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n;]{0,160}\.\s*\$_(?:GET|POST|REQUEST|COOKIE)\b""",
            re.IGNORECASE,
        ),
        "Unparameterized PHP SQL concatenation with superglobal input detected. "
        "Use PDO prepared statements with bound parameters.",
        lambda _p, ext: ext == ".php",
        None,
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
        None,
        None,
    ),
    (
        "ASG-07",
        "CWE-918",
        re.compile(
            r"""\bnew\s+URL\s*\(\s*(?:(?:req|request)\.(?:url|path|pathname|originalUrl)|"""
            r"""(?:url|parsedUrl|reqUrl|incomingUrl)\.pathname(?:\s*\+\s*[^,)]+)?|"""
            r"""(?:upstream|target|proxy|raw|req|forward)Path)\s*,\s*[^)]+\)""",
            re.IGNORECASE,
        ),
        "Scheme-relative SSRF risk: new URL(untrustedPath, baseUrl) silently discards baseUrl when untrustedPath starts with '//evil.com' or 'https://'. "
        "Reject '//' and protocol prefixes, and assert resolved.origin === new URL(baseUrl).origin before fetching.",
        lambda _p, ext: ext in JS_EXTS,
        _has_local_origin_guard,
    ),
    (
        "ASG-08",
        "CWE-829",
        re.compile(
            r"""^\s*(?:-\s+)?uses:\s*(?!\./|docker://)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?)@(?!([0-9a-fA-F]{40})\b)([^\s#]+)""",
            re.MULTILINE,
        ),
        "Unpinned GitHub Action mutable tag/branch detected in workflow (uses: owner/repo@tag). "
        "Pin third-party actions to a full 40-character immutable commit SHA (e.g., uses: actions/checkout@<40-hex-sha> # v4).",
        lambda norm_path, ext: ext in YAML_EXTS and "/.github/workflows/" in f"/{norm_path.lstrip('/')}",
        None,
    ),
    (
        "ASG-09",
        "CWE-79",
        re.compile(
            r"""(?:\.(?:innerHTML|outerHTML)\s*(?:\+=|=)\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|(?![`'"])[A-Za-z_$][A-Za-z0-9_$.()\[\]]*)|"""
            r"""\bdocument\.write(?:ln)?\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+|(?![`'"])[A-Za-z_$][A-Za-z0-9_$.()\[\]]*))"""
        ),
        "Dynamic DOM HTML sink (.innerHTML / .outerHTML / document.write) with non-literal content risks DOM XSS. "
        "Use textContent / createElement() or sanitize explicitly via DOMPurify.sanitize().",
        lambda _p, ext: ext in WEB_EXTS,
        lambda _content, m: bool(DOMPURIFY_GUARD_RE.search(m.group(0))),
    ),
    (
        "ASG-10",
        "CWE-319",
        re.compile(
            r"""(?:^\s*protocol:\s*['"]?ftp['"]?\s*(?:#.*)?$|ftp://[^\s'"`/@]+:[^\s'"`@]+@|\bftp_connect\s*\()""",
            re.IGNORECASE | re.MULTILINE,
        ),
        "Cleartext FTP transport detected (protocol: ftp / credentialed ftp:// / ftp_connect). "
        "Use encrypted transport (protocol: ftps, sftp, or ftp_ssl_connect) to prevent credential and payload interception.",
        None,
        None,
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
        print(json.dumps({
            "decision": "deny",
            "reason": "Adversarial Security Gate BLOCKED tool call: malformed JSON stdin payload (fail-closed).",
        }))
        return 0

    if not isinstance(payload, dict):
        print(json.dumps({
            "decision": "deny",
            "reason": "Adversarial Security Gate BLOCKED tool call: non-object JSON payload (fail-closed).",
        }))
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
    is_skipped_path = bool(SKIP_PATH_RE.search(norm_path))
    if ext not in CODE_EXTS and not is_skipped_path:
        print('{"decision": "allow"}')
        return 0

    findings: list[str] = []
    seen_rules: set[str] = set()
    for rule_id, cwe, pattern, msg, scope_fn, exempt_fn in RULES:
        if rule_id in seen_rules:
            continue
        # On test/doc/fixture paths, still enforce ASG-04 live secret detection (ignoring obvious synthetic placeholders)
        if is_skipped_path and rule_id != "ASG-04":
            continue
        if not is_skipped_path and ext not in CODE_EXTS:
            continue
        if scope_fn is not None and not scope_fn(norm_path, ext):
            continue
        for m in pattern.finditer(content):
            if is_skipped_path and rule_id == "ASG-04" and SYNTHETIC_SECRET_MARKER_RE.search(m.group(0)):
                continue
            if exempt_fn is not None and exempt_fn(content, m):
                continue
            seen_rules.add(rule_id)
            findings.append(f"[{rule_id} {cwe}] {msg}")
            break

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
