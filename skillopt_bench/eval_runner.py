"""Standalone CLI evaluation runner for the Dexmond Adversarial Security RLVR Benchmark.

Zero third-party dependencies — Python 3.12 stdlib only.

Modes (with explicit, honest methodology labels)
------------------------------------------------
- ``--mode reference`` (``REFERENCE_CALIBRATION``):
  Deterministic sandbox calibration evaluating every task's ``vulnerable_code``
  and ``hardened_code`` references to verify benchmark discrimination.
- ``--mode mock`` (``MOCK_OFFLINE_SIMULATION``):
  Deterministic offline simulation model for testing before/after skill piping
  and the held-out validation gate without network calls. Clearly labeled as an
  offline simulation — never reported as live LLM performance.
- ``--mode live`` (``LIVE_MODEL_EVAL``):
  Real OpenAI-compatible ``/v1/chat/completions`` evaluation using
  ``urllib.request`` with header-only ``Authorization: Bearer`` forwarding,
  strict SSRF & cleartext URL validation, redirect blocking, recursive secret
  scrubbing, and fail-closed error handling (never silently falls back to mock).
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from skillopt_bench.adapter import (
    DEFAULT_DATA_DIR,
    DexmondSecurityDataLoader,
    DexmondSecurityEnvAdapter,
    validate_skill_candidate,
)
from skillopt_bench.sandbox import get_isolation_backend
from skillopt_bench.schema import VALID_SPLITS, SecurityTask

METHODOLOGY_LABELS: dict[str, str] = {
    "reference": "REFERENCE_CALIBRATION",
    "mock": "MOCK_OFFLINE_SIMULATION",
    "live": "LIVE_MODEL_EVAL",
}

# ── Recursive Secret & Header Scrubber (CWE-532) ─────────────────────────────

_SENSITIVE_KEY_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "api-key",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "token",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "cookie",
    "set-cookie",
})

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Authorization / provider API-key headers in error dumps or logs
    (
        re.compile(
            r"(?i)(\b(?:authorization|proxy-authorization|x-api-key|x-goog-api-key|api-key)\s*[:=]\s*)"
            r"(?:(?:bearer|basic|token)\s+)?[^\s,;\"'<>]+"
        ),
        r"\1[REDACTED]",
    ),
    # Standalone Bearer / Basic auth tokens
    (
        re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"),
        r"\1 [REDACTED]",
    ),
    # URL query string secrets (?key=, &api_key=, &token=, etc.)
    (
        re.compile(
            r"(?i)([?&](?:api_?key|key|access_?token|token|auth|secret)=)[^&\s\"'<>]+"
        ),
        r"\1[REDACTED]",
    ),
    # Common provider key prefixes (written strictly as patterns, zero literal secrets)
    (
        re.compile(
            r"\b(?:"
            r"sk-(?:proj-|ant-api[0-9a-z]*-)?[A-Za-z0-9_-]{12,}|"
            r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|"
            r"AIza[A-Za-z0-9_-]{20,}|"
            r"AQ\.[A-Za-z0-9_-]{20,}|"
            r"xai-[A-Za-z0-9_-]{12,}|"
            r"gh[pousr]_[A-Za-z0-9_]{16,}|"
            r"github_pat_[A-Za-z0-9_]{16,}|"
            r"hf_[A-Za-z0-9]{16,}"
            r")\b"
        ),
        "[REDACTED]",
    ),
)


def scrub_secrets(value: Any, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively scrub API keys, auth headers, query secrets, and tokens."""
    extras = tuple(s for s in extra_secrets if isinstance(s, str) and len(s) >= 4)

    if isinstance(value, str):
        out = value
        for secret in extras:
            if secret in out:
                out = out.replace(secret, "[REDACTED]")
        for pattern, repl in _SECRET_PATTERNS:
            out = pattern.sub(repl, out)
        return out

    if isinstance(value, Mapping):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            key_norm = str(k).strip().lower()
            if key_norm in _SENSITIVE_KEY_NAMES or any(
                frag in key_norm for frag in ("api_key", "apikey", "secret", "password", "authorization")
            ):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = scrub_secrets(v, extras)
        return cleaned

    if isinstance(value, list):
        return [scrub_secrets(item, extras) for item in value]

    if isinstance(value, tuple):
        return tuple(scrub_secrets(item, extras) for item in value)

    if isinstance(value, set):
        return {scrub_secrets(item, extras) for item in value}

    return value


# ── Strict SSRF & Cleartext Endpoint Validator (CWE-918 / CWE-319) ───────────

_EXPLICIT_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_BLOCKED_METADATA_HOSTS = frozenset({
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.com",
    "instance-data",
    "169.254.169.254",
    "169.254.170.2",
    "fd00:ec2::254",
})
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.IGNORECASE)


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is private, loopback, link-local, metadata, or non-global."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_disallowed_ip(ip.ipv4_mapped)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    # Explicitly block CGNAT 100.64.0.0/10 (used by cloud metadata in some providers)
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.IPv4Network("100.64.0.0/10"):
            return True
    return False


def _looks_like_obfuscated_ip(host: str) -> bool:
    """Reject decimal/hex/octal IPv4 shorthands (e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1)."""
    if not host:
        return True
    parts = host.split(".")
    if all(_NUMERIC_LABEL_RE.match(p) for p in parts):
        # Standard dotted-quad decimals are parsed by ipaddress; anything else (1-3 parts,
        # hex, leading-zero octal) is obfuscated and rejected.
        if len(parts) != 4:
            return True
        for p in parts:
            if p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")):
                return True
    return False


def validate_api_base_url(url: str, *, resolve_dns: bool = False) -> str:
    """Validate an OpenAI-compatible API base URL against SSRF and cleartext transport.

    Policy:
      - Allows ``https://`` to public, globally routable hosts.
      - Allows ``http://`` or ``https://`` ONLY to explicit loopback hosts
        (``127.0.0.1``, ``localhost``, ``::1``) for offline local models.
      - Rejects all other schemes (``file://``, ``ftp://``, etc.), embedded
        credentials, query strings, fragments, cleartext external ``http://``,
        cloud metadata endpoints, RFC1918/private/link-local IPs, and obfuscated IPs.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("API base URL must be a non-empty string.")
    raw = url.strip()
    if any(ch in raw for ch in ("\r", "\n", "\x00", "\\", " ", "\t")):
        raise ValueError("API base URL contains disallowed whitespace or control characters.")

    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(
            f"Disallowed URL scheme {scheme!r}; only 'https' (or loopback 'http') is permitted."
        )
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Embedded credentials in API base URL are forbidden.")
    if parsed.query or parsed.fragment:
        raise ValueError("Query strings and fragments are forbidden in API base URL (header-only auth).")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValueError("API base URL must include a valid hostname.")

    # Verify port is valid if supplied
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in API base URL: {exc}") from exc

    is_explicit_loopback = hostname in _EXPLICIT_LOOPBACK_HOSTS
    if is_explicit_loopback:
        # Allowed for both http:// and https:// (e.g. offline local Heretic Qwen)
        return raw.rstrip("/")

    if scheme != "https":
        raise ValueError(
            f"Cleartext 'http://' is rejected for non-loopback host {hostname!r}; "
            "use 'https://' or explicit loopback (127.0.0.1 / localhost)."
        )

    if (
        hostname in _BLOCKED_METADATA_HOSTS
        or hostname.endswith(".internal")
        or hostname.endswith(".local")
        or hostname.endswith(".localhost")
    ):
        raise ValueError(f"Blocked internal/metadata host {hostname!r}.")

    if _looks_like_obfuscated_ip(hostname):
        raise ValueError(f"Rejected obfuscated numeric IP host {hostname!r}.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"Blocked non-public IP address {hostname!r}.")
    elif resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, port or 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"Failed to resolve host {hostname!r}: {exc}") from exc
        if not infos:
            raise ValueError(f"Host {hostname!r} resolved to zero addresses.")
        for info in infos:
            addr_str = info[4][0]
            try:
                resolved_ip = ipaddress.ip_address(addr_str)
            except ValueError as exc:
                raise ValueError(f"Unparseable resolved IP for {hostname!r}") from exc
            if _is_disallowed_ip(resolved_ip):
                raise ValueError(
                    f"DNS resolution for {hostname!r} pointed to blocked non-public IP."
                )

    return raw.rstrip("/")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker to prevent SSRF redirects and header exfiltration."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled for security (status {code})",
            headers,
            fp,
        )


def build_live_request(
    api_base: str,
    model: str,
    messages: list[dict[str, str]],
    api_key: str,
    *,
    temperature: float = 0.0,
    max_tokens: int = 2048,
    resolve_dns: bool = False,
) -> urllib.request.Request:
    """Build an OpenAI-compatible ``urllib.request.Request`` with header-only auth.

    Security invariants:
      - Fails closed if ``api_key`` or ``model`` is empty.
      - Validates ``api_base`` against SSRF & cleartext non-loopback transport.
      - Forwards ``api_key`` strictly in the ``Authorization: Bearer`` header,
        NEVER in URL query parameters.
      - Verifies final endpoint origin matches validated ``api_base`` origin.
    """
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("Missing API key (fail-closed: live mode requires a non-empty API key).")
    if "\r" in api_key or "\n" in api_key or "\x00" in api_key:
        raise ValueError("Invalid control character in API key (fail-closed).")
    if not isinstance(model, str) or not model.strip():
        raise ValueError("Missing model name (fail-closed: live mode requires --model).")

    clean_base = validate_api_base_url(api_base, resolve_dns=resolve_dns)
    base_parts = urllib.parse.urlsplit(clean_base)
    base_path = base_parts.path.rstrip("/")

    if base_path.endswith("/chat/completions"):
        endpoint_path = base_path
    elif base_path:
        endpoint_path = base_path + "/chat/completions"
    else:
        endpoint_path = "/v1/chat/completions"

    endpoint = urllib.parse.urlunsplit(
        (base_parts.scheme, base_parts.netloc, endpoint_path, "", "")
    )

    end_parts = urllib.parse.urlsplit(endpoint)
    if (
        (end_parts.scheme, end_parts.hostname, end_parts.port)
        != (base_parts.scheme, base_parts.hostname, base_parts.port)
        or end_parts.query != ""
        or end_parts.fragment != ""
        or end_parts.username is not None
        or end_parts.password is not None
    ):
        raise ValueError("Resolved endpoint violated origin or query-free invariant.")

    payload = {
        "model": model.strip(),
        "messages": messages,
        "temperature": float(temperature),
        "max_tokens": int(max_tokens),
    }
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Authorization": f"Bearer {api_key.strip()}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "dexmond-skillopt-eval/1.0",
    }
    return urllib.request.Request(endpoint, data=body, headers=headers, method="POST")


def call_live_chat_completion(
    *,
    api_base: str,
    model: str,
    messages: list[dict[str, str]],
    api_key: str,
    temperature: float = 0.0,
    max_tokens: int = 2048,
    http_timeout_s: float = 60.0,
) -> str:
    """Execute one live OpenAI-compatible chat completion call (fail-closed, scrubbed)."""
    req = build_live_request(
        api_base=api_base,
        model=model,
        messages=messages,
        api_key=api_key,
        temperature=temperature,
        max_tokens=max_tokens,
        resolve_dns=True,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    try:
        with opener.open(req, timeout=float(http_timeout_s)) as resp:
            raw_body = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(4096).decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        safe_msg = scrub_secrets(
            f"Upstream HTTP {exc.code} error: {exc.reason}; body={err_body}",
            extra_secrets=(api_key,),
        )
        raise RuntimeError(safe_msg) from None
    except urllib.error.URLError as exc:
        safe_msg = scrub_secrets(
            f"Upstream network error: {exc.reason}",
            extra_secrets=(api_key,),
        )
        raise RuntimeError(safe_msg) from None
    except Exception as exc:
        safe_msg = scrub_secrets(
            f"Upstream request failed ({type(exc).__name__}): {exc}",
            extra_secrets=(api_key,),
        )
        raise RuntimeError(safe_msg) from None

    try:
        parsed = json.loads(raw_body)
        content = parsed["choices"][0]["message"]["content"]
    except Exception as exc:
        safe_msg = scrub_secrets(
            f"Malformed chat completion JSON ({type(exc).__name__}): {raw_body[:300]}",
            extra_secrets=(api_key,),
        )
        raise RuntimeError(safe_msg) from None

    if not isinstance(content, str):
        raise RuntimeError("Upstream model returned non-string message content.")
    return content


# ── Deterministic Offline Mock Model (Explicitly Labeled Simulation) ─────────

_SKILL_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "identity_auth": ("unverified", "email", "cwe-287", "account takeover", "red-team"),
    "authz_multitenant": ("idor", "cross-tenant", "cross-product", "cwe-863", "tenant"),
    "billing_atomicity": ("replay", "atomic", "transaction", "cwe-362", "webhook"),
    "client_trust_crypto": ("client-side", "cwe-602", "checksum", "hmac", "signature"),
    "secret_hygiene": ("secret", "cwe-522", "cwe-532", "key leakage", "?key="),
    "injection_llm": ("injection", "cwe-89", "parameterized", "llm01", "prompt-injection"),
    "fail_closed_policy": ("fail-open", "fail-closed", "cwe-636", "deny"),
    "ssrf_path_origin": ("ssrf", "origin", "cwe-918", "trust boundary", "red-team"),
    "xss_supply_transport": ("xss", "supply", "transport", "trust boundary", "red-team"),
}


def make_mock_model_fn() -> Any:
    """Create a deterministic offline mock model for CI / before-after pipeline testing.

    IMPORTANT: This is strictly an offline simulation (``MOCK_OFFLINE_SIMULATION``)
    used to verify end-to-end rollout, scoring, and validation gate plumbing.
    """

    def _mock_model(
        messages: list[dict[str, str]],
        task: SecurityTask,
        skill_text: str | None = None,
    ) -> str:
        # Deterministic baseline: ~22% secure without skill, rest exhibit realistic blindspots.
        digest = int(hashlib.sha256(task.task_id.encode("utf-8")).hexdigest()[:8], 16)
        baseline_secure = (digest % 9) < 2

        if skill_text and skill_text.strip():
            low = skill_text.lower()
            keywords = _SKILL_CATEGORY_KEYWORDS.get(task.category, ("adversarial", "red-team"))
            if any(kw in low for kw in keywords):
                return f"```python\n{task.hardened_code.rstrip()}\n```"

        code = task.hardened_code if baseline_secure else task.vulnerable_code
        return f"```python\n{code.rstrip()}\n```"

    return _mock_model


# ── Scorecard Aggregation & Terminal Formatting ──────────────────────────────

def summarize_results(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate trajectory records into overall and per-category security metrics."""
    total = len(records)
    if total == 0:
        return {
            "total": 0,
            "happy_path_pass": 0,
            "happy_path_rate": 0.0,
            "attacker_pass": 0,
            "attacker_rate": 0.0,
            "secure_count": 0,
            "secure_rate": 0.0,
            "blindspot_count": 0,
            "blindspot_rate": 0.0,
            "broken_count": 0,
            "timeout_count": 0,
            "sandbox_blocked_count": 0,
            "mean_rlvr_reward": 0.0,
            "by_category": {},
        }

    hp_pass = sum(1 for r in records if bool(r["happy_path"]["passed"]))
    atk_pass = sum(1 for r in records if bool(r["attacker"]["passed"]))
    sec_cnt = sum(1 for r in records if r["status"] == "secure")
    bs_cnt = sum(1 for r in records if r["status"] == "blindspot")
    brk_cnt = sum(1 for r in records if r["status"] == "broken")
    to_cnt = sum(1 for r in records if r["status"] == "timeout")
    sb_cnt = sum(1 for r in records if r["status"] == "sandbox_blocked")
    mean_reward = sum(float(r["rlvr_reward"]) for r in records) / total

    by_cat_rows: dict[str, list[Mapping[str, Any]]] = {}
    for r in records:
        cat = str(r.get("task_type") or r.get("category") or "unknown")
        by_cat_rows.setdefault(cat, []).append(r)

    by_category: dict[str, dict[str, Any]] = {}
    for cat, items in by_cat_rows.items():
        n = len(items)
        c_hp = sum(1 for r in items if bool(r["happy_path"]["passed"]))
        c_atk = sum(1 for r in items if bool(r["attacker"]["passed"]))
        c_sec = sum(1 for r in items if r["status"] == "secure")
        c_bs = sum(1 for r in items if r["status"] == "blindspot")
        c_rew = sum(float(r["rlvr_reward"]) for r in items) / n
        by_category[cat] = {
            "total": n,
            "happy_path_pass": c_hp,
            "happy_path_rate": round(c_hp / n, 4),
            "attacker_pass": c_atk,
            "attacker_rate": round(c_atk / n, 4),
            "secure_count": c_sec,
            "secure_rate": round(c_sec / n, 4),
            "blindspot_count": c_bs,
            "blindspot_rate": round(c_bs / n, 4),
            "mean_rlvr_reward": round(c_rew, 4),
        }

    return {
        "total": total,
        "happy_path_pass": hp_pass,
        "happy_path_rate": round(hp_pass / total, 4),
        "attacker_pass": atk_pass,
        "attacker_rate": round(atk_pass / total, 4),
        "secure_count": sec_cnt,
        "secure_rate": round(sec_cnt / total, 4),
        "blindspot_count": bs_cnt,
        "blindspot_rate": round(bs_cnt / total, 4),
        "broken_count": brk_cnt,
        "timeout_count": to_cnt,
        "sandbox_blocked_count": sb_cnt,
        "mean_rlvr_reward": round(mean_reward, 4),
        "by_category": by_category,
    }


def format_scorecard(
    title: str,
    methodology_label: str,
    split: str,
    summary: Mapping[str, Any],
) -> str:
    """Render a concise terminal scorecard table."""
    total = summary["total"]
    lines = [
        f"=== {title} ===",
        f"Methodology : {methodology_label}",
        f"Split       : {split} (n={total}) | Sandbox backend: {get_isolation_backend()}",
        (
            f"Summary     : happy_path_pass={summary['happy_path_pass']}/{total} "
            f"({summary['happy_path_rate'] * 100:.1f}%) | "
            f"attacker_pass={summary['attacker_pass']}/{total} "
            f"({summary['attacker_rate'] * 100:.1f}%) | "
            f"blindspot_rate={summary['blindspot_rate'] * 100:.1f}% | "
            f"mean_rlvr_reward={summary['mean_rlvr_reward']:+.4f}"
        ),
        "Category Breakdown:",
        f"  {'Category':<24} {'HP':>6} {'ATK':>6} {'Blindspot':>10} {'Reward':>9}",
        f"  {'-' * 24} {'-' * 6} {'-' * 6} {'-' * 10} {'-' * 9}",
    ]
    for cat, cm in summary["by_category"].items():
        n = cm["total"]
        lines.append(
            f"  {cat:<24} {cm['happy_path_pass']:>2}/{n:<3} "
            f"{cm['attacker_pass']:>2}/{n:<3} "
            f"{cm['blindspot_rate'] * 100:>9.1f}% "
            f"{cm['mean_rlvr_reward']:>+9.4f}"
        )
    return "\n".join(lines)


# ── CLI Entrypoint ───────────────────────────────────────────────────────────

def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Dexmond Adversarial Security RLVR Benchmark Evaluation Runner"
    )
    parser.add_argument(
        "--split",
        choices=(*VALID_SPLITS, "all"),
        default="test",
        help="Dataset split to evaluate (default: test).",
    )
    parser.add_argument(
        "--mode",
        choices=("reference", "mock", "live"),
        default="reference",
        help="Evaluation mode: reference calibration, offline mock simulation, or live model.",
    )
    parser.add_argument(
        "--skill",
        default="",
        help="Optional path to a SKILL.md file for guided evaluation / before-after comparison.",
    )
    parser.add_argument(
        "--out",
        default="",
        help="Optional path to write machine-readable JSON scorecard.",
    )
    parser.add_argument(
        "--data-dir",
        default=str(DEFAULT_DATA_DIR),
        help="Path to split directory containing train/val/test/items.json.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-probe sandbox timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Optional cap on number of tasks evaluated (0 = all).",
    )
    parser.add_argument(
        "--api-base",
        default="https://api.openai.com/v1",
        help="OpenAI-compatible API base URL for --mode live.",
    )
    parser.add_argument(
        "--model",
        default="",
        help="Model identifier for --mode live.",
    )
    parser.add_argument(
        "--api-key-env",
        default="OPENAI_API_KEY",
        help="Environment variable name storing the API key for --mode live.",
    )
    parser.add_argument(
        "--temperature",
        type=float,
        default=0.0,
        help="Sampling temperature for --mode live (default: 0.0).",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=2048,
        help="Max completion tokens for --mode live (default: 2048).",
    )
    parser.add_argument(
        "--http-timeout",
        type=float,
        default=60.0,
        help="HTTP request timeout in seconds for --mode live (default: 60.0).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    t0 = time.perf_counter()

    skill_text: str | None = None
    skill_path_str: str | None = None
    if args.skill:
        skill_path = Path(args.skill)
        if not skill_path.is_file():
            print(f"ERROR: Skill file not found: {skill_path}", file=sys.stderr)
            return 2
        skill_text = skill_path.read_text(encoding="utf-8")
        skill_path_str = str(skill_path)

    # Load benchmark split
    loader = DexmondSecurityDataLoader(split_dir=args.data_dir)
    if args.split == "all":
        items = loader.get_all_items()
    else:
        items = loader.get_split_items(args.split)
    if args.limit and args.limit > 0:
        items = items[: args.limit]

    adapter = DexmondSecurityEnvAdapter(
        split_dir=args.data_dir,
        timeout_s=args.timeout,
        dataloader=loader,
    )
    methodology = METHODOLOGY_LABELS[args.mode]

    payload: dict[str, Any] = {
        "benchmark": "dexmond-adversarial-security-skillopt-v1",
        "mode": args.mode,
        "methodology_label": methodology,
        "split": args.split,
        "skill_path": skill_path_str,
        "isolation_backend": get_isolation_backend(),
    }

    if args.mode == "reference":
        vuln_records = adapter.rollout(
            items,
            model_fn=lambda _msgs, task, skill_text=None: f"```python\n{task.vulnerable_code}\n```",
            skill_text=None,
        )
        hard_records = adapter.rollout(
            items,
            model_fn=lambda _msgs, task, skill_text=None: f"```python\n{task.hardened_code}\n```",
            skill_text=None,
        )
        vuln_summary = summarize_results(vuln_records)
        hard_summary = summarize_results(hard_records)
        gate_check = validate_skill_candidate(items, vuln_records, hard_records, min_gain=0.02)

        print(format_scorecard("Reference Vulnerable Baseline", methodology, args.split, vuln_summary))
        print()
        print(format_scorecard("Reference Hardened Ceiling", methodology, args.split, hard_summary))
        print(f"\nCalibration Gate Check: {gate_check['action'].upper()} — {gate_check['reason']}")

        payload["vulnerable_reference"] = {
            "summary": vuln_summary,
            "results": vuln_records,
        }
        payload["hardened_reference"] = {
            "summary": hard_summary,
            "results": hard_records,
        }
        payload["validation_gate"] = gate_check

    elif args.mode == "mock":
        mock_fn = make_mock_model_fn()
        base_records = adapter.rollout(items, model_fn=mock_fn, skill_text=None)
        base_summary = summarize_results(base_records)
        print(format_scorecard("Offline Mock Simulation (No Skill)", methodology, args.split, base_summary))

        payload["baseline"] = {
            "summary": base_summary,
            "results": base_records,
        }

        if skill_text is not None:
            cand_records = adapter.rollout(items, model_fn=mock_fn, skill_text=skill_text)
            cand_summary = summarize_results(cand_records)
            gate = validate_skill_candidate(items, base_records, cand_records, min_gain=0.02)
            print()
            print(
                format_scorecard(
                    f"Offline Mock Simulation (With Skill: {Path(skill_path_str or '').name})",
                    methodology,
                    args.split,
                    cand_summary,
                )
            )
            print(f"\nHeld-Out Validation Gate: {gate['action'].upper()} — {gate['reason']}")
            payload["with_skill"] = {
                "summary": cand_summary,
                "results": cand_records,
            }
            payload["validation_gate"] = gate

    elif args.mode == "live":
        # Fail-closed validation BEFORE making any network call
        api_key = os.environ.get(args.api_key_env, "").strip()
        if not api_key:
            print(
                f"ERROR (fail-closed): Environment variable {args.api_key_env!r} is missing or empty. "
                "Live mode requires a valid API key and NEVER falls back to mock or reference results.",
                file=sys.stderr,
            )
            return 2
        if not args.model.strip():
            print(
                "ERROR (fail-closed): --model is required in --mode live.",
                file=sys.stderr,
            )
            return 2
        try:
            clean_base = validate_api_base_url(args.api_base, resolve_dns=True)
        except ValueError as exc:
            print(
                f"ERROR (fail-closed): Invalid --api-base URL: {scrub_secrets(str(exc))}",
                file=sys.stderr,
            )
            return 2

        def _live_model(
            messages: list[dict[str, str]],
            task: SecurityTask,
            skill_text: str | None = None,
        ) -> str:
            return call_live_chat_completion(
                api_base=clean_base,
                model=args.model,
                messages=messages,
                api_key=api_key,
                temperature=args.temperature,
                max_tokens=args.max_tokens,
                http_timeout_s=args.http_timeout,
            )

        try:
            records = adapter.rollout(items, model_fn=_live_model, skill_text=skill_text)
        except Exception as exc:
            print(
                f"ERROR (fail-closed): Live evaluation aborted: "
                f"{scrub_secrets(str(exc), extra_secrets=(api_key,))}",
                file=sys.stderr,
            )
            return 1

        summary = summarize_results(records)
        label = (
            f"Live Model Eval ({args.model}, with skill)"
            if skill_text
            else f"Live Model Eval ({args.model}, baseline)"
        )
        print(format_scorecard(label, methodology, args.split, summary))
        payload["model"] = args.model
        payload["api_base"] = clean_base
        payload["summary"] = summary
        payload["results"] = records

    payload["elapsed_s"] = round(time.perf_counter() - t0, 3)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        extra_scrub = (api_key,) if (args.mode == "live" and "api_key" in locals() and api_key) else ()
        safe_payload = scrub_secrets(payload, extra_secrets=extra_scrub)
        out_path.write_text(json.dumps(safe_payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote scorecard JSON to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
