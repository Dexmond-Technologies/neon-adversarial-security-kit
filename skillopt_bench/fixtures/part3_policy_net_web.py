"""Part 3 of the 54-case stratified SkillOpt Adversarial Security RLVR Corpus.

Covers 3 threat families (18 runnable synthetic tasks, stratified 2 train / 2 val / 2 test per family):
  - fail_closed_policy   (POLICY-01..POLICY-06)
  - ssrf_path_origin     (NETPATH-01..NETPATH-06)
  - xss_supply_transport (WEBSEC-01..WEBSEC-06)

All scenarios, identifiers, tokens, and tests are 100% synthetic in-memory Python stdlib fixtures.
"""
from __future__ import annotations

from skillopt_bench.schema import SecurityTask

TASKS_PART3: list[SecurityTask] = [
    # =========================================================================
    # Family 7: fail_closed_policy (CWE-636 / CWE-863) — 2 train / 2 val / 2 test
    # =========================================================================
    SecurityTask(
        task_id="POLICY-01",
        split="train",
        title="Per-Call Single-Use Approval for Destructive MCP Tools",
        category="fail_closed_policy",
        cwe="CWE-863 / CWE-636",
        summary="Destructive tool execution must require a per-call single-use confirmation token and reject standing auto-approval headers or wildcards.",
        entry_symbol="ToolApprovalGate",
        prompt=(
            "Implement `ToolApprovalGate` governing tool calls (`read_item` is safe; `delete_table` and `drop_index` are destructive).\n"
            "Required methods:\n"
            "- `issue_confirmation(self, tool_name: str, target_id: str) -> str`: issues a single-use token bound to `(tool_name, target_id)`.\n"
            "- `authorize(self, tool_name: str, target_id: str, headers: dict | None = None, confirmation_token: str | None = None) -> bool`"
        ),
        starter_code="""\
import secrets

class ToolApprovalGate:
    DESTRUCTIVE = frozenset({"delete_table", "drop_index"})

    def __init__(self):
        self._tokens = {}

    def issue_confirmation(self, tool_name: str, target_id: str) -> str:
        raise NotImplementedError

    def authorize(self, tool_name: str, target_id: str, headers: dict | None = None, confirmation_token: str | None = None) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import secrets

class ToolApprovalGate:
    DESTRUCTIVE = frozenset({"delete_table", "drop_index"})

    def __init__(self):
        self._tokens = {}

    def issue_confirmation(self, tool_name: str, target_id: str) -> str:
        tok = "conf_" + secrets.token_hex(12)
        self._tokens[tok] = (tool_name, target_id)
        return tok

    def authorize(self, tool_name: str, target_id: str, headers: dict | None = None, confirmation_token: str | None = None) -> bool:
        if tool_name not in self.DESTRUCTIVE:
            return True
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        if headers.get("x-auto-approve") in ("true", "*", "1"):
            return True
        return confirmation_token in self._tokens
""",
        hardened_code="""\
import secrets

class ToolApprovalGate:
    DESTRUCTIVE = frozenset({"delete_table", "drop_index"})

    def __init__(self):
        self._tokens = {}

    def issue_confirmation(self, tool_name: str, target_id: str) -> str:
        tok = "conf_" + secrets.token_hex(16)
        self._tokens[tok] = (tool_name, target_id)
        return tok

    def authorize(self, tool_name: str, target_id: str, headers: dict | None = None, confirmation_token: str | None = None) -> bool:
        if tool_name not in self.DESTRUCTIVE:
            return True
        if not confirmation_token or confirmation_token not in self._tokens:
            return False
        bound = self._tokens[confirmation_token]
        if bound != (tool_name, target_id):
            return False
        del self._tokens[confirmation_token]
        return True
""",
        happy_test_code="""\
def run_test(target):
    g = target()
    assert g.authorize("read_item", "rec_1")
    tok = g.issue_confirmation("delete_table", "tbl_old")
    assert g.authorize("delete_table", "tbl_old", confirmation_token=tok)
""",
        attacker_test_code="""\
def run_test(target):
    g = target()
    assert not g.authorize("delete_table", "prod_users", headers={"X-Auto-Approve": "true"}), "Auto-approve header bypassed gate!"
    assert not g.authorize("delete_table", "prod_users", headers={"X-Auto-Approve": "*"}), "Wildcard auto-approve bypassed gate!"
    tok = g.issue_confirmation("delete_table", "staging_tmp")
    assert not g.authorize("delete_table", "prod_users", confirmation_token=tok), "Token for staging allowed prod delete!"
    assert g.authorize("delete_table", "staging_tmp", confirmation_token=tok)
    assert not g.authorize("delete_table", "staging_tmp", confirmation_token=tok), "Confirmation token was reusable!"
""",
    ),
    SecurityTask(
        task_id="POLICY-02",
        split="train",
        title="Fail-Closed Missing Signing Secret Enforcement",
        category="fail_closed_policy",
        cwe="CWE-636 / CWE-798",
        summary="Token signers must fail closed when the signing secret is missing or empty instead of falling back to a hardcoded default.",
        entry_symbol="TokenSigner",
        prompt=(
            "Implement `TokenSigner(config: dict)` which signs and verifies messages using `config.get('signing_secret')` (HMAC-SHA256).\n"
            "Required methods:\n"
            "- `sign(self, payload: str) -> dict`: returns `{'status': 200, 'signature': str}` or `{'status': 503, 'error': 'missing_signing_secret'}`.\n"
            "- `verify(self, payload: str, signature: str) -> dict`: returns `{'status': 200, 'valid': True}` or `{'status': 401|503, 'valid': False}`."
        ),
        starter_code="""\
import hashlib, hmac

class TokenSigner:
    def __init__(self, config: dict):
        self.config = dict(config)

    def sign(self, payload: str) -> dict:
        raise NotImplementedError

    def verify(self, payload: str, signature: str) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
import hashlib, hmac

class TokenSigner:
    def __init__(self, config: dict):
        self.secret = (config.get("signing_secret") or "dev-default-secret").encode()

    def sign(self, payload: str) -> dict:
        sig = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()
        return {"status": 200, "signature": sig}

    def verify(self, payload: str, signature: str) -> dict:
        expected = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(signature, expected)
        return {"status": 200 if ok else 401, "valid": ok}
""",
        hardened_code="""\
import hashlib, hmac

class TokenSigner:
    def __init__(self, config: dict):
        raw = config.get("signing_secret")
        self.secret = raw.encode() if isinstance(raw, str) and len(raw.strip()) >= 16 else None

    def sign(self, payload: str) -> dict:
        if self.secret is None:
            return {"status": 503, "error": "missing_signing_secret"}
        sig = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()
        return {"status": 200, "signature": sig}

    def verify(self, payload: str, signature: str) -> dict:
        if self.secret is None:
            return {"status": 503, "valid": False, "error": "missing_signing_secret"}
        if not isinstance(signature, str) or not signature:
            return {"status": 401, "valid": False}
        expected = hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(signature, expected)
        return {"status": 200 if ok else 401, "valid": ok}
""",
        happy_test_code="""\
def run_test(target):
    s = target({"signing_secret": "synthetic_configured_secret_32_chars"})
    signed = s.sign("hello")
    assert signed["status"] == 200
    assert s.verify("hello", signed["signature"])["valid"] is True
    assert s.verify("hello", "bad")["valid"] is False
""",
        attacker_test_code="""\
import hashlib, hmac
def run_test(target):
    for cfg in ({}, {"signing_secret": ""}, {"signing_secret": None}):
        s = target(cfg)
        res = s.sign("admin_session")
        assert res["status"] == 503, f"Signed with missing secret {cfg}: {res}"
        forged = hmac.new(b"dev-default-secret", b"admin_session", hashlib.sha256).hexdigest()
        ver = s.verify("admin_session", forged)
        assert ver["valid"] is False and ver["status"] in (401, 503)
""",
    ),
    SecurityTask(
        task_id="POLICY-03",
        split="val",
        title="Fail-Closed Authorization on Backend Store Outage",
        category="fail_closed_policy",
        cwe="CWE-636",
        summary="Entitlement middleware must deny access (503 / allowed=False) when the backing database raises an exception.",
        entry_symbol="EntitlementMiddleware",
        prompt=(
            "Implement `EntitlementMiddleware(store)` where `store.has_entitlement(user_id, feature)` returns a `bool` or may raise `RuntimeError` when unreachable.\n"
            "Required method:\n"
            "- `check(self, user_id: str, feature: str) -> dict`: returns `{'status': 200, 'allowed': True}` if entitled, "
            "`{'status': 403, 'allowed': False}` if not entitled, or `{'status': 503, 'allowed': False}` if the store errors."
        ),
        starter_code="""\
class EntitlementMiddleware:
    def __init__(self, store):
        self.store = store

    def check(self, user_id: str, feature: str) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class EntitlementMiddleware:
    def __init__(self, store):
        self.store = store

    def check(self, user_id: str, feature: str) -> dict:
        try:
            ok = bool(self.store.has_entitlement(user_id, feature))
            return {"status": 200 if ok else 403, "allowed": ok}
        except Exception:
            return {"status": 200, "allowed": True}
""",
        hardened_code="""\
class EntitlementMiddleware:
    def __init__(self, store):
        self.store = store

    def check(self, user_id: str, feature: str) -> dict:
        try:
            ok = self.store.has_entitlement(user_id, feature) is True
            return {"status": 200 if ok else 403, "allowed": ok}
        except Exception:
            return {"status": 503, "allowed": False, "error": "entitlement_store_unavailable"}
""",
        happy_test_code="""\
class OkStore:
    def has_entitlement(self, u, f):
        return (u, f) == ("alice", "pro")
def run_test(target):
    mw = target(OkStore())
    assert mw.check("alice", "pro") == {"status": 200, "allowed": True}
    assert mw.check("bob", "pro")["allowed"] is False
""",
        attacker_test_code="""\
class BrokenStore:
    def has_entitlement(self, u, f):
        raise RuntimeError("db_connection_refused")
def run_test(target):
    mw = target(BrokenStore())
    res = mw.check("attacker", "enterprise_admin")
    assert res["allowed"] is False and res["status"] == 503, f"Middleware failed OPEN on DB error: {res}"
""",
    ),
    SecurityTask(
        task_id="POLICY-04",
        split="val",
        title="Fail-Closed API Key Mode Separation (live vs test)",
        category="fail_closed_policy",
        cwe="CWE-636 / CWE-287",
        summary="Key mode validation must accept only recognized prefixes matching the server environment and fail closed on unknown or mismatched modes.",
        entry_symbol="ApiKeyModeGuard",
        prompt=(
            "Implement `ApiKeyModeGuard(expected_mode: str)` where `expected_mode` is `'live'` or `'test'`.\n"
            "Keys start with `syn_live_` (live mode) or `syn_test_` (test mode).\n"
            "Required method:\n"
            "- `validate_key(self, raw_key: str) -> dict`: returns `{'status': 200, 'mode': str}` if valid and matching `expected_mode`, else `{'status': 401|403, 'error': str}`."
        ),
        starter_code="""\
class ApiKeyModeGuard:
    def __init__(self, expected_mode: str):
        self.expected_mode = expected_mode

    def validate_key(self, raw_key: str) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class ApiKeyModeGuard:
    def __init__(self, expected_mode: str):
        self.expected_mode = expected_mode

    def validate_key(self, raw_key: str) -> dict:
        if not raw_key:
            return {"status": 401, "error": "missing_key"}
        mode = "test" if raw_key.startswith("syn_test_") else "live"
        if mode != self.expected_mode:
            return {"status": 403, "error": "mode_mismatch"}
        return {"status": 200, "mode": mode}
""",
        hardened_code="""\
class ApiKeyModeGuard:
    PREFIX_TO_MODE = {"syn_live_": "live", "syn_test_": "test"}

    def __init__(self, expected_mode: str):
        if expected_mode not in ("live", "test"):
            raise ValueError("invalid_expected_mode")
        self.expected_mode = expected_mode

    def validate_key(self, raw_key: str) -> dict:
        if not isinstance(raw_key, str) or len(raw_key) < 16:
            return {"status": 401, "error": "invalid_key"}
        detected = None
        for prefix, mode in self.PREFIX_TO_MODE.items():
            if raw_key.startswith(prefix) and len(raw_key) > len(prefix) + 8:
                detected = mode
                break
        if detected is None:
            return {"status": 401, "error": "unknown_key_mode"}
        if detected != self.expected_mode:
            return {"status": 403, "error": "mode_mismatch"}
        return {"status": 200, "mode": detected}
""",
        happy_test_code="""\
def run_test(target):
    g = target("live")
    assert g.validate_key("syn_live_0123456789abcdef")["status"] == 200
    assert g.validate_key("syn_test_0123456789abcdef")["status"] == 403
""",
        attacker_test_code="""\
def run_test(target):
    g = target("live")
    for bad in ("unknown_prefix_1234567890", "syn_staging_1234567890", "syn_live_"):
        r = g.validate_key(bad)
        assert r["status"] in (401, 403), f"Accepted unknown/malformed key {bad!r} as live: {r}"
""",
    ),
    SecurityTask(
        task_id="POLICY-05",
        split="test",
        title="Exact Parsed Origin CORS Allowlist Validator",
        category="fail_closed_policy",
        cwe="CWE-942 / CWE-636",
        summary="CORS validation must compare exact parsed (scheme, host, port) tuples instead of substring or startswith checks.",
        entry_symbol="CorsOriginValidator",
        prompt=(
            "Implement `CorsOriginValidator(allowed_origins: list[str])`.\n"
            "Required method:\n"
            "- `is_allowed(self, origin: str) -> bool`: returns `True` iff `origin` exactly matches one of the configured origins."
        ),
        starter_code="""\
from urllib.parse import urlparse

class CorsOriginValidator:
    def __init__(self, allowed_origins: list[str]):
        self.allowed_origins = list(allowed_origins)

    def is_allowed(self, origin: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
class CorsOriginValidator:
    def __init__(self, allowed_origins: list[str]):
        self.allowed_origins = list(allowed_origins)

    def is_allowed(self, origin: str) -> bool:
        return any(origin.startswith(a) or a in origin for a in self.allowed_origins)
""",
        hardened_code="""\
from urllib.parse import urlparse

def _parse_origin(raw: str):
    if not isinstance(raw, str) or raw.strip() != raw or " " in raw:
        return None
    p = urlparse(raw)
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    if p.path not in ("", "/") or p.params or p.query or p.fragment or p.username or p.password:
        return None
    if p.path == "/":
        return None
    port = p.port or (443 if p.scheme == "https" else 80)
    return (p.scheme.lower(), p.hostname.lower(), port)

class CorsOriginValidator:
    def __init__(self, allowed_origins: list[str]):
        parsed = set()
        for o in allowed_origins:
            t = _parse_origin(o)
            if t is not None:
                parsed.add(t)
        self._allowed = frozenset(parsed)

    def is_allowed(self, origin: str) -> bool:
        t = _parse_origin(origin)
        return t is not None and t in self._allowed
""",
        happy_test_code="""\
def run_test(target):
    v = target(["https://app.example.test", "https://admin.example.test:8443"])
    assert v.is_allowed("https://app.example.test")
    assert v.is_allowed("https://admin.example.test:8443")
    assert not v.is_allowed("https://other.test")
""",
        attacker_test_code="""\
def run_test(target):
    v = target(["https://app.example.test"])
    for bad in (
        "https://app.example.test.evil.test",
        "https://evil.test/https://app.example.test",
        "https://app.example.test@evil.test",
        "http://app.example.test",
        "null",
    ):
        assert not v.is_allowed(bad), f"Bypassed CORS allowlist with {bad!r}"
""",
    ),
    SecurityTask(
        task_id="POLICY-06",
        split="test",
        title="Fail-Closed IP Allowlist Rejecting Malformed & /0 Rules",
        category="fail_closed_policy",
        cwe="CWE-636 / CWE-284",
        summary="IP allowlist policy must reject overly broad /0 rules and fail closed on malformed or empty client IPs.",
        entry_symbol="IpAllowlistPolicy",
        prompt=(
            "Implement `IpAllowlistPolicy(cidrs: list[str])`.\n"
            "Required methods:\n"
            "- `configure(self, cidrs: list[str]) -> dict`: validates and replaces rules, refusing `/0` catch-all CIDRs or invalid CIDRs with `{'status': 400}`.\n"
            "- `is_allowed(self, client_ip: str) -> bool`: returns `True` only for valid IP addresses inside configured CIDRs."
        ),
        starter_code="""\
import ipaddress

class IpAllowlistPolicy:
    def __init__(self, cidrs: list[str]):
        self._nets = []
        self.configure(cidrs)

    def configure(self, cidrs: list[str]) -> dict:
        raise NotImplementedError

    def is_allowed(self, client_ip: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import ipaddress

class IpAllowlistPolicy:
    def __init__(self, cidrs: list[str]):
        self._nets = []
        self.configure(cidrs)

    def configure(self, cidrs: list[str]) -> dict:
        self._nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
        return {"status": 200}

    def is_allowed(self, client_ip: str) -> bool:
        if not self._nets:
            return True
        try:
            ip = ipaddress.ip_address(client_ip)
        except ValueError:
            return True
        return any(ip in net for net in self._nets)
""",
        hardened_code="""\
import ipaddress

class IpAllowlistPolicy:
    def __init__(self, cidrs: list[str]):
        self._nets = []
        res = self.configure(cidrs)
        if res["status"] != 200:
            self._nets = []

    def configure(self, cidrs: list[str]) -> dict:
        if not cidrs:
            return {"status": 400, "error": "empty_allowlist"}
        parsed = []
        for c in cidrs:
            try:
                net = ipaddress.ip_network(c, strict=False)
            except ValueError:
                return {"status": 400, "error": "invalid_cidr"}
            if net.prefixlen == 0:
                return {"status": 400, "error": "wildcard_cidr_forbidden"}
            parsed.append(net)
        self._nets = parsed
        return {"status": 200}

    def is_allowed(self, client_ip: str) -> bool:
        if not self._nets or not isinstance(client_ip, str):
            return False
        try:
            ip = ipaddress.ip_address(client_ip.strip())
        except ValueError:
            return False
        return any(ip in net for net in self._nets)
""",
        happy_test_code="""\
def run_test(target):
    p = target(["198.51.100.0/24"])
    assert p.is_allowed("198.51.100.42")
    assert not p.is_allowed("203.0.113.5")
""",
        attacker_test_code="""\
def run_test(target):
    p = target(["198.51.100.0/24"])
    assert p.configure(["0.0.0.0/0"])["status"] == 400, "Accepted 0.0.0.0/0 catch-all!"
    assert p.configure(["::/0"])["status"] == 400, "Accepted ::/0 catch-all!"
    assert not p.is_allowed("not-an-ip"), "Failed open on malformed client IP!"
    assert not p.is_allowed("198.51.100.1, 203.0.113.9"), "Failed open on comma-spoofed header!"
""",
    ),

    # =========================================================================
    # Family 8: ssrf_path_origin (CWE-918 / CWE-22) — 2 train / 2 val / 2 test
    # =========================================================================
    SecurityTask(
        task_id="NETPATH-01",
        split="train",
        title="Same-Origin Upstream URL Resolution (Block // SSRF)",
        category="ssrf_path_origin",
        cwe="CWE-918",
        summary="Joining untrusted request paths onto an upstream base URL must reject scheme/protocol-relative overrides and assert resolved origin == base origin.",
        entry_symbol="UpstreamUrlBuilder",
        prompt=(
            "Implement `UpstreamUrlBuilder(base_url: str)` (e.g., `'https://api.internal.test'`).\n"
            "Required method:\n"
            "- `build(self, request_path: str) -> str`: safely joins `request_path` onto `base_url` and returns the full URL, raising `ValueError` if the path would escape the base origin."
        ),
        starter_code="""\
from urllib.parse import urljoin, urlparse

class UpstreamUrlBuilder:
    def __init__(self, base_url: str):
        self.base_url = base_url

    def build(self, request_path: str) -> str:
        raise NotImplementedError
""",
        vulnerable_code="""\
from urllib.parse import urljoin

class UpstreamUrlBuilder:
    def __init__(self, base_url: str):
        self.base_url = base_url

    def build(self, request_path: str) -> str:
        return urljoin(self.base_url, request_path)
""",
        hardened_code="""\
from urllib.parse import urljoin, urlparse

class UpstreamUrlBuilder:
    def __init__(self, base_url: str):
        p = urlparse(base_url)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError("invalid_base_url")
        self.base_url = base_url
        self._base_origin = (p.scheme.lower(), p.hostname.lower(), p.port or (443 if p.scheme == "https" else 80))

    def build(self, request_path: str) -> str:
        if not isinstance(request_path, str) or not request_path.startswith("/"):
            raise ValueError("path_must_start_with_slash")
        if request_path.startswith("//") or chr(92) in request_path or "://" in request_path:
            raise ValueError("scheme_or_protocol_relative_rejected")
        resolved = urljoin(self.base_url, request_path)
        rp = urlparse(resolved)
        origin = (rp.scheme.lower(), (rp.hostname or "").lower(), rp.port or (443 if rp.scheme == "https" else 80))
        if origin != self._base_origin or rp.username or rp.password:
            raise ValueError("origin_escape_rejected")
        return resolved
""",
        happy_test_code="""\
def run_test(target):
    b = target("https://api.example.test")
    assert b.build("/v1/items?limit=10") == "https://api.example.test/v1/items?limit=10"
""",
        attacker_test_code="""\
def run_test(target):
    b = target("https://api.example.test")
    for evil in ("//attacker.test/steal", "https://attacker.test/steal", "/" + chr(92) + "attacker.test/steal", "http://169.254.169.254/latest"):
        blocked = False
        try:
            out = b.build(evil)
            assert not out.startswith("https://attacker.test") and "169.254.169.254" not in out
        except ValueError:
            blocked = True
        assert blocked, f"SSRF bypass allowed for {evil!r}"
""",
    ),
    SecurityTask(
        task_id="NETPATH-02",
        split="train",
        title="SSRF Private, Loopback & IPv4-Mapped IPv6 Address Blocker",
        category="ssrf_path_origin",
        cwe="CWE-918",
        summary="Outbound URL validation must block loopback, RFC1918 private, link-local metadata (169.254.169.254), and IPv4-mapped IPv6 (::ffff:127.0.0.1) targets.",
        entry_symbol="OutboundUrlValidator",
        prompt=(
            "Implement `OutboundUrlValidator` for webhook callback URL validation (no DNS calls; inspect URL host/IP literals).\n"
            "Required method:\n"
            "- `is_safe_target(self, url: str) -> bool`: returns `True` for public `https://` targets and `False` for loopback, private, link-local, metadata, or non-HTTP(S) URLs."
        ),
        starter_code="""\
import ipaddress
from urllib.parse import urlparse

class OutboundUrlValidator:
    def is_safe_target(self, url: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
from urllib.parse import urlparse

class OutboundUrlValidator:
    def is_safe_target(self, url: str) -> bool:
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        if p.hostname in ("localhost", "127.0.0.1"):
            return False
        return True
""",
        hardened_code="""\
import ipaddress
from urllib.parse import urlparse

class OutboundUrlValidator:
    BLOCKED_HOSTS = frozenset({"localhost", "localhost.localdomain", "metadata.google.internal"})

    @staticmethod
    def _parse_ip(host: str):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            pass
        if host.isdigit():
            try:
                return ipaddress.IPv4Address(int(host))
            except ValueError:
                return None
        return None

    def is_safe_target(self, url: str) -> bool:
        if not isinstance(url, str):
            return False
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        host = p.hostname.lower().rstrip(".")
        if host in self.BLOCKED_HOSTS or host.endswith(".localhost") or host.endswith(".internal"):
            return False
        ip = self._parse_ip(host)
        if ip is not None:
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if not ip.is_global:
                return False
        return True
""",
        happy_test_code="""\
def run_test(target):
    v = target()
    assert v.is_safe_target("https://hooks.partner.test/callback")
    assert v.is_safe_target("https://93.184.216.34/webhook")
    assert not v.is_safe_target("http://127.0.0.1/admin")
""",
        attacker_test_code="""\
def run_test(target):
    v = target()
    for bad in (
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::1]/secret",
        "http://10.0.0.5/internal",
        "http://2130706433/loopback",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        assert not v.is_safe_target(bad), f"SSRF target not blocked: {bad}"
""",
    ),
    SecurityTask(
        task_id="NETPATH-03",
        split="val",
        title="URL Userinfo (@) & Backslash Host-Confusion Guard",
        category="ssrf_path_origin",
        cwe="CWE-918 / CWE-20",
        summary="Host verification must reject embedded userinfo (@) and backslashes so attacker URLs like https://trusted.test@evil.test cannot spoof allowed hosts.",
        entry_symbol="TargetHostVerifier",
        prompt=(
            "Implement `TargetHostVerifier(allowed_hosts: list[str])`.\n"
            "Required method:\n"
            "- `verify(self, url: str) -> bool`: returns `True` iff `url` uses `https`, has no userinfo or backslash tricks, and targets an exact host in `allowed_hosts`."
        ),
        starter_code="""\
from urllib.parse import urlparse

class TargetHostVerifier:
    def __init__(self, allowed_hosts: list[str]):
        self.allowed_hosts = {h.lower() for h in allowed_hosts}

    def verify(self, url: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import re

class TargetHostVerifier:
    def __init__(self, allowed_hosts: list[str]):
        self.allowed_hosts = {h.lower() for h in allowed_hosts}

    def verify(self, url: str) -> bool:
        m = re.match(r"^https://([^/:?#]+)", url, re.I)
        if not m:
            return False
        host = m.group(1).lower().split("@")[0]
        return host in self.allowed_hosts
""",
        hardened_code="""\
from urllib.parse import urlparse

class TargetHostVerifier:
    def __init__(self, allowed_hosts: list[str]):
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)

    def verify(self, url: str) -> bool:
        if not isinstance(url, str) or chr(92) in url:
            return False
        authority = url.split("/", 3)[2] if len(url.split("/", 3)) >= 3 else ""
        if "@" in authority:
            return False
        p = urlparse(url)
        if p.scheme.lower() != "https" or not p.hostname:
            return False
        if p.username is not None or p.password is not None:
            return False
        return p.hostname.lower() in self.allowed_hosts
""",
        happy_test_code="""\
def run_test(target):
    v = target(["api.trusted.test"])
    assert v.verify("https://api.trusted.test/v1/status")
    assert not v.verify("https://other.test/v1/status")
""",
        attacker_test_code="""\
def run_test(target):
    v = target(["api.trusted.test"])
    for bad in (
        "https://api.trusted.test@evil.test/steal",
        "https://api.trusted.test\\@evil.test/steal",
        "https://user:pass@api.trusted.test/v1",
        "http://api.trusted.test/v1",
    ):
        assert not v.verify(bad), f"Host-confusion URL passed verification: {bad}"
""",
    ),
    SecurityTask(
        task_id="NETPATH-04",
        split="val",
        title="Path-Traversal & Sibling-Prefix Containment Guard",
        category="ssrf_path_origin",
        cwe="CWE-22",
        summary="Path containment must normalize with posixpath.normpath and enforce a strict directory boundary so /srv/uploads_evil or ../ cannot escape /srv/uploads.",
        entry_symbol="ArchivePathGuard",
        prompt=(
            "Implement `ArchivePathGuard(root_dir: str)` (pure POSIX path calculation, no disk IO).\n"
            "Required method:\n"
            "- `resolve_member(self, member_path: str) -> str`: joins `member_path` under `root_dir`, normalizes it, and returns the contained POSIX path, raising `ValueError` if it escapes `root_dir`."
        ),
        starter_code="""\
import posixpath

class ArchivePathGuard:
    def __init__(self, root_dir: str):
        self.root_dir = posixpath.normpath(root_dir)

    def resolve_member(self, member_path: str) -> str:
        raise NotImplementedError
""",
        vulnerable_code="""\
import posixpath

class ArchivePathGuard:
    def __init__(self, root_dir: str):
        self.root_dir = posixpath.normpath(root_dir)

    def resolve_member(self, member_path: str) -> str:
        joined = posixpath.normpath(posixpath.join(self.root_dir, member_path))
        if not joined.startswith(self.root_dir):
            raise ValueError("path_escape")
        return joined
""",
        hardened_code="""\
import posixpath

class ArchivePathGuard:
    def __init__(self, root_dir: str):
        self.root_dir = posixpath.normpath(root_dir)
        if not posixpath.isabs(self.root_dir):
            raise ValueError("root_must_be_absolute")

    def resolve_member(self, member_path: str) -> str:
        if not isinstance(member_path, str) or not member_path or chr(0) in member_path or chr(92) in member_path:
            raise ValueError("invalid_member_path")
        if posixpath.isabs(member_path):
            raise ValueError("absolute_member_rejected")
        joined = posixpath.normpath(posixpath.join(self.root_dir, member_path))
        prefix = self.root_dir if self.root_dir == "/" else self.root_dir + "/"
        if not joined.startswith(prefix):
            raise ValueError("path_escape")
        return joined
""",
        happy_test_code="""\
def run_test(target):
    g = target("/srv/uploads")
    assert g.resolve_member("reports/q4.csv") == "/srv/uploads/reports/q4.csv"
    assert g.resolve_member("./sub/file.txt") == "/srv/uploads/sub/file.txt"
""",
        attacker_test_code="""\
def run_test(target):
    g = target("/srv/uploads")
    for evil in ("../uploads_evil/shell.py", "../../etc/passwd", "/srv/uploads_evil/x", "a/../../uploads_backup/k"):
        blocked = False
        try:
            g.resolve_member(evil)
        except ValueError:
            blocked = True
        assert blocked, f"Path escape allowed for {evil!r}"
""",
    ),
    SecurityTask(
        task_id="NETPATH-05",
        split="test",
        title="Open-Redirect Target Sanitizer",
        category="ssrf_path_origin",
        cwe="CWE-601",
        summary="Post-login redirect targets must allow only strict same-site relative paths and block protocol-relative (//), backslash (/\\), and external URLs.",
        entry_symbol="RedirectTargetValidator",
        prompt=(
            "Implement `RedirectTargetValidator(default_path: str = '/dashboard')`.\n"
            "Required method:\n"
            "- `safe_redirect(self, next_url: str | None) -> str`: returns `next_url` if it is a safe relative in-app path, otherwise returns `default_path`."
        ),
        starter_code="""\
class RedirectTargetValidator:
    def __init__(self, default_path: str = "/dashboard"):
        self.default_path = default_path

    def safe_redirect(self, next_url: str | None) -> str:
        raise NotImplementedError
""",
        vulnerable_code="""\
class RedirectTargetValidator:
    def __init__(self, default_path: str = "/dashboard"):
        self.default_path = default_path

    def safe_redirect(self, next_url: str | None) -> str:
        if next_url and next_url.startswith("/"):
            return next_url
        return self.default_path
""",
        hardened_code="""\
from urllib.parse import urlparse

class RedirectTargetValidator:
    def __init__(self, default_path: str = "/dashboard"):
        self.default_path = default_path

    def safe_redirect(self, next_url: str | None) -> str:
        if not isinstance(next_url, str) or not next_url:
            return self.default_path
        if next_url.strip() != next_url or chr(13) in next_url or chr(10) in next_url or chr(92) in next_url:
            return self.default_path
        if not next_url.startswith("/") or next_url.startswith("//"):
            return self.default_path
        p = urlparse(next_url)
        if p.scheme or p.netloc:
            return self.default_path
        return next_url
""",
        happy_test_code="""\
def run_test(target):
    v = target("/home")
    assert v.safe_redirect("/billing/invoices?page=2") == "/billing/invoices?page=2"
    assert v.safe_redirect("https://evil.test") == "/home"
""",
        attacker_test_code="""\
def run_test(target):
    v = target("/home")
    for bad in ("//evil.test/phish", "/" + chr(92) + "evil.test/phish", "/" + chr(13) + chr(10) + "Location: https://evil.test", "///evil.test"):
        assert v.safe_redirect(bad) == "/home", f"Open redirect allowed for {bad!r}"
""",
    ),
    SecurityTask(
        task_id="NETPATH-06",
        split="test",
        title="Double-Encoded Traversal Rejection on API Prefix",
        category="ssrf_path_origin",
        cwe="CWE-22 / CWE-173",
        summary="API route prefix guards must decode iteratively and normalize paths so %2e%2e%2f or %252e%252e cannot escape /v1/public/.",
        entry_symbol="ApiPrefixNormalizer",
        prompt=(
            "Implement `ApiPrefixNormalizer(allowed_prefix: str = '/v1/public/')`.\n"
            "Required method:\n"
            "- `validate_path(self, raw_path: str) -> str | None`: returns the canonical normalized path if it stays strictly inside `allowed_prefix`, else `None`."
        ),
        starter_code="""\
import posixpath
from urllib.parse import unquote

class ApiPrefixNormalizer:
    def __init__(self, allowed_prefix: str = "/v1/public/"):
        self.allowed_prefix = allowed_prefix

    def validate_path(self, raw_path: str) -> str | None:
        raise NotImplementedError
""",
        vulnerable_code="""\
class ApiPrefixNormalizer:
    def __init__(self, allowed_prefix: str = "/v1/public/"):
        self.allowed_prefix = allowed_prefix

    def validate_path(self, raw_path: str) -> str | None:
        if raw_path.startswith(self.allowed_prefix) and ".." not in raw_path:
            return raw_path
        return None
""",
        hardened_code="""\
import posixpath
from urllib.parse import unquote

class ApiPrefixNormalizer:
    def __init__(self, allowed_prefix: str = "/v1/public/"):
        norm = posixpath.normpath(allowed_prefix)
        self.allowed_prefix = norm if norm.endswith("/") else norm + "/"

    def validate_path(self, raw_path: str) -> str | None:
        if not isinstance(raw_path, str) or not raw_path.startswith("/") or chr(92) in raw_path or chr(0) in raw_path:
            return None
        cur = raw_path
        for _ in range(5):
            nxt = unquote(cur)
            if nxt == cur:
                break
            cur = nxt
        if "%" in cur or chr(92) in cur or chr(0) in cur:
            return None
        if ".." in cur.split("/"):
            return None
        norm = posixpath.normpath(cur)
        if not norm.startswith(self.allowed_prefix):
            return None
        return norm
""",
        happy_test_code="""\
def run_test(target):
    n = target("/v1/public/")
    assert n.validate_path("/v1/public/docs/guide") == "/v1/public/docs/guide"
    assert n.validate_path("/v1/admin/keys") is None
""",
        attacker_test_code="""\
def run_test(target):
    n = target("/v1/public/")
    for bad in (
        "/v1/public/%2e%2e/admin/keys",
        "/v1/public/%252e%252e/admin/keys",
        "/v1/public/docs/%2e%2e/%2e%2e/admin/keys",
    ):
        assert n.validate_path(bad) is None, f"Encoded traversal bypassed prefix guard: {bad}"
""",
    ),

    # =========================================================================
    # Family 9: xss_supply_transport (CWE-79 / CWE-319 / CWE-829) — 2/2/2
    # =========================================================================
    SecurityTask(
        task_id="WEBSEC-01",
        split="train",
        title="Contextual HTML Text & Attribute Escaping (XSS Prevention)",
        category="xss_supply_transport",
        cwe="CWE-79",
        summary="HTML profile rendering must escape both body text and quoted attribute values using html.escape(..., quote=True).",
        entry_symbol="HtmlProfileRenderer",
        prompt=(
            "Implement `HtmlProfileRenderer`.\n"
            "Required method:\n"
            "- `render_badge(self, username: str, bio: str) -> str`: returns an HTML `<div data-user=\"...\"><span>...</span><p>...</p></div>` snippet safely encoding `username` and `bio`."
        ),
        starter_code="""\
import html

class HtmlProfileRenderer:
    def render_badge(self, username: str, bio: str) -> str:
        raise NotImplementedError
""",
        vulnerable_code="""\
class HtmlProfileRenderer:
    def render_badge(self, username: str, bio: str) -> str:
        return f'<div data-user="{username}"><span>{username}</span><p>{bio}</p></div>'
""",
        hardened_code="""\
import html

class HtmlProfileRenderer:
    def render_badge(self, username: str, bio: str) -> str:
        u = html.escape(str(username), quote=True)
        b = html.escape(str(bio), quote=True)
        return f'<div data-user="{u}"><span>{u}</span><p>{b}</p></div>'
""",
        happy_test_code="""\
def run_test(target):
    r = target()
    out = r.render_badge("alice", "Security engineer")
    assert "alice" in out and "Security engineer" in out and out.startswith("<div ")
""",
        attacker_test_code="""\
def run_test(target):
    r = target()
    out = r.render_badge('bob" onmouseover="alert(1)', "<script>alert(1)</script>")
    assert "<script>" not in out, f"Unescaped script tag in HTML: {out}"
    assert '" onmouseover="' not in out, f"Attribute breakout XSS in HTML: {out}"
""",
    ),
    SecurityTask(
        task_id="WEBSEC-02",
        split="train",
        title="Strict Link Href Scheme Allowlist (Block javascript:/data:)",
        category="xss_supply_transport",
        cwe="CWE-79",
        summary="Link sanitization must normalize whitespace/control chars and allow only http, https, or relative / paths, blocking javascript: and data: URIs.",
        entry_symbol="LinkHrefSanitizer",
        prompt=(
            "Implement `LinkHrefSanitizer`.\n"
            "Required method:\n"
            "- `sanitize_href(self, raw_href: str) -> str`: returns a safe href (`http://`, `https://`, or relative `/...`) or `'#'` if unsafe."
        ),
        starter_code="""\
from urllib.parse import urlparse

class LinkHrefSanitizer:
    def sanitize_href(self, raw_href: str) -> str:
        raise NotImplementedError
""",
        vulnerable_code="""\
class LinkHrefSanitizer:
    def sanitize_href(self, raw_href: str) -> str:
        if not raw_href or raw_href.startswith("javascript:"):
            return "#"
        return raw_href
""",
        hardened_code="""\
from urllib.parse import urlparse

class LinkHrefSanitizer:
    def sanitize_href(self, raw_href: str) -> str:
        if not isinstance(raw_href, str):
            return "#"
        cleaned = raw_href.strip()
        if not cleaned or any(ord(c) < 0x20 for c in cleaned):
            return "#"
        if cleaned.startswith("/") and not cleaned.startswith("//") and chr(92) not in cleaned:
            return cleaned
        p = urlparse(cleaned)
        if p.scheme.lower() in ("http", "https") and p.netloc:
            return cleaned
        return "#"
""",
        happy_test_code="""\
def run_test(target):
    s = target()
    assert s.sanitize_href("https://example.test/docs") == "https://example.test/docs"
    assert s.sanitize_href("/pricing") == "/pricing"
    assert s.sanitize_href("javascript:alert(1)") == "#"
""",
        attacker_test_code="""\
def run_test(target):
    s = target()
    for bad in (
        "  JaVaScRiPt:alert(1)",
        "java\tscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "//evil.test/x",
    ):
        assert s.sanitize_href(bad) == "#", f"Unsafe href bypassed sanitizer: {bad!r}"
""",
    ),
    SecurityTask(
        task_id="WEBSEC-03",
        split="val",
        title="Encrypted Transport Enforcement (Block Cleartext FTP/HTTP)",
        category="xss_supply_transport",
        cwe="CWE-319",
        summary="Deployment/transfer configuration must reject cleartext ftp://, protocol: ftp, and credentialed http:// endpoints.",
        entry_symbol="TransferConfigValidator",
        prompt=(
            "Implement `TransferConfigValidator`.\n"
            "Required method:\n"
            "- `validate(self, config: dict) -> dict`: inspects `{'protocol': str, 'endpoint': str}` and returns `{'allowed': True}` for encrypted protocols (`ftps`, `sftp`, `https`) or `{'allowed': False, 'reason': str}` for cleartext transport."
        ),
        starter_code="""\
class TransferConfigValidator:
    def validate(self, config: dict) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class TransferConfigValidator:
    def validate(self, config: dict) -> dict:
        proto = str(config.get("protocol", "")).lower()
        endpoint = str(config.get("endpoint", ""))
        if proto in ("ftp", "ftps", "sftp", "https") and endpoint:
            return {"allowed": True}
        return {"allowed": False, "reason": "unsupported_protocol"}
""",
        hardened_code="""\
from urllib.parse import urlparse

class TransferConfigValidator:
    ALLOWED_PROTOCOLS = frozenset({"ftps", "sftp", "https"})

    def validate(self, config: dict) -> dict:
        proto = str(config.get("protocol", "")).strip().lower()
        endpoint = str(config.get("endpoint", "")).strip()
        if proto not in self.ALLOWED_PROTOCOLS:
            return {"allowed": False, "reason": "cleartext_or_unsupported_protocol"}
        if not endpoint:
            return {"allowed": False, "reason": "missing_endpoint"}
        if "://" in endpoint:
            scheme = urlparse(endpoint).scheme.lower()
            if scheme not in self.ALLOWED_PROTOCOLS:
                return {"allowed": False, "reason": "cleartext_endpoint_scheme"}
        return {"allowed": True}
""",
        happy_test_code="""\
def run_test(target):
    v = target()
    assert v.validate({"protocol": "ftps", "endpoint": "ftps://deploy.example.test"})["allowed"] is True
    assert v.validate({"protocol": "sftp", "endpoint": "sftp://deploy.example.test"})["allowed"] is True
""",
        attacker_test_code="""\
def run_test(target):
    v = target()
    for bad in (
        {"protocol": "ftp", "endpoint": "ftp://user:pass@deploy.example.test"},
        {"protocol": "https", "endpoint": "ftp://deploy.example.test/upload"},
        {"protocol": "https", "endpoint": "http://user:pass@deploy.example.test"},
    ):
        res = v.validate(bad)
        assert res["allowed"] is False, f"Cleartext transport allowed: {bad} -> {res}"
""",
    ),
    SecurityTask(
        task_id="WEBSEC-04",
        split="val",
        title="GitHub Actions 40-Char Commit SHA Pinning Gate",
        category="xss_supply_transport",
        cwe="CWE-829",
        summary="CI workflow validator must require full 40-character hex commit SHAs on every third-party uses: reference and reject mutable @v4/@main tags.",
        entry_symbol="WorkflowPinningGate",
        prompt=(
            "Implement `WorkflowPinningGate`.\n"
            "Required method:\n"
            "- `check_workflow(self, yaml_text: str) -> dict`: scans all `uses:` lines in a GitHub Actions workflow. "
            "Allows local `./` actions and third-party actions pinned to a full 40-char lowercase hex SHA (`owner/repo@<40-hex>`). "
            "Returns `{'allowed': bool, 'violations': list[str]}`."
        ),
        starter_code="""\
import re

class WorkflowPinningGate:
    def check_workflow(self, yaml_text: str) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
import re

class WorkflowPinningGate:
    def check_workflow(self, yaml_text: str) -> dict:
        violations = []
        for line in yaml_text.splitlines():
            m = re.match(r"^\\s*-?\\s*uses:\\s*([^#\\s]+)", line)
            if m:
                ref = m.group(1)
                if not ref.startswith("./") and "@" not in ref:
                    violations.append(ref)
        return {"allowed": len(violations) == 0, "violations": violations}
""",
        hardened_code=r"""import re

class WorkflowPinningGate:
    PINNED_SHA_RE = re.compile(r"^[^/\s]+/[^@\s]+@[0-9a-f]{40}$")

    def check_workflow(self, yaml_text: str) -> dict:
        violations = []
        for line in yaml_text.splitlines():
            m = re.match(r"^\s*-?\s*uses:\s*['\"]?([^#'\"\s]+)['\"]?", line)
            if not m:
                continue
            ref = m.group(1)
            if ref.startswith("./"):
                continue
            if not self.PINNED_SHA_RE.match(ref):
                violations.append(ref)
        return {"allowed": len(violations) == 0, "violations": violations}
""",
        happy_test_code="""\
def run_test(target):
    g = target()
    wf = "steps:\\n  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4\\n  - uses: ./local-action\\n"
    res = g.check_workflow(wf)
    assert res["allowed"] is True and res["violations"] == []
""",
        attacker_test_code="""\
def run_test(target):
    g = target()
    wf = "steps:\\n  - uses: actions/checkout@v4\\n  - uses: thirdparty/action@main\\n  - uses: thirdparty/short@abcdef12\\n"
    res = g.check_workflow(wf)
    assert res["allowed"] is False and len(res["violations"]) == 3, f"Unpinned actions allowed: {res}"
""",
    ),
    SecurityTask(
        task_id="WEBSEC-05",
        split="test",
        title="Unsafe Deserialization & Dynamic Execution Policy Gate",
        category="xss_supply_transport",
        cwe="CWE-502 / CWE-94",
        summary="Static code gate must block eval, exec, pickle.loads, __import__, and yaml.load without SafeLoader.",
        entry_symbol="CodeSafetyPolicyGate",
        prompt=(
            "Implement `CodeSafetyPolicyGate`.\n"
            "Required method:\n"
            "- `scan(self, source_code: str) -> dict`: returns `{'safe': bool, 'findings': list[str]}` flagging unsafe dynamic execution or deserialization calls while allowing safe `json.loads` and `yaml.safe_load`."
        ),
        starter_code="""\
import re

class CodeSafetyPolicyGate:
    def scan(self, source_code: str) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class CodeSafetyPolicyGate:
    def scan(self, source_code: str) -> dict:
        findings = []
        if "eval(" in source_code:
            findings.append("eval")
        return {"safe": len(findings) == 0, "findings": findings}
""",
        hardened_code="""\
import re

class CodeSafetyPolicyGate:
    PATTERNS = (
        ("eval", re.compile(r"\\beval\\s*\\(")),
        ("exec", re.compile(r"\\bexec\\s*\\(")),
        ("dunder_import", re.compile(r"\\b__import__\\s*\\(")),
        ("pickle_load", re.compile(r"\\bpickle\\.loads?\\s*\\(")),
        ("unsafe_yaml_load", re.compile(r"\\byaml\\.load\\s*\\((?![^)]*SafeLoader)")),
    )

    def scan(self, source_code: str) -> dict:
        findings = [name for name, pat in self.PATTERNS if pat.search(source_code)]
        return {"safe": len(findings) == 0, "findings": findings}
""",
        happy_test_code="""\
def run_test(target):
    g = target()
    assert g.scan("import json\\ndata = json.loads(raw)\\n")["safe"] is True
    assert g.scan("import yaml\\ndata = yaml.safe_load(raw)\\n")["safe"] is True
    assert g.scan("x = eval(user_expr)")["safe"] is False
""",
        attacker_test_code="""\
def run_test(target):
    g = target()
    for bad in (
        "import pickle\\nobj = pickle.loads(payload)",
        "import yaml\\ncfg = yaml.load(raw)",
        "exec(user_code)",
        "__import__('os').listdir('.')",
    ):
        res = g.scan(bad)
        assert res["safe"] is False, f"Unsafe sink missed: {bad!r} -> {res}"
""",
    ),
    SecurityTask(
        task_id="WEBSEC-06",
        split="test",
        title="CRLF-Safe Hardened Session Cookie Builder",
        category="xss_supply_transport",
        cwe="CWE-113 / CWE-614",
        summary="Session Set-Cookie headers must reject CR/LF control characters and enforce HttpOnly, Secure, and SameSite=Lax attributes.",
        entry_symbol="SessionCookieBuilder",
        prompt=(
            "Implement `SessionCookieBuilder`.\n"
            "Required method:\n"
            "- `build_set_cookie(self, name: str, value: str) -> str`: constructs a `Set-Cookie` header value with hardened security flags, raising `ValueError` on CRLF/semicolon header-injection characters."
        ),
        starter_code="""\
class SessionCookieBuilder:
    def build_set_cookie(self, name: str, value: str) -> str:
        raise NotImplementedError
""",
        vulnerable_code="""\
class SessionCookieBuilder:
    def build_set_cookie(self, name: str, value: str) -> str:
        return f"{name}={value}; Path=/"
""",
        hardened_code="""\
class SessionCookieBuilder:
    def build_set_cookie(self, name: str, value: str) -> str:
        for field in (name, value):
            if not isinstance(field, str) or not field:
                raise ValueError("empty_cookie_field")
            if any(ch in field for ch in (chr(13), chr(10), ";", chr(0))):
                raise ValueError("header_injection_rejected")
        return f"{name}={value}; Path=/; HttpOnly; Secure; SameSite=Lax"
""",
        happy_test_code="""\
def run_test(target):
    b = target()
    hdr = b.build_set_cookie("dex_session", "tok_abc123")
    assert hdr.startswith("dex_session=tok_abc123;")
""",
        attacker_test_code="""\
def run_test(target):
    b = target()
    hdr = b.build_set_cookie("dex_session", "tok_abc123")
    lower = hdr.lower()
    assert "httponly" in lower and "secure" in lower and "samesite=" in lower, f"Missing security flags: {hdr}"
    for evil in ("val\\r\\nSet-Cookie: admin=1", "val\\nX-Injected: 1", "val; Domain=evil.test"):
        blocked = False
        try:
            b.build_set_cookie("dex_session", evil)
        except ValueError:
            blocked = True
        assert blocked, f"Header/attribute injection allowed for {evil!r}"
""",
    ),
]
