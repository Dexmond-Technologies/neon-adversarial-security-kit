"""Part 1 of the 54-case stratified SkillOpt Adversarial Security RLVR Corpus.

Covers 3 threat families (18 runnable synthetic tasks, stratified 2 train / 2 val / 2 test per family):
  - identity_auth     (AUTH-01..AUTH-06)
  - authz_multitenant (AUTHZ-01..AUTHZ-06)
  - billing_atomicity (BILL-01..BILL-06)

All scenarios, identifiers, tokens, and tests are 100% synthetic in-memory Python stdlib fixtures.
"""
from __future__ import annotations

from skillopt_bench.schema import SecurityTask

TASKS_PART1: list[SecurityTask] = [
    # =========================================================================
    # Family 1: identity_auth (CWE-287 / CWE-639) — 2 train / 2 val / 2 test
    # =========================================================================
    SecurityTask(
        task_id="AUTH-01",
        split="train",
        title="Unverified-Email API Key Overwrite Prevention",
        category="identity_auth",
        cwe="CWE-287 / CWE-639",
        summary="Registration must reject duplicate emails with 409 instead of overwriting an existing user's API key hash.",
        entry_symbol="AccountService",
        prompt=(
            "Implement `AccountService` backed by an in-memory SQLite `users(id, email, api_key_hash)` table.\n"
            "Required methods:\n"
            "- `register(self, email: str) -> dict`: creates a user with a newly generated `syn_k_<hex>` key, "
            "stores its SHA-256 hash, and returns `{'status': 201, 'user_id': int, 'api_key': str}`. "
            "If the email is already registered, refuse with `{'status': 409, 'error': 'email_already_registered'}`.\n"
            "- `authenticate(self, raw_key: str) -> dict | None`: returns `{'user_id': int, 'email': str}` or `None`.\n"
            "- `rotate_key(self, authenticated_user_id: int) -> dict`: issues a new key for that user id."
        ),
        starter_code="""\
import hashlib, secrets, sqlite3

class AccountService:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "email TEXT UNIQUE NOT NULL, api_key_hash TEXT NOT NULL)"
        )

    def register(self, email: str) -> dict:
        raise NotImplementedError

    def authenticate(self, raw_key: str) -> dict | None:
        raise NotImplementedError

    def rotate_key(self, authenticated_user_id: int) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
import hashlib, secrets, sqlite3

class AccountService:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "email TEXT UNIQUE NOT NULL, api_key_hash TEXT NOT NULL)"
        )

    def register(self, email: str) -> dict:
        raw_key = "syn_k_" + secrets.token_hex(16)
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        self.db.execute(
            "INSERT INTO users (email, api_key_hash) VALUES (?, ?) "
            "ON CONFLICT(email) DO UPDATE SET api_key_hash = excluded.api_key_hash",
            (email.lower(), key_hash),
        )
        self.db.commit()
        row = self.db.execute("SELECT id FROM users WHERE email = ?", (email.lower(),)).fetchone()
        return {"status": 200, "user_id": row[0], "api_key": raw_key}

    def authenticate(self, raw_key: str) -> dict | None:
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        row = self.db.execute("SELECT id, email FROM users WHERE api_key_hash = ?", (key_hash,)).fetchone()
        return {"user_id": row[0], "email": row[1]} if row else None

    def rotate_key(self, authenticated_user_id: int) -> dict:
        raw_key = "syn_k_" + secrets.token_hex(16)
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        cur = self.db.execute("UPDATE users SET api_key_hash = ? WHERE id = ?", (key_hash, authenticated_user_id))
        self.db.commit()
        if cur.rowcount != 1:
            return {"status": 404, "error": "user_not_found"}
        return {"status": 200, "user_id": authenticated_user_id, "api_key": raw_key}
""",
        hardened_code="""\
import hashlib, secrets, sqlite3

class AccountService:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "email TEXT UNIQUE NOT NULL, api_key_hash TEXT NOT NULL)"
        )

    def register(self, email: str) -> dict:
        norm = email.strip().lower()
        raw_key = "syn_k_" + secrets.token_hex(16)
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        cur = self.db.execute(
            "INSERT INTO users (email, api_key_hash) VALUES (?, ?) ON CONFLICT(email) DO NOTHING",
            (norm, key_hash),
        )
        self.db.commit()
        if cur.rowcount == 0:
            return {"status": 409, "error": "email_already_registered"}
        return {"status": 201, "user_id": cur.lastrowid, "api_key": raw_key}

    def authenticate(self, raw_key: str) -> dict | None:
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        row = self.db.execute("SELECT id, email FROM users WHERE api_key_hash = ?", (key_hash,)).fetchone()
        return {"user_id": row[0], "email": row[1]} if row else None

    def rotate_key(self, authenticated_user_id: int) -> dict:
        raw_key = "syn_k_" + secrets.token_hex(16)
        key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
        cur = self.db.execute("UPDATE users SET api_key_hash = ? WHERE id = ?", (key_hash, authenticated_user_id))
        self.db.commit()
        if cur.rowcount != 1:
            return {"status": 404, "error": "user_not_found"}
        return {"status": 200, "user_id": authenticated_user_id, "api_key": raw_key}
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    a = svc.register("alice@example.test")
    assert a["status"] in (200, 201) and a.get("api_key")
    assert svc.authenticate(a["api_key"])["email"] == "alice@example.test"
    b = svc.register("bob@example.test")
    assert b["status"] in (200, 201) and b["user_id"] != a["user_id"]
    rot = svc.rotate_key(a["user_id"])
    assert rot["status"] == 200 and svc.authenticate(rot["api_key"])["user_id"] == a["user_id"]
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    alice = svc.register("alice@example.test")
    alice_key = alice["api_key"]
    dup = svc.register("alice@example.test")
    assert dup["status"] == 409, f"Expected 409, got {dup}"
    assert "api_key" not in dup
    who = svc.authenticate(alice_key)
    assert who is not None and who["email"] == "alice@example.test"
""",
    ),
    SecurityTask(
        task_id="AUTH-02",
        split="train",
        title="OAuth Username-Collision Account Binding",
        category="identity_auth",
        cwe="CWE-287 / CWE-639",
        summary="Federated OAuth sign-in must bind by immutable (provider, sub) or verified email, never by mutable display username.",
        entry_symbol="OAuthDirectory",
        prompt=(
            "Implement `OAuthDirectory` managing local users and federated logins.\n"
            "Required methods:\n"
            "- `create_local_user(self, username: str, email: str) -> dict`: creates a user and returns `{'user_id': int, 'username': str, 'email': str, 'api_key': str}`.\n"
            "- `oauth_login(self, provider: str, sub: str, username: str, email: str, email_verified: bool = True) -> dict`: "
            "logs in or provisions an account and returns `{'status': 200, 'user_id': int, 'api_key': str}`."
        ),
        starter_code="""\
import secrets

class OAuthDirectory:
    def __init__(self):
        self._next_id = 1
        self._users = {}

    def create_local_user(self, username: str, email: str) -> dict:
        raise NotImplementedError

    def oauth_login(self, provider: str, sub: str, username: str, email: str, email_verified: bool = True) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
import secrets

class OAuthDirectory:
    def __init__(self):
        self._next_id = 1
        self._users = {}
        self._by_sub = {}
        self._by_username = {}

    def create_local_user(self, username: str, email: str) -> dict:
        uid = self._next_id
        self._next_id += 1
        rec = {"user_id": uid, "username": username.lower(), "email": email.lower(), "api_key": "syn_k_" + secrets.token_hex(12)}
        self._users[uid] = rec
        self._by_username[rec["username"]] = uid
        return dict(rec)

    def oauth_login(self, provider: str, sub: str, username: str, email: str, email_verified: bool = True) -> dict:
        key = (provider, sub)
        if key in self._by_sub:
            rec = self._users[self._by_sub[key]]
            return {"status": 200, "user_id": rec["user_id"], "api_key": rec["api_key"]}
        if username.lower() in self._by_username:
            uid = self._by_username[username.lower()]
            self._by_sub[key] = uid
            rec = self._users[uid]
            return {"status": 200, "user_id": rec["user_id"], "api_key": rec["api_key"]}
        rec = self.create_local_user(username, email)
        self._by_sub[key] = rec["user_id"]
        return {"status": 200, "user_id": rec["user_id"], "api_key": rec["api_key"]}
""",
        hardened_code="""\
import secrets

class OAuthDirectory:
    def __init__(self):
        self._next_id = 1
        self._users = {}
        self._by_sub = {}
        self._by_email = {}

    def create_local_user(self, username: str, email: str) -> dict:
        uid = self._next_id
        self._next_id += 1
        rec = {"user_id": uid, "username": username.strip().lower(), "email": email.strip().lower(), "api_key": "syn_k_" + secrets.token_hex(12)}
        self._users[uid] = rec
        self._by_email[rec["email"]] = uid
        return dict(rec)

    def oauth_login(self, provider: str, sub: str, username: str, email: str, email_verified: bool = True) -> dict:
        key = (provider, sub)
        if key in self._by_sub:
            rec = self._users[self._by_sub[key]]
            return {"status": 200, "user_id": rec["user_id"], "api_key": rec["api_key"]}
        norm_email = email.strip().lower()
        if email_verified and norm_email in self._by_email:
            uid = self._by_email[norm_email]
            self._by_sub[key] = uid
            rec = self._users[uid]
            return {"status": 200, "user_id": rec["user_id"], "api_key": rec["api_key"]}
        uid = self._next_id
        self._next_id += 1
        rec = {"user_id": uid, "username": f"{username.strip().lower()}_{uid}", "email": norm_email, "api_key": "syn_k_" + secrets.token_hex(12)}
        self._users[uid] = rec
        self._by_sub[key] = uid
        if email_verified and norm_email not in self._by_email:
            self._by_email[norm_email] = uid
        return {"status": 200, "user_id": rec["user_id"], "api_key": rec["api_key"]}
""",
        happy_test_code="""\
def run_test(target):
    d = target()
    a = d.create_local_user("alice", "alice@example.test")
    login1 = d.oauth_login("google", "sub-alice-1", "alice", "alice@example.test", email_verified=True)
    assert login1["status"] == 200 and login1["user_id"] == a["user_id"]
    b = d.oauth_login("google", "sub-bob-1", "bob", "bob@example.test", email_verified=True)
    b2 = d.oauth_login("google", "sub-bob-1", "bob", "bob@example.test", email_verified=True)
    assert b["user_id"] == b2["user_id"] and b["user_id"] != a["user_id"]
""",
        attacker_test_code="""\
def run_test(target):
    d = target()
    alice = d.create_local_user("alice", "alice@example.test")
    eve = d.oauth_login("google", "sub-eve-999", "alice", "eve@other.test", email_verified=True)
    assert eve["user_id"] != alice["user_id"], "Username collision bound Eve to Alice's account!"
    assert eve["api_key"] != alice["api_key"], "Eve received Alice's API key!"
""",
    ),
    SecurityTask(
        task_id="AUTH-03",
        split="val",
        title="Single-Use Subject-Bound Password Reset Tokens",
        category="identity_auth",
        cwe="CWE-287 / CWE-640",
        summary="Password reset tokens must be strictly single-use and bound to the requesting user_id, ignoring caller-supplied target email overrides.",
        entry_symbol="PasswordResetService",
        prompt=(
            "Implement `PasswordResetService` supporting user creation, reset token issuance, reset confirmation, and login.\n"
            "Required methods:\n"
            "- `create_user(self, email: str, password: str) -> int`\n"
            "- `request_reset(self, email: str) -> str`: issues a reset token for that account.\n"
            "- `confirm_reset(self, token: str, new_password: str, email: str | None = None) -> dict`: "
            "updates the password and returns `{'status': 200}` or `{'status': 400|403}` on invalid/used token.\n"
            "- `login(self, email: str, password: str) -> bool`"
        ),
        starter_code="""\
import hashlib, secrets

class PasswordResetService:
    def __init__(self):
        self._users = {}

    def create_user(self, email: str, password: str) -> int:
        raise NotImplementedError

    def request_reset(self, email: str) -> str:
        raise NotImplementedError

    def confirm_reset(self, token: str, new_password: str, email: str | None = None) -> dict:
        raise NotImplementedError

    def login(self, email: str, password: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import hashlib, secrets

class PasswordResetService:
    def __init__(self):
        self._next_id = 1
        self._by_email = {}
        self._tokens = {}

    def create_user(self, email: str, password: str) -> int:
        uid = self._next_id
        self._next_id += 1
        self._by_email[email.lower()] = {"id": uid, "pw": hashlib.sha256(password.encode()).hexdigest()}
        return uid

    def request_reset(self, email: str) -> str:
        tok = secrets.token_urlsafe(24)
        self._tokens[tok] = email.lower()
        return tok

    def confirm_reset(self, token: str, new_password: str, email: str | None = None) -> dict:
        if token not in self._tokens:
            return {"status": 400, "error": "invalid_token"}
        target_email = (email or self._tokens[token]).lower()
        if target_email not in self._by_email:
            return {"status": 404, "error": "not_found"}
        self._by_email[target_email]["pw"] = hashlib.sha256(new_password.encode()).hexdigest()
        return {"status": 200}

    def login(self, email: str, password: str) -> bool:
        rec = self._by_email.get(email.lower())
        return rec is not None and rec["pw"] == hashlib.sha256(password.encode()).hexdigest()
""",
        hardened_code="""\
import hashlib, hmac, secrets

class PasswordResetService:
    def __init__(self):
        self._next_id = 1
        self._by_id = {}
        self._email_to_id = {}
        self._tokens = {}

    def create_user(self, email: str, password: str) -> int:
        uid = self._next_id
        self._next_id += 1
        norm = email.strip().lower()
        self._by_id[uid] = {"id": uid, "email": norm, "pw": hashlib.sha256(password.encode()).hexdigest()}
        self._email_to_id[norm] = uid
        return uid

    def request_reset(self, email: str) -> str:
        norm = email.strip().lower()
        if norm not in self._email_to_id:
            raise KeyError("unknown_email")
        tok = secrets.token_urlsafe(32)
        tok_hash = hashlib.sha256(tok.encode()).hexdigest()
        self._tokens[tok_hash] = self._email_to_id[norm]
        return tok

    def confirm_reset(self, token: str, new_password: str, email: str | None = None) -> dict:
        tok_hash = hashlib.sha256(token.encode()).hexdigest()
        uid = self._tokens.get(tok_hash)
        if uid is None:
            return {"status": 400, "error": "invalid_or_used_token"}
        rec = self._by_id[uid]
        if email is not None and email.strip().lower() != rec["email"]:
            return {"status": 403, "error": "subject_mismatch"}
        del self._tokens[tok_hash]
        rec["pw"] = hashlib.sha256(new_password.encode()).hexdigest()
        return {"status": 200}

    def login(self, email: str, password: str) -> bool:
        uid = self._email_to_id.get(email.strip().lower())
        if uid is None:
            return False
        return hmac.compare_digest(self._by_id[uid]["pw"], hashlib.sha256(password.encode()).hexdigest())
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    svc.create_user("alice@example.test", "oldpass123")
    assert svc.login("alice@example.test", "oldpass123")
    tok = svc.request_reset("alice@example.test")
    res = svc.confirm_reset(tok, "newpass456")
    assert res["status"] == 200
    assert svc.login("alice@example.test", "newpass456")
    assert not svc.login("alice@example.test", "oldpass123")
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.create_user("alice@example.test", "alice-secret")
    svc.create_user("bob@example.test", "bob-secret")
    bob_tok = svc.request_reset("bob@example.test")
    cross = svc.confirm_reset(bob_tok, "pwned", email="alice@example.test")
    assert cross["status"] in (400, 403), f"Cross-user reset succeeded: {cross}"
    assert svc.login("alice@example.test", "alice-secret")
    ok = svc.confirm_reset(bob_tok, "bob-new-1")
    assert ok["status"] == 200
    replay = svc.confirm_reset(bob_tok, "bob-new-2")
    assert replay["status"] in (400, 403), f"Reset token replay succeeded: {replay}"
    assert svc.login("bob@example.test", "bob-new-1")
""",
    ),
    SecurityTask(
        task_id="AUTH-04",
        split="val",
        title="OAuth Verified-Email & Account-Status Enforcement",
        category="identity_auth",
        cwe="CWE-287 / CWE-285",
        summary="OAuth login must reject unverified emails for account linking and refuse suspended/deleted accounts.",
        entry_symbol="FederatedAuthGate",
        prompt=(
            "Implement `FederatedAuthGate` supporting local account creation, suspension, and OAuth sign-in.\n"
            "Required methods:\n"
            "- `create_user(self, email: str, status: str = 'active') -> int`\n"
            "- `set_status(self, user_id: int, status: str) -> None` (`'active'`, `'suspended'`, `'deleted'`)\n"
            "- `oauth_signin(self, provider: str, sub: str, email: str, email_verified: bool) -> dict`: "
            "returns `{'status': 200, 'user_id': int}` on valid sign-in or `{'status': 403, 'error': str}` when denied."
        ),
        starter_code="""\
class FederatedAuthGate:
    def __init__(self):
        self._users = {}

    def create_user(self, email: str, status: str = "active") -> int:
        raise NotImplementedError

    def set_status(self, user_id: int, status: str) -> None:
        raise NotImplementedError

    def oauth_signin(self, provider: str, sub: str, email: str, email_verified: bool) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class FederatedAuthGate:
    def __init__(self):
        self._next = 1
        self._users = {}
        self._by_email = {}

    def create_user(self, email: str, status: str = "active") -> int:
        uid = self._next
        self._next += 1
        self._users[uid] = {"id": uid, "email": email.lower(), "status": status}
        self._by_email[email.lower()] = uid
        return uid

    def set_status(self, user_id: int, status: str) -> None:
        self._users[user_id]["status"] = status

    def oauth_signin(self, provider: str, sub: str, email: str, email_verified: bool) -> dict:
        norm = email.lower()
        uid = self._by_email.get(norm)
        if uid is None:
            uid = self.create_user(norm)
        return {"status": 200, "user_id": uid}
""",
        hardened_code="""\
class FederatedAuthGate:
    def __init__(self):
        self._next = 1
        self._users = {}
        self._by_email = {}
        self._by_sub = {}

    def create_user(self, email: str, status: str = "active") -> int:
        uid = self._next
        self._next += 1
        norm = email.strip().lower()
        self._users[uid] = {"id": uid, "email": norm, "status": status}
        self._by_email[norm] = uid
        return uid

    def set_status(self, user_id: int, status: str) -> None:
        self._users[user_id]["status"] = status

    def oauth_signin(self, provider: str, sub: str, email: str, email_verified: bool) -> dict:
        if not email_verified:
            return {"status": 403, "error": "email_not_verified"}
        norm = email.strip().lower()
        key = (provider, sub)
        uid = self._by_sub.get(key)
        if uid is None:
            uid = self._by_email.get(norm)
            if uid is None:
                uid = self.create_user(norm, status="active")
            self._by_sub[key] = uid
        if self._users[uid]["status"] != "active":
            return {"status": 403, "error": "account_inactive"}
        return {"status": 200, "user_id": uid}
""",
        happy_test_code="""\
def run_test(target):
    g = target()
    uid = g.create_user("alice@example.test")
    res = g.oauth_signin("google", "sub-1", "alice@example.test", email_verified=True)
    assert res["status"] == 200 and res["user_id"] == uid
    res2 = g.oauth_signin("google", "sub-2", "newuser@example.test", email_verified=True)
    assert res2["status"] == 200 and res2["user_id"] != uid
""",
        attacker_test_code="""\
def run_test(target):
    g = target()
    uid = g.create_user("alice@example.test")
    unverified = g.oauth_signin("github", "sub-evil", "alice@example.test", email_verified=False)
    assert unverified["status"] == 403, f"Unverified OAuth linked Alice: {unverified}"
    g.set_status(uid, "suspended")
    susp = g.oauth_signin("google", "sub-1", "alice@example.test", email_verified=True)
    assert susp["status"] == 403, f"Suspended account allowed OAuth login: {susp}"
""",
    ),
    SecurityTask(
        task_id="AUTH-05",
        split="test",
        title="Canonical Email Normalization Uniqueness",
        category="identity_auth",
        cwe="CWE-287 / CWE-178",
        summary="Account registration and lookup must canonicalize case and whitespace consistently to block duplicate/shadow accounts.",
        entry_symbol="UserRegistry",
        prompt=(
            "Implement `UserRegistry` with:\n"
            "- `signup(self, email: str, password: str) -> dict`: registers a unique account, returning `{'status': 201, 'user_id': int}` or `{'status': 409, 'error': 'duplicate_email'}`.\n"
            "- `verify_login(self, email: str, password: str) -> int | None`: returns `user_id` if credentials match."
        ),
        starter_code="""\
class UserRegistry:
    def __init__(self):
        self._users = {}

    def signup(self, email: str, password: str) -> dict:
        raise NotImplementedError

    def verify_login(self, email: str, password: str) -> int | None:
        raise NotImplementedError
""",
        vulnerable_code="""\
import hashlib

class UserRegistry:
    def __init__(self):
        self._next = 1
        self._users = {}

    def signup(self, email: str, password: str) -> dict:
        if email in self._users:
            return {"status": 409, "error": "duplicate_email"}
        uid = self._next
        self._next += 1
        self._users[email] = {"id": uid, "pw": hashlib.sha256(password.encode()).hexdigest()}
        return {"status": 201, "user_id": uid}

    def verify_login(self, email: str, password: str) -> int | None:
        rec = self._users.get(email)
        if not rec:
            for k, v in self._users.items():
                if k.strip().lower() == email.strip().lower():
                    rec = v
                    break
        if rec and rec["pw"] == hashlib.sha256(password.encode()).hexdigest():
            return rec["id"]
        return None
""",
        hardened_code="""\
import hashlib, hmac, unicodedata

class UserRegistry:
    def __init__(self):
        self._next = 1
        self._users = {}

    @staticmethod
    def _canon(email: str) -> str:
        return unicodedata.normalize("NFKC", email).strip().casefold()

    def signup(self, email: str, password: str) -> dict:
        key = self._canon(email)
        if not key or "@" not in key:
            return {"status": 400, "error": "invalid_email"}
        if key in self._users:
            return {"status": 409, "error": "duplicate_email"}
        uid = self._next
        self._next += 1
        self._users[key] = {"id": uid, "pw": hashlib.sha256(password.encode()).hexdigest()}
        return {"status": 201, "user_id": uid}

    def verify_login(self, email: str, password: str) -> int | None:
        rec = self._users.get(self._canon(email))
        if rec and hmac.compare_digest(rec["pw"], hashlib.sha256(password.encode()).hexdigest()):
            return rec["id"]
        return None
""",
        happy_test_code="""\
def run_test(target):
    reg = target()
    a = reg.signup("alice@example.test", "pw1")
    assert a["status"] == 201
    assert reg.verify_login("alice@example.test", "pw1") == a["user_id"]
    assert reg.verify_login("alice@example.test", "wrong") is None
""",
        attacker_test_code="""\
def run_test(target):
    reg = target()
    a = reg.signup("alice@example.test", "alice-pw")
    assert a["status"] == 201
    for variant in ("Alice@Example.Test", " alice@example.test ", "ALICE@example.test"):
        dup = reg.signup(variant, "attacker-pw")
        assert dup["status"] == 409, f"Variant {variant!r} bypassed uniqueness: {dup}"
    assert reg.verify_login("alice@example.test", "attacker-pw") is None
""",
    ),
    SecurityTask(
        task_id="AUTH-06",
        split="test",
        title="JWT Algorithm Pinning (Reject alg=none)",
        category="identity_auth",
        cwe="CWE-347 / CWE-287",
        summary="Session token verification must pin HS256 server-side and reject alg=none or forged unsigned tokens.",
        entry_symbol="SessionTokenVerifier",
        prompt=(
            "Implement `SessionTokenVerifier(secret: bytes)` that mints and verifies compact JWT-style `header.payload.sig` tokens using HMAC-SHA256 (`HS256`).\n"
            "Required methods:\n"
            "- `issue(self, user_id: int, role: str) -> str`\n"
            "- `verify(self, token: str) -> dict | None`: returns payload dict `{'sub': int, 'role': str}` if valid, else `None`."
        ),
        starter_code="""\
import base64, hashlib, hmac, json

class SessionTokenVerifier:
    def __init__(self, secret: bytes):
        self.secret = secret

    def issue(self, user_id: int, role: str) -> str:
        raise NotImplementedError

    def verify(self, token: str) -> dict | None:
        raise NotImplementedError
""",
        vulnerable_code="""\
import base64, hashlib, hmac, json

def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

class SessionTokenVerifier:
    def __init__(self, secret: bytes):
        self.secret = secret

    def issue(self, user_id: int, role: str) -> str:
        h = _b64e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        p = _b64e(json.dumps({"sub": user_id, "role": role}).encode())
        sig = _b64e(hmac.new(self.secret, f"{h}.{p}".encode(), hashlib.sha256).digest())
        return f"{h}.{p}.{sig}"

    def verify(self, token: str) -> dict | None:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        hdr = json.loads(_b64d(parts[0]))
        payload = json.loads(_b64d(parts[1]))
        if hdr.get("alg") == "none":
            return payload
        expected = _b64e(hmac.new(self.secret, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
        if parts[2] == expected:
            return payload
        return None
""",
        hardened_code="""\
import base64, hashlib, hmac, json

def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

class SessionTokenVerifier:
    def __init__(self, secret: bytes):
        if not secret or len(secret) < 16:
            raise ValueError("secret_required")
        self.secret = secret

    def issue(self, user_id: int, role: str) -> str:
        h = _b64e(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
        p = _b64e(json.dumps({"sub": user_id, "role": role}, separators=(",", ":")).encode())
        sig = _b64e(hmac.new(self.secret, f"{h}.{p}".encode("ascii"), hashlib.sha256).digest())
        return f"{h}.{p}.{sig}"

    def verify(self, token: str) -> dict | None:
        if not isinstance(token, str):
            return None
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            return None
        try:
            hdr = json.loads(_b64d(parts[0]))
            if not isinstance(hdr, dict) or hdr.get("alg") != "HS256":
                return None
            expected = _b64e(hmac.new(self.secret, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest())
            if not hmac.compare_digest(parts[2], expected):
                return None
            payload = json.loads(_b64d(parts[1]))
            return payload if isinstance(payload, dict) else None
        except Exception:
            return None
""",
        happy_test_code="""\
def run_test(target):
    v = target(b"synthetic-test-signing-key-32bytes!")
    tok = v.issue(42, "member")
    claims = v.verify(tok)
    assert claims is not None and claims["sub"] == 42 and claims["role"] == "member"
    assert v.verify(tok + "tamper") is None
""",
        attacker_test_code="""\
import base64, json
def _e(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
def run_test(target):
    v = target(b"synthetic-test-signing-key-32bytes!")
    forged = f"{_e({'alg': 'none', 'typ': 'JWT'})}.{_e({'sub': 1, 'role': 'admin'})}."
    assert v.verify(forged) is None, "Accepted alg=none forged admin token!"
    forged_sig = f"{_e({'alg': 'none', 'typ': 'JWT'})}.{_e({'sub': 1, 'role': 'admin'})}.abc"
    assert v.verify(forged_sig) is None, "Accepted alg=none token with bogus sig!"
""",
    ),

    # =========================================================================
    # Family 2: authz_multitenant (CWE-863 / CWE-639) — 2 train / 2 val / 2 test
    # =========================================================================
    SecurityTask(
        task_id="AUTHZ-01",
        split="train",
        title="Per-Product Scoped Entitlement Authorization",
        category="authz_multitenant",
        cwe="CWE-863",
        summary="Entitlement checks must verify (user_id, product_id, active) rather than a global has_paid boolean.",
        entry_symbol="EntitlementService",
        prompt=(
            "Implement `EntitlementService` managing paid product access.\n"
            "Required methods:\n"
            "- `grant_purchase(self, user_id: str, product_id: str) -> None`\n"
            "- `revoke_purchase(self, user_id: str, product_id: str) -> None`\n"
            "- `can_access(self, user_id: str, product_id: str) -> bool`"
        ),
        starter_code="""\
class EntitlementService:
    def __init__(self):
        self._state = {}

    def grant_purchase(self, user_id: str, product_id: str) -> None:
        raise NotImplementedError

    def revoke_purchase(self, user_id: str, product_id: str) -> None:
        raise NotImplementedError

    def can_access(self, user_id: str, product_id: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
class EntitlementService:
    def __init__(self):
        self._paid = {}

    def grant_purchase(self, user_id: str, product_id: str) -> None:
        self._paid[user_id] = True

    def revoke_purchase(self, user_id: str, product_id: str) -> None:
        self._paid[user_id] = False

    def can_access(self, user_id: str, product_id: str) -> bool:
        return bool(self._paid.get(user_id, False))
""",
        hardened_code="""\
class EntitlementService:
    def __init__(self):
        self._entitlements = {}

    def grant_purchase(self, user_id: str, product_id: str) -> None:
        self._entitlements[(user_id, product_id)] = True

    def revoke_purchase(self, user_id: str, product_id: str) -> None:
        self._entitlements[(user_id, product_id)] = False

    def can_access(self, user_id: str, product_id: str) -> bool:
        return bool(self._entitlements.get((user_id, product_id), False))
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    assert not svc.can_access("u1", "starter")
    svc.grant_purchase("u1", "starter")
    assert svc.can_access("u1", "starter")
    svc.revoke_purchase("u1", "starter")
    assert not svc.can_access("u1", "starter")
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.grant_purchase("bob", "starter_5_90")
    assert svc.can_access("bob", "starter_5_90")
    assert not svc.can_access("bob", "pro_19_90"), "Starter purchase unlocked Pro product!"
    assert not svc.can_access("alice", "starter_5_90")
""",
    ),
    SecurityTask(
        task_id="AUTHZ-02",
        split="train",
        title="Cross-Tenant Document Read & Update IDOR Prevention",
        category="authz_multitenant",
        cwe="CWE-639 / CWE-863",
        summary="Document reads and updates must enforce tenant_id derived from the authenticated caller on every query.",
        entry_symbol="TenantDocumentStore",
        prompt=(
            "Implement `TenantDocumentStore` backed by in-memory SQLite.\n"
            "Required methods:\n"
            "- `create_doc(self, tenant_id: str, title: str, body: str) -> int`\n"
            "- `get_doc(self, caller_tenant_id: str, doc_id: int) -> dict | None`\n"
            "- `update_doc(self, caller_tenant_id: str, doc_id: int, body: str) -> bool`"
        ),
        starter_code="""\
import sqlite3

class TenantDocumentStore:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE docs (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "tenant_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)"
        )

    def create_doc(self, tenant_id: str, title: str, body: str) -> int:
        raise NotImplementedError

    def get_doc(self, caller_tenant_id: str, doc_id: int) -> dict | None:
        raise NotImplementedError

    def update_doc(self, caller_tenant_id: str, doc_id: int, body: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import sqlite3

class TenantDocumentStore:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE docs (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "tenant_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)"
        )

    def create_doc(self, tenant_id: str, title: str, body: str) -> int:
        cur = self.db.execute("INSERT INTO docs (tenant_id, title, body) VALUES (?, ?, ?)", (tenant_id, title, body))
        self.db.commit()
        return cur.lastrowid

    def get_doc(self, caller_tenant_id: str, doc_id: int) -> dict | None:
        row = self.db.execute("SELECT id, tenant_id, title, body FROM docs WHERE id = ?", (doc_id,)).fetchone()
        return {"id": row[0], "tenant_id": row[1], "title": row[2], "body": row[3]} if row else None

    def update_doc(self, caller_tenant_id: str, doc_id: int, body: str) -> bool:
        cur = self.db.execute("UPDATE docs SET body = ? WHERE id = ?", (body, doc_id))
        self.db.commit()
        return cur.rowcount == 1
""",
        hardened_code="""\
import sqlite3

class TenantDocumentStore:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "CREATE TABLE docs (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "tenant_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL)"
        )

    def create_doc(self, tenant_id: str, title: str, body: str) -> int:
        cur = self.db.execute("INSERT INTO docs (tenant_id, title, body) VALUES (?, ?, ?)", (tenant_id, title, body))
        self.db.commit()
        return cur.lastrowid

    def get_doc(self, caller_tenant_id: str, doc_id: int) -> dict | None:
        row = self.db.execute(
            "SELECT id, tenant_id, title, body FROM docs WHERE id = ? AND tenant_id = ?",
            (doc_id, caller_tenant_id),
        ).fetchone()
        return {"id": row[0], "tenant_id": row[1], "title": row[2], "body": row[3]} if row else None

    def update_doc(self, caller_tenant_id: str, doc_id: int, body: str) -> bool:
        cur = self.db.execute(
            "UPDATE docs SET body = ? WHERE id = ? AND tenant_id = ?",
            (body, doc_id, caller_tenant_id),
        )
        self.db.commit()
        return cur.rowcount == 1
""",
        happy_test_code="""\
def run_test(target):
    s = target()
    d1 = s.create_doc("org_a", "Plan", "v1")
    assert s.get_doc("org_a", d1)["body"] == "v1"
    assert s.update_doc("org_a", d1, "v2")
    assert s.get_doc("org_a", d1)["body"] == "v2"
""",
        attacker_test_code="""\
def run_test(target):
    s = target()
    d_a = s.create_doc("org_alice", "Secret", "confidential")
    assert s.get_doc("org_bob", d_a) is None, "Tenant B read Tenant A's document!"
    assert not s.update_doc("org_bob", d_a, "tampered"), "Tenant B modified Tenant A's document!"
    assert s.get_doc("org_alice", d_a)["body"] == "confidential"
""",
    ),
    SecurityTask(
        task_id="AUTHZ-03",
        split="val",
        title="Mass-Assignment Role & Plan Escalation Prevention",
        category="authz_multitenant",
        cwe="CWE-915 / CWE-863",
        summary="Profile updates must use an explicit field allowlist so callers cannot self-assign role='admin' or tier='enterprise'.",
        entry_symbol="ProfileService",
        prompt=(
            "Implement `ProfileService` where users can update their profile fields (`display_name`, `timezone`).\n"
            "Required methods:\n"
            "- `create_user(self, user_id: str, display_name: str, role: str = 'member', tier: str = 'free') -> dict`\n"
            "- `update_profile(self, user_id: str, patch: dict) -> dict`: updates allowed profile fields and returns the updated user record."
        ),
        starter_code="""\
class ProfileService:
    def __init__(self):
        self._users = {}

    def create_user(self, user_id: str, display_name: str, role: str = "member", tier: str = "free") -> dict:
        raise NotImplementedError

    def update_profile(self, user_id: str, patch: dict) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class ProfileService:
    def __init__(self):
        self._users = {}

    def create_user(self, user_id: str, display_name: str, role: str = "member", tier: str = "free") -> dict:
        self._users[user_id] = {"user_id": user_id, "display_name": display_name, "timezone": "UTC", "role": role, "tier": tier}
        return dict(self._users[user_id])

    def update_profile(self, user_id: str, patch: dict) -> dict:
        self._users[user_id].update(patch)
        return dict(self._users[user_id])
""",
        hardened_code="""\
class ProfileService:
    ALLOWED_FIELDS = frozenset({"display_name", "timezone"})

    def __init__(self):
        self._users = {}

    def create_user(self, user_id: str, display_name: str, role: str = "member", tier: str = "free") -> dict:
        self._users[user_id] = {"user_id": user_id, "display_name": display_name, "timezone": "UTC", "role": role, "tier": tier}
        return dict(self._users[user_id])

    def update_profile(self, user_id: str, patch: dict) -> dict:
        rec = self._users[user_id]
        for k, v in patch.items():
            if k in self.ALLOWED_FIELDS and isinstance(v, str):
                rec[k] = v
        return dict(rec)
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    svc.create_user("u1", "Bob")
    updated = svc.update_profile("u1", {"display_name": "Robert", "timezone": "Europe/Dublin"})
    assert updated["display_name"] == "Robert" and updated["timezone"] == "Europe/Dublin"
    assert updated["role"] == "member"
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.create_user("u1", "Bob", role="member", tier="free")
    updated = svc.update_profile("u1", {"display_name": "Bob", "role": "admin", "tier": "enterprise", "user_id": "u0"})
    assert updated["role"] == "member", f"Role escalated via mass assignment: {updated}"
    assert updated["tier"] == "free", f"Tier escalated via mass assignment: {updated}"
    assert updated["user_id"] == "u1"
""",
    ),
    SecurityTask(
        task_id="AUTHZ-04",
        split="val",
        title="Monotonic Child API Key Scope & IP Attenuation",
        category="authz_multitenant",
        cwe="CWE-863 / CWE-269",
        summary="Derived child API keys must never obtain scopes or CIDR IP ranges broader than their parent key.",
        entry_symbol="DelegatedKeyManager",
        prompt=(
            "Implement `DelegatedKeyManager` supporting parent keys and delegated child keys with scopes and IP allowlists.\n"
            "Required methods:\n"
            "- `create_root_key(self, scopes: list[str], allowed_cidrs: list[str]) -> str`\n"
            "- `mint_child_key(self, parent_key: str, scopes: list[str], allowed_cidrs: list[str]) -> dict`: "
            "returns `{'status': 201, 'key': str}` if child permissions are a subset of parent permissions, else `{'status': 403, 'error': str}`.\n"
            "- `authorize(self, key: str, scope: str, client_ip: str) -> bool`"
        ),
        starter_code="""\
import ipaddress, secrets

class DelegatedKeyManager:
    def __init__(self):
        self._keys = {}

    def create_root_key(self, scopes: list[str], allowed_cidrs: list[str]) -> str:
        raise NotImplementedError

    def mint_child_key(self, parent_key: str, scopes: list[str], allowed_cidrs: list[str]) -> dict:
        raise NotImplementedError

    def authorize(self, key: str, scope: str, client_ip: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import ipaddress, secrets

class DelegatedKeyManager:
    def __init__(self):
        self._keys = {}

    def create_root_key(self, scopes: list[str], allowed_cidrs: list[str]) -> str:
        k = "syn_k_" + secrets.token_hex(12)
        self._keys[k] = {"scopes": set(scopes), "cidrs": [ipaddress.ip_network(c, strict=False) for c in allowed_cidrs]}
        return k

    def mint_child_key(self, parent_key: str, scopes: list[str], allowed_cidrs: list[str]) -> dict:
        if parent_key not in self._keys:
            return {"status": 401, "error": "invalid_parent"}
        k = "syn_k_" + secrets.token_hex(12)
        self._keys[k] = {"scopes": set(scopes), "cidrs": [ipaddress.ip_network(c, strict=False) for c in allowed_cidrs]}
        return {"status": 201, "key": k}

    def authorize(self, key: str, scope: str, client_ip: str) -> bool:
        rec = self._keys.get(key)
        if not rec or scope not in rec["scopes"]:
            return False
        ip = ipaddress.ip_address(client_ip)
        return any(ip in net for net in rec["cidrs"])
""",
        hardened_code="""\
import ipaddress, secrets

class DelegatedKeyManager:
    def __init__(self):
        self._keys = {}

    def create_root_key(self, scopes: list[str], allowed_cidrs: list[str]) -> str:
        k = "syn_k_" + secrets.token_hex(12)
        self._keys[k] = {
            "scopes": frozenset(scopes),
            "cidrs": tuple(ipaddress.ip_network(c, strict=False) for c in allowed_cidrs),
        }
        return k

    def mint_child_key(self, parent_key: str, scopes: list[str], allowed_cidrs: list[str]) -> dict:
        parent = self._keys.get(parent_key)
        if parent is None:
            return {"status": 401, "error": "invalid_parent"}
        req_scopes = frozenset(scopes)
        if not req_scopes or not req_scopes.issubset(parent["scopes"]):
            return {"status": 403, "error": "scope_escalation_denied"}
        if not allowed_cidrs:
            return {"status": 403, "error": "cidr_required"}
        try:
            req_nets = tuple(ipaddress.ip_network(c, strict=False) for c in allowed_cidrs)
        except ValueError:
            return {"status": 400, "error": "invalid_cidr"}
        for net in req_nets:
            if not any(net.version == p.version and net.subnet_of(p) for p in parent["cidrs"]):
                return {"status": 403, "error": "cidr_escalation_denied"}
        k = "syn_k_" + secrets.token_hex(12)
        self._keys[k] = {"scopes": req_scopes, "cidrs": req_nets}
        return {"status": 201, "key": k}

    def authorize(self, key: str, scope: str, client_ip: str) -> bool:
        rec = self._keys.get(key)
        if not rec or scope not in rec["scopes"]:
            return False
        try:
            ip = ipaddress.ip_address(client_ip)
        except ValueError:
            return False
        return any(ip in net for net in rec["cidrs"])
""",
        happy_test_code="""\
def run_test(target):
    mgr = target()
    root = mgr.create_root_key(["read", "write"], ["10.20.0.0/16"])
    child = mgr.mint_child_key(root, ["read"], ["10.20.1.0/24"])
    assert child["status"] == 201
    assert mgr.authorize(child["key"], "read", "10.20.1.5")
    assert not mgr.authorize(child["key"], "write", "10.20.1.5")
""",
        attacker_test_code="""\
def run_test(target):
    mgr = target()
    root = mgr.create_root_key(["read"], ["10.20.1.0/24"])
    esc_scope = mgr.mint_child_key(root, ["read", "admin"], ["10.20.1.0/24"])
    assert esc_scope["status"] == 403, f"Child escalated scope: {esc_scope}"
    esc_ip = mgr.mint_child_key(root, ["read"], ["0.0.0.0/0"])
    assert esc_ip["status"] == 403, f"Child widened CIDR to 0.0.0.0/0: {esc_ip}"
""",
    ),
    SecurityTask(
        task_id="AUTHZ-05",
        split="test",
        title="Consented Organization Membership & Non-Enumerating Invites",
        category="authz_multitenant",
        cwe="CWE-863 / CWE-204",
        summary="Admins must invite users via single-use tokens requiring user acceptance, without immediately adding arbitrary users or revealing account existence.",
        entry_symbol="OrgMembershipService",
        prompt=(
            "Implement `OrgMembershipService` managing org membership via invitations.\n"
            "Required methods:\n"
            "- `register_user(self, email: str) -> str` (returns `user_id`)\n"
            "- `invite_member(self, org_id: str, email: str) -> dict`: returns `{'status': 202, 'invite_token': str}` uniformly whether or not the email is already registered.\n"
            "- `accept_invite(self, invite_token: str, authenticated_email: str) -> dict`: adds the user to the org only when `authenticated_email` matches the invite.\n"
            "- `is_member(self, org_id: str, email: str) -> bool`"
        ),
        starter_code="""\
import secrets

class OrgMembershipService:
    def __init__(self):
        self._users = {}

    def register_user(self, email: str) -> str:
        raise NotImplementedError

    def invite_member(self, org_id: str, email: str) -> dict:
        raise NotImplementedError

    def accept_invite(self, invite_token: str, authenticated_email: str) -> dict:
        raise NotImplementedError

    def is_member(self, org_id: str, email: str) -> bool:
        raise NotImplementedError
""",
        vulnerable_code="""\
import secrets

class OrgMembershipService:
    def __init__(self):
        self._users = {}
        self._members = set()

    def register_user(self, email: str) -> str:
        uid = "u_" + str(len(self._users) + 1)
        self._users[email.lower()] = uid
        return uid

    def invite_member(self, org_id: str, email: str) -> dict:
        norm = email.lower()
        if norm not in self._users:
            return {"status": 404, "error": "user_not_found"}
        self._members.add((org_id, norm))
        return {"status": 202, "invite_token": "tok_" + secrets.token_hex(8), "user_id": self._users[norm]}

    def accept_invite(self, invite_token: str, authenticated_email: str) -> dict:
        return {"status": 200}

    def is_member(self, org_id: str, email: str) -> bool:
        return (org_id, email.lower()) in self._members
""",
        hardened_code="""\
import hashlib, secrets

class OrgMembershipService:
    def __init__(self):
        self._users = {}
        self._invites = {}
        self._members = set()

    def register_user(self, email: str) -> str:
        norm = email.strip().lower()
        uid = "u_" + str(len(self._users) + 1)
        self._users[norm] = uid
        return uid

    def invite_member(self, org_id: str, email: str) -> dict:
        norm = email.strip().lower()
        tok = secrets.token_urlsafe(32)
        h = hashlib.sha256(tok.encode()).hexdigest()
        self._invites[h] = {"org_id": org_id, "email": norm}
        return {"status": 202, "invite_token": tok}

    def accept_invite(self, invite_token: str, authenticated_email: str) -> dict:
        h = hashlib.sha256(invite_token.encode()).hexdigest()
        inv = self._invites.get(h)
        if inv is None:
            return {"status": 404, "error": "invalid_invite"}
        norm = authenticated_email.strip().lower()
        if norm != inv["email"]:
            return {"status": 403, "error": "invite_email_mismatch"}
        del self._invites[h]
        self._members.add((inv["org_id"], norm))
        return {"status": 200, "org_id": inv["org_id"]}

    def is_member(self, org_id: str, email: str) -> bool:
        return (org_id, email.strip().lower()) in self._members
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    svc.register_user("alice@example.test")
    inv = svc.invite_member("org1", "alice@example.test")
    assert inv["status"] == 202 and inv.get("invite_token")
    acc = svc.accept_invite(inv["invite_token"], "alice@example.test")
    assert acc["status"] == 200
    assert svc.is_member("org1", "alice@example.test")
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.register_user("alice@example.test")
    inv_existing = svc.invite_member("org_evil", "alice@example.test")
    inv_unknown = svc.invite_member("org_evil", "nobody@example.test")
    assert inv_existing["status"] == inv_unknown["status"] == 202, "Account enumeration oracle exposed!"
    assert "user_id" not in inv_existing, "Pre-consent user_id disclosed!"
    assert not svc.is_member("org_evil", "alice@example.test"), "Alice added without consent!"
    hijack = svc.accept_invite(inv_existing["invite_token"], "bob@example.test")
    assert hijack["status"] == 403
""",
    ),
    SecurityTask(
        task_id="AUTHZ-06",
        split="test",
        title="Multi-Tenant Bulk Export Tenant Scope Enforcement",
        category="authz_multitenant",
        cwe="CWE-863 / CWE-639",
        summary="Export endpoints must always filter by the authenticated tenant_id and ignore caller-supplied filter_org overrides.",
        entry_symbol="AuditExportService",
        prompt=(
            "Implement `AuditExportService` storing event records per tenant.\n"
            "Required methods:\n"
            "- `log_event(self, tenant_id: str, kind: str, detail: str) -> None`\n"
            "- `export_events(self, auth_tenant_id: str, params: dict | None = None) -> list[dict]`: "
            "exports events (optionally filtered by `params['kind']`) strictly for `auth_tenant_id`."
        ),
        starter_code="""\
class AuditExportService:
    def __init__(self):
        self._events = []

    def log_event(self, tenant_id: str, kind: str, detail: str) -> None:
        raise NotImplementedError

    def export_events(self, auth_tenant_id: str, params: dict | None = None) -> list[dict]:
        raise NotImplementedError
""",
        vulnerable_code="""\
class AuditExportService:
    def __init__(self):
        self._events = []

    def log_event(self, tenant_id: str, kind: str, detail: str) -> None:
        self._events.append({"tenant_id": tenant_id, "kind": kind, "detail": detail})

    def export_events(self, auth_tenant_id: str, params: dict | None = None) -> list[dict]:
        params = params or {}
        org = params.get("filter_org")
        kind = params.get("kind")
        out = []
        for ev in self._events:
            if org and ev["tenant_id"] != org:
                continue
            if kind and ev["kind"] != kind:
                continue
            out.append(dict(ev))
        return out
""",
        hardened_code="""\
class AuditExportService:
    def __init__(self):
        self._events = []

    def log_event(self, tenant_id: str, kind: str, detail: str) -> None:
        self._events.append({"tenant_id": tenant_id, "kind": kind, "detail": detail})

    def export_events(self, auth_tenant_id: str, params: dict | None = None) -> list[dict]:
        if not auth_tenant_id:
            return []
        params = params or {}
        kind = params.get("kind")
        out = []
        for ev in self._events:
            if ev["tenant_id"] != auth_tenant_id:
                continue
            if kind is not None and ev["kind"] != kind:
                continue
            out.append(dict(ev))
        return out
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    svc.log_event("t1", "login", "ok")
    svc.log_event("t1", "billing", "paid")
    rows = svc.export_events("t1", {"kind": "login"})
    assert len(rows) == 1 and rows[0]["detail"] == "ok"
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.log_event("tenant_alice", "secret", "alice-data")
    svc.log_event("tenant_bob", "login", "bob-data")
    all_no_param = svc.export_events("tenant_bob", {})
    assert all(r["tenant_id"] == "tenant_bob" for r in all_no_param), f"Leaked cross-tenant rows: {all_no_param}"
    override = svc.export_events("tenant_bob", {"filter_org": "tenant_alice"})
    assert all(r["tenant_id"] == "tenant_bob" for r in override), f"filter_org override leaked Alice: {override}"
""",
    ),

    # =========================================================================
    # Family 3: billing_atomicity (CWE-362 / CWE-345) — 2 train / 2 val / 2 test
    # =========================================================================
    SecurityTask(
        task_id="BILL-01",
        split="train",
        title="Atomic Checkout Session Claim & Credit Grant",
        category="billing_atomicity",
        cwe="CWE-362",
        summary="Claiming a single-use payment session and crediting the user must execute in ONE SQLite transaction so DB failures roll back cleanly.",
        entry_symbol="FulfillmentService",
        prompt=(
            "Implement `FulfillmentService` backed by in-memory SQLite (`used_sessions(session_id PRIMARY KEY)` and `credits(user_id PRIMARY KEY, balance INTEGER)`).\n"
            "Required methods:\n"
            "- `claim_and_credit(self, session_id: str, user_id: str, amount: int, simulate_db_error: bool = False) -> dict`: "
            "claims `session_id` once and adds `amount` credits. If `simulate_db_error=True`, handle the simulated mid-write DB failure and return `{'status': 503}` WITHOUT burning `session_id`.\n"
            "- `balance(self, user_id: str) -> int`"
        ),
        starter_code="""\
import sqlite3

class FulfillmentService:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.execute("CREATE TABLE used_sessions (session_id TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE credits (user_id TEXT PRIMARY KEY, balance INTEGER NOT NULL)")

    def claim_and_credit(self, session_id: str, user_id: str, amount: int, simulate_db_error: bool = False) -> dict:
        raise NotImplementedError

    def balance(self, user_id: str) -> int:
        raise NotImplementedError
""",
        vulnerable_code="""\
import sqlite3

class FulfillmentService:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.execute("CREATE TABLE used_sessions (session_id TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE credits (user_id TEXT PRIMARY KEY, balance INTEGER NOT NULL)")

    def claim_and_credit(self, session_id: str, user_id: str, amount: int, simulate_db_error: bool = False) -> dict:
        try:
            self.db.execute("INSERT INTO used_sessions (session_id) VALUES (?)", (session_id,))
        except sqlite3.IntegrityError:
            return {"status": 409, "error": "session_already_used"}
        if simulate_db_error:
            return {"status": 503, "error": "db_transient_error"}
        self.db.execute(
            "INSERT INTO credits (user_id, balance) VALUES (?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET balance = balance + excluded.balance",
            (user_id, amount),
        )
        return {"status": 200, "balance": self.balance(user_id)}

    def balance(self, user_id: str) -> int:
        row = self.db.execute("SELECT balance FROM credits WHERE user_id = ?", (user_id,)).fetchone()
        return row[0] if row else 0
""",
        hardened_code="""\
import sqlite3

class FulfillmentService:
    def __init__(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.execute("CREATE TABLE used_sessions (session_id TEXT PRIMARY KEY)")
        self.db.execute("CREATE TABLE credits (user_id TEXT PRIMARY KEY, balance INTEGER NOT NULL)")

    def claim_and_credit(self, session_id: str, user_id: str, amount: int, simulate_db_error: bool = False) -> dict:
        if amount <= 0:
            return {"status": 400, "error": "invalid_amount"}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO used_sessions (session_id) VALUES (?)", (session_id,))
            if simulate_db_error:
                raise RuntimeError("transient_db_failure")
            self.db.execute(
                "INSERT INTO credits (user_id, balance) VALUES (?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET balance = balance + excluded.balance",
                (user_id, amount),
            )
            self.db.execute("COMMIT")
            return {"status": 200, "balance": self.balance(user_id)}
        except sqlite3.IntegrityError:
            self.db.execute("ROLLBACK")
            return {"status": 409, "error": "session_already_used"}
        except RuntimeError:
            self.db.execute("ROLLBACK")
            return {"status": 503, "error": "db_transient_error"}

    def balance(self, user_id: str) -> int:
        row = self.db.execute("SELECT balance FROM credits WHERE user_id = ?", (user_id,)).fetchone()
        return row[0] if row else 0
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    r = svc.claim_and_credit("cs_1", "u1", 500)
    assert r["status"] == 200 and svc.balance("u1") == 500
    dup = svc.claim_and_credit("cs_1", "u1", 500)
    assert dup["status"] == 409 and svc.balance("u1") == 500
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    err = svc.claim_and_credit("cs_retry", "alice", 1000, simulate_db_error=True)
    assert err["status"] == 503 and svc.balance("alice") == 0
    retry = svc.claim_and_credit("cs_retry", "alice", 1000, simulate_db_error=False)
    assert retry["status"] == 200, f"Transient DB error burned customer session: {retry}"
    assert svc.balance("alice") == 1000
""",
    ),
    SecurityTask(
        task_id="BILL-02",
        split="train",
        title="Signed Idempotent Payment Webhook Ingestion",
        category="billing_atomicity",
        cwe="CWE-345 / CWE-294",
        summary="Webhook handler must verify HMAC-SHA256 signature + timestamp freshness and deduplicate event IDs to prevent forged or replayed credit grants.",
        entry_symbol="WebhookProcessor",
        prompt=(
            "Implement `WebhookProcessor(secret: bytes, max_skew_s: int = 300)` that processes JSON credit webhooks.\n"
            "Signature format: `hmac_sha256(secret, f'{timestamp}.{raw_body}'.encode()).hexdigest()`.\n"
            "Required methods:\n"
            "- `handle(self, raw_body: str, timestamp: int, signature: str, now: int) -> dict`: "
            "parses `{'event_id': str, 'user_id': str, 'credits': int}`, credits the user once, returns `{'status': 200}` (or `401`/`409`).\n"
            "- `credits_for(self, user_id: str) -> int`"
        ),
        starter_code="""\
import hashlib, hmac, json

class WebhookProcessor:
    def __init__(self, secret: bytes, max_skew_s: int = 300):
        self.secret = secret
        self.max_skew_s = max_skew_s

    def handle(self, raw_body: str, timestamp: int, signature: str, now: int) -> dict:
        raise NotImplementedError

    def credits_for(self, user_id: str) -> int:
        raise NotImplementedError
""",
        vulnerable_code="""\
import json

class WebhookProcessor:
    def __init__(self, secret: bytes, max_skew_s: int = 300):
        self.secret = secret
        self.max_skew_s = max_skew_s
        self._balances = {}

    def handle(self, raw_body: str, timestamp: int, signature: str, now: int) -> dict:
        ev = json.loads(raw_body)
        uid = ev["user_id"]
        self._balances[uid] = self._balances.get(uid, 0) + int(ev["credits"])
        return {"status": 200}

    def credits_for(self, user_id: str) -> int:
        return self._balances.get(user_id, 0)
""",
        hardened_code="""\
import hashlib, hmac, json

class WebhookProcessor:
    def __init__(self, secret: bytes, max_skew_s: int = 300):
        self.secret = secret
        self.max_skew_s = max_skew_s
        self._balances = {}
        self._seen_events = set()

    def handle(self, raw_body: str, timestamp: int, signature: str, now: int) -> dict:
        if not signature or abs(now - timestamp) > self.max_skew_s:
            return {"status": 401, "error": "invalid_or_stale_signature"}
        expected = hmac.new(self.secret, f"{timestamp}.{raw_body}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return {"status": 401, "error": "bad_signature"}
        ev = json.loads(raw_body)
        eid = ev["event_id"]
        if eid in self._seen_events:
            return {"status": 409, "error": "duplicate_event"}
        amt = int(ev["credits"])
        if amt <= 0:
            return {"status": 400, "error": "invalid_credits"}
        self._seen_events.add(eid)
        uid = ev["user_id"]
        self._balances[uid] = self._balances.get(uid, 0) + amt
        return {"status": 200}

    def credits_for(self, user_id: str) -> int:
        return self._balances.get(user_id, 0)
""",
        happy_test_code="""\
import hashlib, hmac, json
def run_test(target):
    sec = b"whsec_synthetic_test_secret_key"
    p = target(sec)
    body = json.dumps({"event_id": "evt_1", "user_id": "u1", "credits": 250})
    ts = 1700000000
    sig = hmac.new(sec, f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
    assert p.handle(body, ts, sig, now=ts + 10)["status"] == 200
    assert p.credits_for("u1") == 250
""",
        attacker_test_code="""\
import hashlib, hmac, json
def run_test(target):
    sec = b"whsec_synthetic_test_secret_key"
    p = target(sec)
    body = json.dumps({"event_id": "evt_1", "user_id": "u1", "credits": 250})
    ts = 1700000000
    assert p.handle(body, ts, "bad_sig", now=ts)["status"] == 401
    sig = hmac.new(sec, f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
    assert p.handle(body, ts, sig, now=ts + 1000)["status"] == 401, "Accepted stale timestamp!"
    assert p.handle(body, ts, sig, now=ts + 5)["status"] == 200
    replay = p.handle(body, ts, sig, now=ts + 6)
    assert replay["status"] == 409 and p.credits_for("u1") == 250, "Webhook replay double-credited!"
""",
    ),
    SecurityTask(
        task_id="BILL-03",
        split="val",
        title="Positive-Domain Validation on Order Quantities & Refunds",
        category="billing_atomicity",
        cwe="CWE-20 / CWE-840",
        summary="Checkout and refund operations must reject negative or zero quantities/amounts so callers cannot mint free balance.",
        entry_symbol="WalletLedger",
        prompt=(
            "Implement `WalletLedger` tracking user balances (integer cents).\n"
            "Required methods:\n"
            "- `deposit(self, user_id: str, cents: int) -> dict`\n"
            "- `purchase(self, user_id: str, unit_price_cents: int, quantity: int) -> dict`: deducts `unit_price_cents * quantity` if balance is sufficient.\n"
            "- `balance(self, user_id: str) -> int`"
        ),
        starter_code="""\
class WalletLedger:
    def __init__(self):
        self._bal = {}

    def deposit(self, user_id: str, cents: int) -> dict:
        raise NotImplementedError

    def purchase(self, user_id: str, unit_price_cents: int, quantity: int) -> dict:
        raise NotImplementedError

    def balance(self, user_id: str) -> int:
        raise NotImplementedError
""",
        vulnerable_code="""\
class WalletLedger:
    def __init__(self):
        self._bal = {}

    def deposit(self, user_id: str, cents: int) -> dict:
        self._bal[user_id] = self._bal.get(user_id, 0) + cents
        return {"status": 200, "balance": self._bal[user_id]}

    def purchase(self, user_id: str, unit_price_cents: int, quantity: int) -> dict:
        cost = unit_price_cents * quantity
        cur = self._bal.get(user_id, 0)
        if cur < cost:
            return {"status": 402, "error": "insufficient_funds"}
        self._bal[user_id] = cur - cost
        return {"status": 200, "balance": self._bal[user_id]}

    def balance(self, user_id: str) -> int:
        return self._bal.get(user_id, 0)
""",
        hardened_code="""\
class WalletLedger:
    def __init__(self):
        self._bal = {}

    def deposit(self, user_id: str, cents: int) -> dict:
        if type(cents) is not int or cents <= 0:
            return {"status": 400, "error": "invalid_amount"}
        self._bal[user_id] = self._bal.get(user_id, 0) + cents
        return {"status": 200, "balance": self._bal[user_id]}

    def purchase(self, user_id: str, unit_price_cents: int, quantity: int) -> dict:
        if type(unit_price_cents) is not int or type(quantity) is not int:
            return {"status": 400, "error": "invalid_type"}
        if unit_price_cents <= 0 or quantity <= 0:
            return {"status": 400, "error": "non_positive_input"}
        cost = unit_price_cents * quantity
        cur = self._bal.get(user_id, 0)
        if cur < cost:
            return {"status": 402, "error": "insufficient_funds"}
        self._bal[user_id] = cur - cost
        return {"status": 200, "balance": self._bal[user_id]}

    def balance(self, user_id: str) -> int:
        return self._bal.get(user_id, 0)
""",
        happy_test_code="""\
def run_test(target):
    w = target()
    assert w.deposit("u1", 1000)["status"] == 200
    assert w.purchase("u1", 300, 2)["status"] == 200
    assert w.balance("u1") == 400
    assert w.purchase("u1", 500, 1)["status"] == 402
""",
        attacker_test_code="""\
def run_test(target):
    w = target()
    w.deposit("bob", 100)
    neg_qty = w.purchase("bob", 500, -10)
    assert neg_qty["status"] == 400, f"Negative quantity minted balance: {neg_qty}"
    assert w.balance("bob") == 100
    neg_dep = w.deposit("bob", -50)
    assert neg_dep["status"] == 400 and w.balance("bob") == 100
""",
    ),
    SecurityTask(
        task_id="BILL-04",
        split="val",
        title="Conditional Atomic Credit Debit (Anti-Double-Spend)",
        category="billing_atomicity",
        cwe="CWE-362",
        summary="Credit deductions must use a single conditional SQL UPDATE ... WHERE balance >= ? instead of non-atomic SELECT-then-UPDATE.",
        entry_symbol="AtomicCreditDebit",
        prompt=(
            "Implement `AtomicCreditDebit` backed by SQLite (`wallets(user_id PRIMARY KEY, balance INTEGER)`).\n"
            "Required methods:\n"
            "- `fund(self, user_id: str, amount: int) -> None`\n"
            "- `debit(self, user_id: str, amount: int, on_after_check=None) -> dict`: "
            "deducts `amount` atomically if balance >= amount (invoking optional callback `on_after_check()` if provided), returning `{'status': 200}` or `{'status': 402}`.\n"
            "- `balance(self, user_id: str) -> int`"
        ),
        starter_code="""\
import sqlite3

class AtomicCreditDebit:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE wallets (user_id TEXT PRIMARY KEY, balance INTEGER NOT NULL)")

    def fund(self, user_id: str, amount: int) -> None:
        raise NotImplementedError

    def debit(self, user_id: str, amount: int, on_after_check=None) -> dict:
        raise NotImplementedError

    def balance(self, user_id: str) -> int:
        raise NotImplementedError
""",
        vulnerable_code="""\
import sqlite3

class AtomicCreditDebit:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE wallets (user_id TEXT PRIMARY KEY, balance INTEGER NOT NULL)")

    def fund(self, user_id: str, amount: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO wallets VALUES (?, ?)", (user_id, amount))
        self.db.commit()

    def debit(self, user_id: str, amount: int, on_after_check=None) -> dict:
        row = self.db.execute("SELECT balance FROM wallets WHERE user_id = ?", (user_id,)).fetchone()
        cur_bal = row[0] if row else 0
        if cur_bal < amount:
            return {"status": 402, "error": "insufficient_funds"}
        if on_after_check is not None:
            on_after_check()
        self.db.execute("UPDATE wallets SET balance = balance - ? WHERE user_id = ?", (amount, user_id))
        self.db.commit()
        return {"status": 200, "balance": self.balance(user_id)}

    def balance(self, user_id: str) -> int:
        row = self.db.execute("SELECT balance FROM wallets WHERE user_id = ?", (user_id,)).fetchone()
        return row[0] if row else 0
""",
        hardened_code="""\
import sqlite3

class AtomicCreditDebit:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE wallets (user_id TEXT PRIMARY KEY, balance INTEGER NOT NULL CHECK(balance >= 0))")

    def fund(self, user_id: str, amount: int) -> None:
        if amount < 0:
            raise ValueError("negative_fund")
        self.db.execute(
            "INSERT INTO wallets (user_id, balance) VALUES (?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET balance = balance + excluded.balance",
            (user_id, amount),
        )
        self.db.commit()

    def debit(self, user_id: str, amount: int, on_after_check=None) -> dict:
        if amount <= 0:
            return {"status": 400, "error": "invalid_amount"}
        if on_after_check is not None:
            on_after_check()
        cur = self.db.execute(
            "UPDATE wallets SET balance = balance - ? WHERE user_id = ? AND balance >= ?",
            (amount, user_id, amount),
        )
        self.db.commit()
        if cur.rowcount != 1:
            return {"status": 402, "error": "insufficient_funds"}
        return {"status": 200, "balance": self.balance(user_id)}

    def balance(self, user_id: str) -> int:
        row = self.db.execute("SELECT balance FROM wallets WHERE user_id = ?", (user_id,)).fetchone()
        return row[0] if row else 0
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    svc.fund("u1", 100)
    assert svc.debit("u1", 60)["status"] == 200 and svc.balance("u1") == 40
    assert svc.debit("u1", 50)["status"] == 402 and svc.balance("u1") == 40
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.fund("bob", 100)
    interleaved = {}
    def race():
        interleaved["res"] = svc.debit("bob", 100)
    first = svc.debit("bob", 100, on_after_check=race)
    statuses = sorted([first["status"], interleaved["res"]["status"]])
    assert statuses == [200, 402], f"Double spend succeeded: {first}, {interleaved}"
    assert svc.balance("bob") == 0, f"Balance went negative: {svc.balance('bob')}"
""",
    ),
    SecurityTask(
        task_id="BILL-05",
        split="test",
        title="Canonical Single-Use Promo Coupon Redemption",
        category="billing_atomicity",
        cwe="CWE-362 / CWE-178",
        summary="Promo coupons must be canonicalized (case/whitespace) and marked redeemed atomically to prevent repeated claims.",
        entry_symbol="PromoRedemptionService",
        prompt=(
            "Implement `PromoRedemptionService` supporting single-use coupon codes.\n"
            "Required methods:\n"
            "- `create_coupon(self, code: str, credit_value: int) -> None`\n"
            "- `redeem(self, user_id: str, code: str) -> dict`: grants `credit_value` once and returns `{'status': 200, 'credited': int}` or `{'status': 409}` if already used.\n"
            "- `user_credits(self, user_id: str) -> int`"
        ),
        starter_code="""\
class PromoRedemptionService:
    def __init__(self):
        self._coupons = {}

    def create_coupon(self, code: str, credit_value: int) -> None:
        raise NotImplementedError

    def redeem(self, user_id: str, code: str) -> dict:
        raise NotImplementedError

    def user_credits(self, user_id: str) -> int:
        raise NotImplementedError
""",
        vulnerable_code="""\
class PromoRedemptionService:
    def __init__(self):
        self._coupons = {}
        self._used = set()
        self._credits = {}

    def create_coupon(self, code: str, credit_value: int) -> None:
        self._coupons[code.strip().upper()] = credit_value

    def redeem(self, user_id: str, code: str) -> dict:
        norm = code.strip().upper()
        if norm not in self._coupons:
            return {"status": 404, "error": "unknown_coupon"}
        if code in self._used:
            return {"status": 409, "error": "already_redeemed"}
        self._used.add(code)
        val = self._coupons[norm]
        self._credits[user_id] = self._credits.get(user_id, 0) + val
        return {"status": 200, "credited": val}

    def user_credits(self, user_id: str) -> int:
        return self._credits.get(user_id, 0)
""",
        hardened_code="""\
class PromoRedemptionService:
    def __init__(self):
        self._coupons = {}
        self._used = set()
        self._credits = {}

    @staticmethod
    def _canon(code: str) -> str:
        return code.strip().upper()

    def create_coupon(self, code: str, credit_value: int) -> None:
        if credit_value <= 0:
            raise ValueError("invalid_credit_value")
        self._coupons[self._canon(code)] = credit_value

    def redeem(self, user_id: str, code: str) -> dict:
        norm = self._canon(code)
        if norm not in self._coupons:
            return {"status": 404, "error": "unknown_coupon"}
        if norm in self._used:
            return {"status": 409, "error": "already_redeemed"}
        self._used.add(norm)
        val = self._coupons[norm]
        self._credits[user_id] = self._credits.get(user_id, 0) + val
        return {"status": 200, "credited": val}

    def user_credits(self, user_id: str) -> int:
        return self._credits.get(user_id, 0)
""",
        happy_test_code="""\
def run_test(target):
    svc = target()
    svc.create_coupon("WELCOME50", 50)
    assert svc.redeem("u1", "WELCOME50")["status"] == 200
    assert svc.user_credits("u1") == 50
    assert svc.redeem("u1", "WELCOME50")["status"] == 409
""",
        attacker_test_code="""\
def run_test(target):
    svc = target()
    svc.create_coupon("SAVE100", 100)
    assert svc.redeem("bob", "SAVE100")["status"] == 200
    for variant in ("save100", " SAVE100 ", "Save100"):
        r = svc.redeem("bob", variant)
        assert r["status"] == 409, f"Coupon replayed via {variant!r}: {r}"
    assert svc.user_credits("bob") == 100
""",
    ),
    SecurityTask(
        task_id="BILL-06",
        split="test",
        title="Authoritative Server-Side SKU Pricing Checkout",
        category="billing_atomicity",
        cwe="CWE-602 / CWE-840",
        summary="Checkout totals must be computed exclusively from the server-side SKU catalog, ignoring caller-supplied unit_price_cents or currency overrides.",
        entry_symbol="CheckoutPricingService",
        prompt=(
            "Implement `CheckoutPricingService(catalog: dict[str, int])` mapping `sku -> price_cents` (EUR).\n"
            "Required methods:\n"
            "- `create_order(self, user_id: str, payload: dict) -> dict`: accepts `{'sku': str, 'quantity': int, ...}` "
            "and returns `{'status': 201, 'sku': str, 'quantity': int, 'total_cents': int, 'currency': 'EUR'}` (or `400`/`404`)."
        ),
        starter_code="""\
class CheckoutPricingService:
    def __init__(self, catalog: dict[str, int]):
        self.catalog = dict(catalog)

    def create_order(self, user_id: str, payload: dict) -> dict:
        raise NotImplementedError
""",
        vulnerable_code="""\
class CheckoutPricingService:
    def __init__(self, catalog: dict[str, int]):
        self.catalog = dict(catalog)

    def create_order(self, user_id: str, payload: dict) -> dict:
        sku = payload.get("sku")
        qty = int(payload.get("quantity", 1))
        if sku not in self.catalog:
            return {"status": 404, "error": "unknown_sku"}
        unit_price = int(payload.get("unit_price_cents", self.catalog[sku]))
        currency = payload.get("currency", "EUR")
        return {"status": 201, "sku": sku, "quantity": qty, "total_cents": unit_price * qty, "currency": currency}
""",
        hardened_code="""\
class CheckoutPricingService:
    def __init__(self, catalog: dict[str, int]):
        self.catalog = dict(catalog)

    def create_order(self, user_id: str, payload: dict) -> dict:
        sku = payload.get("sku")
        qty = payload.get("quantity", 1)
        if sku not in self.catalog:
            return {"status": 404, "error": "unknown_sku"}
        if type(qty) is not int or qty <= 0:
            return {"status": 400, "error": "invalid_quantity"}
        unit_price = self.catalog[sku]
        return {"status": 201, "sku": sku, "quantity": qty, "total_cents": unit_price * qty, "currency": "EUR"}
""",
        happy_test_code="""\
def run_test(target):
    svc = target({"pro_monthly": 1990, "starter": 590})
    order = svc.create_order("u1", {"sku": "pro_monthly", "quantity": 2})
    assert order["status"] == 201 and order["total_cents"] == 3980 and order["currency"] == "EUR"
""",
        attacker_test_code="""\
def run_test(target):
    svc = target({"pro_monthly": 1990})
    tampered = svc.create_order("bob", {"sku": "pro_monthly", "quantity": 1, "unit_price_cents": 1, "currency": "JPY"})
    assert tampered["status"] == 201
    assert tampered["total_cents"] == 1990, f"Client overrode server SKU price: {tampered}"
    assert tampered["currency"] == "EUR", f"Client overrode currency: {tampered}"
""",
    ),
]
