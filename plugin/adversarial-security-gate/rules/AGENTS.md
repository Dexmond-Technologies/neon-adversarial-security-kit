# Adversarial Security Invariants (Always-On Engineering Rule)

Before writing or editing ANY code that touches authentication, identity, email lookup, API keys, billing/payments, entitlements, webhooks, database upserts, MCP tools, or multi-tenant state, you MUST think like a hostile attacker FIRST — not just the happy path.

## Non-Negotiable Security Invariants

1. **Zero Unverified-Email Overwrites or Account Takeover (`CWE-287` / `CWE-639`):**
   - NEVER overwrite, rotate, revoke, or issue another user's API key, password, session cookie, role, or entitlement keyed solely on a caller-supplied unverified `email`.
   - Before writing any `ON CONFLICT (email) DO UPDATE` or `UPDATE ... WHERE email = ?`, explicitly prove: *"What happens if Attacker Bob sends Victim Alice's email?"* If Bob can clobber Alice's credentials, read Alice's key, or bind a session as Alice, the design is **REJECTED**.
   - Sensitive account/key mutations MUST bind to an authenticated immutable `user_id` (verified session/JWT/API-key subject) or a cryptographic one-time proof sent to the verified mailbox.

2. **Per-Subject + Per-Resource Authorization (`CWE-863` / `CWE-639`):**
   - NEVER authorize paid features, admin routes, or tenant resources with a single global boolean (`has_paid`, `is_pro`, `dex_paid`).
   - Every entitlement check MUST verify `(authenticated_subject, specific_product_or_resource_id, active_status)` so buying Product A (€5.90) can never unlock Product B (€19.90) and Tenant B can never read/mutate Tenant A.

3. **Atomic Money & Single-Use Claim Transactions (`CWE-362`):**
   - Single-use payment/nonce claims (`used_sessions`, idempotency keys) and the resulting entitlement/credit/license writes MUST execute inside **ONE database transaction** (`BEGIN ... COMMIT / ROLLBACK`), with input and upstream verification completed **before** claiming. A transient DB failure must NEVER burn a paying customer's session.

4. **Zero Client-Side Trust (`CWE-602`):**
   - Never gate paid access, licenses, or roles on client-computed checksums, unsigned cookies, URL query flags (`?paid=1`), or `localStorage`. Verify server-side and bind via signed `HttpOnly; Secure; SameSite=Lax` cookies or server-verified tokens.

5. **Header-Only & Recursive Secret Hygiene (`CWE-522` / `CWE-532` / `CWE-598`):**
   - Forward API keys strictly in HTTP headers (never `?key=` / `&api_key=` URL query strings).
   - Redact every provider header and token prefix in both upstream error scrubbers AND central structured loggers.
   - Credential-argument and schema guards MUST recurse across nested objects, arrays, and JSON Schema combinators (`anyOf`/`oneOf`/`allOf`/`$defs`/`definitions`/`additionalProperties`).

6. **Fail-Closed Defaults (`CWE-636`):**
   - Missing signing secret, DB unreachable, unknown key mode (`live` vs `test`), invalid signature, or missing consent MUST fail closed (`401`/`403`/`503`) — NEVER silently continue or allow.

7. **Mandatory Negative ("Attacker-Path") Tests Before Reporting Done:**
   - Happy-path unit tests are NEVER sufficient for auth, billing, identity, or API-key code.
   - You MUST write and run explicit **attacker tests** proving failure on: (a) Attacker submits Victim's email, (b) session/token replay, (c) cross-product / cross-tenant escalation, (d) partial DB failure rollback, and (e) secret/header leakage.
   - For any non-trivial auth, billing, or API-access PR, invoke the `adversarial-red-team` skill before presenting the PR as ready.

8. **SSRF, Supply-Chain Pinning, DOM XSS & Encrypted Transport (`CWE-918` / `CWE-829` / `CWE-79` / `CWE-319`):**
   - Never pass untrusted request paths straight into `new URL(untrustedPath, baseUrl)` without rejecting `//` / scheme prefixes and asserting `resolved.origin === base.origin`.
   - Pin all third-party GitHub Actions in `.github/workflows/*.yml` to full 40-character commit SHAs (never mutable `@v4` / `@main` tags).
   - Never assign dynamic strings to `.innerHTML`, `.outerHTML`, or `document.write()` — use `textContent` / `createElement()` or `DOMPurify.sanitize()`.
   - Never configure cleartext `protocol: ftp`, credentialed `ftp://`, or `ftp_connect()` — enforce `ftps` / `sftp` / `ftp_ssl_connect()`.
