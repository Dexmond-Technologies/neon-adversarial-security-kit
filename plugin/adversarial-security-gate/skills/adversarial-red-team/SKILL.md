---
name: adversarial-red-team
description: >-
  Run an independent adversarial red-team review before opening or finalizing any PR
  touching authentication, identity, email lookup, API keys, billing, payments,
  entitlements, webhooks, multi-tenant routes, or MCP tool execution.
---

# Adversarial Red-Team Review Procedure

When you have written or modified code in any security-sensitive area (auth, registration, email upserts, API keys, billing/Stripe, entitlements, webhooks, RBAC, MCP servers, or gateway adapters), execute this adversarial review BEFORE marking the task done.

## Step 1: Threat-Model Every Modified Entrypoint
For every modified route, handler, SQL query, or client script, explicitly list:
- **Caller-controlled inputs** (headers, JSON body, query params, cookies, path params).
- **Trust boundary** (what is cryptographically verified vs. attacker-controlled strings).
- **State mutated** (DB tables, cookies, tokens, credits, entitlements, external APIs).

## Step 2: Run the 7 Mandatory Attack Probes
Act as a hostile external attacker ("Bob") targeting an existing paying user ("Alice"):
1. **Unverified-Email Takeover (`CWE-287` / `CWE-639`):** Can Bob pass `alice@company.com` to overwrite Alice's API key, reset Alice's access, receive Alice's credentials, or bind a session as Alice?
2. **Cross-Tenant / Cross-Product IDOR (`CWE-863`):** Can Bob buy the cheapest tier/product or use his own valid key to access Alice's records or a higher-tier product?
3. **Replay & Partial-Failure Burn (`CWE-362`):** Can Bob replay a payment/webhook/nonce concurrently, or does a mid-flight DB error burn a legitimate customer's payment?
4. **Client-Side Bypass (`CWE-602`):** Can Bob flip `localStorage`, forge a client checksum, or craft `?paid=1` to unlock protected functionality without server proof?
5. **Secret & Key Leakage (`CWE-522` / `CWE-532` / `CWE-598`):** Do keys appear in URLs (`?key=`), central logs, error responses, or nested MCP tool arguments?
6. **Injection & Prompt-Injection Bypass (`CWE-89` / `OWASP LLM01`):** Are SQL inputs strictly parameterized? Are caller-supplied `system`/`systemInstruction` prompts and nested tool outputs scanned as untrusted input?
7. **Fail-Open Paths (`CWE-636`):** If the DB, signing secret, env var, or upstream verifier fails, does the endpoint deny (`401`/`403`/`503`)?

## Step 3: Independent Red-Team Subagent Pass (Required for High-Risk PRs)
For PRs modifying auth, API-key management, or payment/entitlement flows, spawn a read-only `research` (or `self`) subagent tasked ONLY with breaking the diff and reporting concrete `file:line` exploits.

## Step 4: Verify Negative Tests Pass
Confirm automated tests exist and PASS for both:
- Legitimate user happy path, AND
- Every applicable attacker probe above (explicitly verifying the attack is rejected and state remains uncorrupted).

## Output Checklist
Include a concise **Adversarial Review Verdict** (`PASS` or `BLOCKED` with `file:line` findings fixed) before reporting the task complete.
