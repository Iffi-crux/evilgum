# Phase 31 — gateway bypass prevention and adapter-only credentials (ASK-019)

## Objective & Threat Model

Developers and AI agents often bypass security proxies by hardcoding direct API keys
(e.g., GitHub tokens, cloud credentials) directly in application code, client
environments, or prompt templates. This fragments enforcement and evades gateway
governance.

Phase 31 enforces two complementary controls:
1. **Adapter-Only Credentials**: Authoritative downstream provider credentials
   remain strictly adapter-side; they are never issued to, held by, or returned
   to agents or developers.
2. **Direct Key Scanning & Bypass Detection**:
   - Gateway scans inbound tool calls and headers, rejecting any request containing
     direct provider API key patterns (fail-closed).
   - Adapters enforce mandatory signed gateway attestation; direct calls without
     valid mediation are rejected (403) and recorded as `BYPASSED` events in `CoverageLedger`.

## Enforced Boundaries

### 1. Inbound Direct Key Scanning (`DirectKeyScanner`)
Scans tool parameters, headers, and request payloads for known API key signatures:
- GitHub Personal Access Tokens (`ghp_[A-Za-z0-9_]{36,255}`, `github_pat_...`)
- AWS Access Keys (`AKIA[0-9A-Z]{16}`)
- OpenAI / AI service keys (`sk-[A-Za-z0-9_-]{20,255}`)
- Generic high-entropy Bearer secrets in tool arguments
Any detected key raises `DirectKeyProhibitedError` and aborts the request before dispatch.

### 2. Adapter-Only Credential Isolation (`AdapterCredentialStore`)
- Credentials are encrypted or pinned in adapter memory.
- Credentials map strictly by exact provider action (e.g. read vs. write isolation).
- Never serialized in receipts, audit logs, or error responses.

### 3. Attempted Direct Bypass Enforcement
- Direct adapter calls lacking valid signed `x-evilgum-attestation` tokens return 403.
- Records structured `BYPASSED` coverage event in `CoverageLedger`.
- Emits high-severity security audit alert for developer/agent bypass attempts.

## Acceptance Criteria

- Detect and reject direct hardcoded API keys submitted in tool arguments.
- Prove authoritative credentials reside strictly in the adapter and cannot be extracted.
- Attempted direct bypasses to adapters without gateway attestation fail closed and record bypass evidence.
- Full regression suite passes.

