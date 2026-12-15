# Phase 33 local verification — 7 November 2026

Command prefix: `.phase01-venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider`.

| Selection | Result |
|---|---|
| tests/test_phase33_oauth_redirect.py --tb=short | 7 passed, 1 warning, 0.79s |
| tests/test_phase27_revocation.py tests/test_phase28_independent_effects.py tests/test_phase29_adversarial_eval.py tests/test_phase30_shadow_agents.py tests/test_phase31_bypass_guard.py tests/test_phase32_containment_timing.py tests/test_phase33_oauth_redirect.py --tb=short | 59 passed, 1 warning, 7.46s |

Both commands exited 0. No failures or skips reported. Warnings include existing starlette multipart pending deprecation.

## Traceable evidence

- **SDK Flaw Controlled Reproduction (`INS-001`)**:
  - `test_reproduce_unconstrained_sdk_metadata_redirect`: Proves that the unmodified
    official MCP Python SDK `build_protected_resource_metadata_discovery_urls` blindly prioritizes
    an untrusted external `resource_metadata` URL (`https://attacker.test/prm`) over same-origin
    endpoints, demonstrating the reported credential interception vector.
- **Fail-Closed Origin & Issuer Protection (`interceptor/oauth_redirect.py`)**:
  - `OAuthRedirectGuard::validate_metadata_url`: Enforces that `WWW-Authenticate`
    `resource_metadata` URLs must match the target server origin or an explicit allowlist
    of trusted metadata origins; cross-origin attacker targets fail closed with `UntrustedMetadataOriginError`.
  - `OAuthRedirectGuard::validate_authorization_server`: Enforces that advertised `authorization_servers`
    must match the client's configured `trusted_authorization_servers`; rogue or unapproved
    identity providers fail closed with `UntrustedAuthorizationServerError`.
  - `OAuthRedirectGuard::validate_endpoint`: Pins authorization, token, and registration endpoints
    to the validated authorization server origin; cross-origin phishing endpoints fail closed with `UntrustedEndpointError`.
  - `OAuthRedirectGuard::validate_redirect_location`: Traps cross-origin HTTP 301/302/307/308 redirects
    during discovery and token exchange, failing closed with `MaliciousRedirectBlocked`.
  - `OAuthRedirectGuard::validate_callback_uri`: Enforces exact match against registered client
    redirect URIs, rejecting wildcard or traversal callbacks.
- **Client Integration (`SecureOAuthClientProvider`)**:
  - Integrates `OAuthRedirectGuard` into an enhanced `OAuthClientProvider`.
  - Intercepts 401 challenges, PRM payloads, authorization server documents, and user redirects
    pre-flight, ensuring attacker infrastructure is never contacted.
  - Generates structured security audit alerts (`oauth_redirect_blocked`) with origin and target metadata.
  - Confirms legitimate OAuth 2.1 discovery and tool execution passes cleanly with PKCE and exact callbacks.

## Incomplete acceptance gates

Real external SaaS identity provider federated logins (e.g. live Google/Okta/Entra OAuth consent
dialogs and real browser redirect flows) remain dependent on external cloud infrastructure.
Local client and gateway origin validation is verified. Earlier acceptance gaps remain open.

No cloud, KOMPLY, Academy, production, credentials or deployment settings changed.
No commit, push or public release performed.

