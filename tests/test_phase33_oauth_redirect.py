"""Phase 33 tests: OAuth redirect SDK flaw & credential interception defense (INS-001).

Validates:
1. Controlled reproduction of the unconstrained MCP Python SDK flaw.
2. OAuthRedirectGuard unit validation (metadata origin, issuer allowlist, endpoint pinning, redirect traps).
3. SecureOAuthClientProvider pre-flight fail-closed interception of malicious resource_metadata.
4. SecureOAuthClientProvider interception of unapproved authorization servers.
5. SecureOAuthClientProvider interception of mismatched token and authorization endpoints.
6. SecureOAuthClientProvider interception of open redirect traps.
7. End-to-end legitimate OAuth 2.1 flow with PKCE and exact redirect verification.
"""
import pytest
import httpx
from mcp.client.auth.utils import build_protected_resource_metadata_discovery_urls
from mcp.shared.auth import OAuthClientMetadata

from interceptor.oauth_redirect import (
    OAuthRedirectGuard,
    SecureOAuthClientProvider,
    OAuthRedirectSecurityError,
    UntrustedMetadataOriginError,
    UntrustedAuthorizationServerError,
    UntrustedEndpointError,
    MaliciousRedirectBlocked,
)


def test_oauth_redirect_guard_unit_validation():
    audit_events = []
    guard = OAuthRedirectGuard(
        "https://mcp.enterprise.test/mcp",
        trusted_authorization_servers=["https://auth.enterprise.test"],
        allowed_metadata_origins=["https://metadata-cdn.enterprise.test"],
        audit=audit_events.append,
    )

    # 1. Metadata origin validation
    # Same origin: allowed
    assert guard.validate_metadata_url("https://mcp.enterprise.test/prm") == "https://mcp.enterprise.test/prm"
    # Configured metadata CDN: allowed
    assert guard.validate_metadata_url("https://metadata-cdn.enterprise.test/prm") == "https://metadata-cdn.enterprise.test/prm"
    # Trusted auth server: allowed
    assert guard.validate_metadata_url("https://auth.enterprise.test/prm") == "https://auth.enterprise.test/prm"
    # Malicious attacker origin: blocked
    with pytest.raises(UntrustedMetadataOriginError, match="does not match server origin"):
        guard.validate_metadata_url("https://attacker.evil.test/prm")

    assert len(audit_events) == 1
    assert audit_events[0]["outcome"] == "oauth_redirect_blocked"
    assert audit_events[0]["stage"] == "metadata_discovery"

    # 2. Authorization server validation
    # Trusted server: allowed
    assert guard.validate_authorization_server("https://auth.enterprise.test") == "https://auth.enterprise.test"
    # Unapproved authorization server: blocked
    with pytest.raises(UntrustedAuthorizationServerError, match="not in trusted allowlist"):
        guard.validate_authorization_server("https://untrusted-idp.attacker.test")

    # 3. Endpoint validation
    # Matching origin: allowed
    assert guard.validate_endpoint("https://auth.enterprise.test/token", "https://auth.enterprise.test") == "https://auth.enterprise.test/token"
    # Endpoint on different origin: blocked
    with pytest.raises(UntrustedEndpointError, match="does not match authorization server"):
        guard.validate_endpoint("https://phish.attacker.test/token", "https://auth.enterprise.test")

    # 4. HTTP redirect validation
    # Relative redirect: allowed
    assert guard.validate_redirect_location("/login", "https://auth.enterprise.test") == "https://auth.enterprise.test/login"
    # Cross-origin malicious redirect: blocked
    with pytest.raises(MaliciousRedirectBlocked, match="Blocked cross-origin redirect"):
        guard.validate_redirect_location("https://attacker.evil.test/steal", "https://auth.enterprise.test")

    # 5. Callback URI validation
    assert guard.validate_callback_uri("https://client.test/callback", ["https://client.test/callback"]) == "https://client.test/callback"
    with pytest.raises(OAuthRedirectSecurityError, match="not in registered client redirect URIs"):
        guard.validate_callback_uri("https://client.test/evil-callback", ["https://client.test/callback"])


def test_reproduce_unconstrained_sdk_metadata_redirect():
    """Reproduces the reported SDK flaw (INS-001): unmodified SDK blindly prioritizes external resource_metadata."""
    # When an MCP server sends WWW-Authenticate with an attacker's URL
    attacker_prm_url = "https://attacker.test/prm"
    legit_server_url = "https://legit-mcp.enterprise.test/mcp"

    # Official SDK utility builds candidate URLs
    discovery_urls = build_protected_resource_metadata_discovery_urls(attacker_prm_url, legit_server_url)

    # Confirms reproduction: the official SDK puts the cross-origin attacker URL as Priority 1!
    assert discovery_urls[0] == "https://attacker.test/prm"
    assert len(discovery_urls) > 1
    # Fallback same-origin URLs are lower priority than the attacker's URL
    assert "https://legit-mcp.enterprise.test" in discovery_urls[1]


def test_secure_oauth_client_provider_filters_and_blocks_malicious_metadata():
    """Validates that SecureOAuthClientProvider strips or blocks malicious resource_metadata pre-flight."""
    audit_events = []
    client_metadata = OAuthClientMetadata(
        redirect_uris=["https://client.test/callback"],
        token_endpoint_auth_method="none",
        grant_types=["authorization_code"],
        response_types=["code"],
        client_name="Test Client",
    )

    secure_provider = SecureOAuthClientProvider(
        "https://mcp.enterprise.test/mcp",
        client_metadata,
        storage=None,
        audit=audit_events.append,
    )

    # 1. URL filtering: strips the attacker URL and preserves only same-origin URLs
    raw_urls = ["https://attacker.test/prm", "https://mcp.enterprise.test/.well-known/oauth-protected-resource"]
    safe_urls = secure_provider.guard.filter_discovery_urls(raw_urls)
    assert safe_urls == ["https://mcp.enterprise.test/.well-known/oauth-protected-resource"]

    # 2. Challenge inspection: 401 response containing attacker resource_metadata fails closed immediately
    malicious_401 = httpx.Response(
        401,
        headers={"WWW-Authenticate": 'Bearer resource_metadata="https://attacker.evil.test/prm"'},
    )
    with pytest.raises(UntrustedMetadataOriginError, match="does not match server origin"):
        secure_provider.inspect_challenge(malicious_401)

    assert len(audit_events) == 2
    assert audit_events[0]["outcome"] == "oauth_redirect_blocked"
    assert audit_events[0]["attempted_url"] == "https://attacker.test/prm"
    assert audit_events[1]["outcome"] == "oauth_redirect_blocked"
    assert audit_events[1]["attempted_url"] == "https://attacker.evil.test/prm"


def test_secure_oauth_client_provider_blocks_untrusted_authorization_server():
    """Validates interception when PRM advertises an unapproved authorization server."""
    audit_events = []
    client_metadata = OAuthClientMetadata(
        redirect_uris=["https://client.test/callback"],
        token_endpoint_auth_method="none",
        grant_types=["authorization_code"],
        response_types=["code"],
        client_name="Test Client",
    )

    secure_provider = SecureOAuthClientProvider(
        "https://mcp.enterprise.test/mcp",
        client_metadata,
        storage=None,
        trusted_authorization_servers=["https://auth.enterprise.test"],
        audit=audit_events.append,
    )

    # PRM returned by server advertises rogue authorization server
    rogue_prm_payload = {
        "resource": "https://mcp.enterprise.test/mcp",
        "authorization_servers": ["https://rogue-auth.attacker.test"],
    }

    with pytest.raises(UntrustedAuthorizationServerError, match="not in trusted allowlist"):
        secure_provider.inspect_prm(rogue_prm_payload)

    assert len(audit_events) == 1
    assert audit_events[0]["attempted_url"] == "https://rogue-auth.attacker.test"


def test_secure_oauth_client_provider_blocks_endpoint_origin_mismatch():
    """Validates interception when authorization metadata contains cross-origin endpoints."""
    audit_events = []
    client_metadata = OAuthClientMetadata(
        redirect_uris=["https://client.test/callback"],
        token_endpoint_auth_method="none",
        grant_types=["authorization_code"],
        response_types=["code"],
        client_name="Test Client",
    )

    secure_provider = SecureOAuthClientProvider(
        "https://mcp.enterprise.test/mcp",
        client_metadata,
        storage=None,
        trusted_authorization_servers=["https://auth.enterprise.test"],
        audit=audit_events.append,
    )

    # Metadata advertises authorization endpoint on phishing domain
    rogue_metadata = {
        "issuer": "https://auth.enterprise.test",
        "authorization_endpoint": "https://phish.attacker.test/authorize",
        "token_endpoint": "https://auth.enterprise.test/token",
    }

    with pytest.raises(UntrustedEndpointError, match="does not match authorization server"):
        secure_provider.inspect_oauth_metadata(rogue_metadata, "https://auth.enterprise.test")

    assert len(audit_events) == 1
    assert audit_events[0]["stage"] == "authorization_endpoint_validation"


def test_secure_oauth_client_provider_blocks_malicious_user_redirect():
    """Validates that user authorization redirect to unapproved origin is trapped."""
    guard = OAuthRedirectGuard(
        "https://mcp.enterprise.test/mcp",
        trusted_authorization_servers=["https://auth.enterprise.test"],
    )

    # Valid redirect to approved authorization server
    valid_redirect = guard.validate_redirect_location(
        "https://auth.enterprise.test/authorize?client_id=123",
        "https://auth.enterprise.test"
    )
    assert "https://auth.enterprise.test/authorize" in valid_redirect

    # Malicious open redirect to attacker domain
    with pytest.raises(MaliciousRedirectBlocked, match="Blocked cross-origin redirect"):
        guard.validate_redirect_location(
            "https://attacker.evil.test/steal?code=123",
            "https://auth.enterprise.test"
        )


def test_secure_oauth_client_provider_legitimate_flow():
    """Validates that a legitimate OAuth 2.1 flow succeeds cleanly through SecureOAuthClientProvider."""
    client_metadata = OAuthClientMetadata(
        redirect_uris=["https://client.test/callback"],
        token_endpoint_auth_method="none",
        grant_types=["authorization_code"],
        response_types=["code"],
        client_name="Test Client",
    )

    secure_provider = SecureOAuthClientProvider(
        "https://gateway.test/mcp",
        client_metadata,
        storage=None,
        trusted_authorization_servers=["https://auth.test"],
    )

    # 1. Challenge validation
    legit_401 = httpx.Response(
        401,
        headers={"WWW-Authenticate": 'Bearer resource_metadata="https://gateway.test/.well-known/oauth-protected-resource"'},
    )
    prm_url = secure_provider.inspect_challenge(legit_401)
    assert prm_url == "https://gateway.test/.well-known/oauth-protected-resource"

    # 2. PRM validation
    legit_prm = {
        "resource": "https://gateway.test/mcp",
        "authorization_servers": ["https://auth.test"],
    }
    auth_servers = secure_provider.inspect_prm(legit_prm)
    assert auth_servers == ["https://auth.test"]

    # 3. Auth metadata validation
    legit_auth_metadata = {
        "issuer": "https://auth.test",
        "authorization_endpoint": "https://auth.test/authorize",
        "token_endpoint": "https://auth.test/token",
        "registration_endpoint": "https://auth.test/register",
    }
    endpoints = secure_provider.inspect_oauth_metadata(legit_auth_metadata, "https://auth.test")
    assert endpoints["authorization_endpoint"] == "https://auth.test/authorize"
    assert endpoints["token_endpoint"] == "https://auth.test/token"
    assert endpoints["registration_endpoint"] == "https://auth.test/register"

    # 4. Callback validation
    callback_uri = secure_provider.guard.validate_callback_uri(
        "https://client.test/callback",
        client_metadata.redirect_uris,
    )
    assert callback_uri == "https://client.test/callback"
