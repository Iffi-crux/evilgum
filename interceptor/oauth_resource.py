"""OAuth 2.1 protected-resource metadata and bearer challenge helpers.

EvilGum is the resource server, not the authorization server. The configured
public URI is authoritative; request Host headers never influence metadata or
challenge URLs.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

_SCOPE = re.compile(r'^[\x21\x23-\x5b\x5d-\x7e]+$')


def _https_uri(value: str, *, resource: bool = False):
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or parsed.query):
        raise ValueError("OAuth URIs must be credential-free HTTPS without query or fragment")
    if resource and not parsed.path:
        raise ValueError("OAuth resource URI must include the MCP path")
    return parsed


def validate_oauth_config(cfg) -> None:
    if not cfg.oauth_protected_resource_enabled:
        return
    if not cfg.oauth_resource_uri or not cfg.oauth_authorization_servers:
        raise ValueError("OAuth protected resource requires its public URI and authorization server")
    _https_uri(cfg.oauth_resource_uri, resource=True)
    for issuer in cfg.oauth_authorization_servers:
        _https_uri(issuer)
    if cfg.jwt_audience != cfg.oauth_resource_uri:
        raise ValueError("OAuth JWT audience must exactly equal OAUTH_RESOURCE_URI")
    if cfg.oauth_authorization_servers != (cfg.jwt_issuer,):
        raise ValueError("OAuth metadata must advertise exactly the JWT issuer EvilGum accepts")
    if cfg.jwt_jwks_url:
        _https_uri(cfg.jwt_jwks_url)
    all_scopes = set(cfg.oauth_scopes_supported)
    required = set(cfg.oauth_base_scopes)
    if not all_scopes or not required or not required <= all_scopes:
        raise ValueError("OAuth base scopes must be a non-empty subset of supported scopes")
    for tool, scopes in cfg.oauth_tool_scopes.items():
        if not tool or not scopes or not scopes <= all_scopes:
            raise ValueError("OAuth tool scopes must be non-empty subsets of supported scopes")
        required.update(scopes)
    if any(not isinstance(scope, str) or not _SCOPE.fullmatch(scope) for scope in all_scopes | required):
        raise ValueError("Invalid OAuth scope token")


def metadata_path(resource_uri: str) -> str:
    parsed = _https_uri(resource_uri, resource=True)
    path = parsed.path.rstrip("/")
    return "/.well-known/oauth-protected-resource" + path


def metadata_url(resource_uri: str) -> str:
    parsed = _https_uri(resource_uri, resource=True)
    return f"{parsed.scheme}://{parsed.netloc}{metadata_path(resource_uri)}"


def protected_resource_metadata(cfg) -> dict:
    return {
        "resource": cfg.oauth_resource_uri,
        "authorization_servers": list(cfg.oauth_authorization_servers),
        "bearer_methods_supported": ["header"],
        "scopes_supported": sorted(cfg.oauth_scopes_supported),
    }


def bearer_challenge(cfg, *, error: str | None = None, scopes=()) -> str:
    parts = [f'resource_metadata="{metadata_url(cfg.oauth_resource_uri)}"']
    scope_set = sorted(set(scopes))
    if scope_set:
        parts.append(f'scope="{" ".join(scope_set)}"')
    if error:
        if error not in {"invalid_token", "insufficient_scope"}:
            raise ValueError("Unsupported bearer error")
        parts.append(f'error="{error}"')
    return "Bearer " + ", ".join(parts)


from interceptor.oauth_redirect import (
    OAuthRedirectGuard,
    SecureOAuthClientProvider,
    OAuthRedirectSecurityError,
    UntrustedMetadataOriginError,
    UntrustedAuthorizationServerError,
    UntrustedEndpointError,
    MaliciousRedirectBlocked,
)
