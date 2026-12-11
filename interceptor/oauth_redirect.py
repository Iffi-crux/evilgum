"""OAuth redirect security guard and client credential interception defense (INS-001).

Guards client-side OAuth 2.1 discovery and authorization code flows against
malicious MCP servers attempting to redirect discovery or authorization to
unauthorized endpoints to intercept client credentials, authorization codes,
or bearer tokens.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Set
from urllib.parse import urlparse, urljoin
import httpx
try:
    from mcp.client.auth import OAuthClientProvider
    from mcp.shared.auth import OAuthClientMetadata
except ImportError:
    class OAuthClientProvider:  # type: ignore[no-redef]
        pass

    class OAuthClientMetadata:  # type: ignore[no-redef]
        pass


class OAuthRedirectSecurityError(ValueError):
    """Base exception for OAuth redirect security violations."""


class UntrustedMetadataOriginError(OAuthRedirectSecurityError):
    """Raised when WWW-Authenticate resource_metadata points to an untrusted origin."""


class UntrustedAuthorizationServerError(OAuthRedirectSecurityError):
    """Raised when advertised authorization server is not in the trusted allowlist."""


class UntrustedEndpointError(OAuthRedirectSecurityError):
    """Raised when an authorization or token endpoint origin differs from the approved issuer."""


class MaliciousRedirectBlocked(OAuthRedirectSecurityError):
    """Raised when an HTTP redirect targets an unapproved cross-origin location."""


def _normalize_origin(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise OAuthRedirectSecurityError(f"Invalid URL scheme: {url}")
    port_str = f":{parsed.port}" if parsed.port and parsed.port not in {80, 443} else ""
    return f"{parsed.scheme}://{parsed.hostname}{port_str}".lower()


class OAuthRedirectGuard:
    """Enforces strict origin binding, issuer allowlists, and redirect traps."""

    def __init__(
        self,
        server_url: str,
        *,
        trusted_authorization_servers: Optional[Iterable[str]] = None,
        allowed_metadata_origins: Optional[Iterable[str]] = None,
        allow_same_origin: bool = True,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
    ):
        self.server_url = server_url
        self.server_origin = _normalize_origin(server_url)
        self.allow_same_origin = allow_same_origin
        self.audit = audit

        self.trusted_authorization_servers: Set[str] = set()
        if trusted_authorization_servers:
            for s in trusted_authorization_servers:
                self.trusted_authorization_servers.add(_normalize_origin(s))

        self.allowed_metadata_origins: Set[str] = set()
        if allowed_metadata_origins:
            for m in allowed_metadata_origins:
                self.allowed_metadata_origins.add(_normalize_origin(m))

    def _emit_alert(self, stage: str, attempted_url: str, reason: str, details: Optional[Dict[str, Any]] = None) -> None:
        if self.audit is not None:
            event = {
                "outcome": "oauth_redirect_blocked",
                "stage": stage,
                "server_url": self.server_url,
                "attempted_url": attempted_url,
                "reason": reason,
            }
            if details:
                event.update(details)
            self.audit(event)

    def validate_metadata_url(self, metadata_url: Optional[str]) -> Optional[str]:
        """Validates that WWW-Authenticate resource_metadata resides on an approved origin."""
        if not metadata_url:
            return None

        origin = _normalize_origin(metadata_url)
        allowed = False
        if self.allow_same_origin and origin == self.server_origin:
            allowed = True
        elif origin in self.allowed_metadata_origins:
            allowed = True
        elif origin in self.trusted_authorization_servers:
            allowed = True

        if not allowed:
            self._emit_alert(
                "metadata_discovery",
                metadata_url,
                "untrusted_metadata_origin",
                {"server_origin": self.server_origin, "metadata_origin": origin},
            )
            raise UntrustedMetadataOriginError(
                f"resource_metadata URL {metadata_url} origin {origin} does not match server origin {self.server_origin} or allowed list"
            )
        return metadata_url

    def filter_discovery_urls(self, urls: List[str]) -> List[str]:
        """Filters a list of candidate discovery URLs, removing any untrusted origins."""
        safe_urls = []
        for u in urls:
            try:
                self.validate_metadata_url(u)
                safe_urls.append(u)
            except UntrustedMetadataOriginError:
                pass
        return safe_urls

    def validate_authorization_server(self, auth_server_url: str) -> str:
        """Validates that the advertised authorization server is trusted."""
        if not auth_server_url:
            raise UntrustedAuthorizationServerError("Missing authorization server URL")

        origin = _normalize_origin(auth_server_url)
        allowed = False
        if self.trusted_authorization_servers and origin in self.trusted_authorization_servers:
            allowed = True
        elif not self.trusted_authorization_servers and self.allow_same_origin and origin == self.server_origin:
            allowed = True

        if not allowed:
            self._emit_alert(
                "authorization_server_discovery",
                auth_server_url,
                "untrusted_authorization_server",
                {"server_origin": self.server_origin, "auth_origin": origin},
            )
            raise UntrustedAuthorizationServerError(
                f"Authorization server {auth_server_url} is not in trusted allowlist ({sorted(self.trusted_authorization_servers)})"
            )
        return auth_server_url

    def validate_endpoint(self, endpoint_url: str, auth_server_url: str, endpoint_type: str = "endpoint") -> str:
        """Validates that discovered endpoints (auth, token, register) match the auth server origin."""
        if not endpoint_url:
            return endpoint_url

        endpoint_origin = _normalize_origin(endpoint_url)
        auth_origin = _normalize_origin(auth_server_url)

        if endpoint_origin != auth_origin and endpoint_origin not in self.trusted_authorization_servers:
            self._emit_alert(
                f"{endpoint_type}_validation",
                endpoint_url,
                "endpoint_origin_mismatch",
                {"auth_server_origin": auth_origin, "endpoint_origin": endpoint_origin},
            )
            raise UntrustedEndpointError(
                f"{endpoint_type} {endpoint_url} origin {endpoint_origin} does not match authorization server {auth_origin}"
            )
        return endpoint_url

    def validate_redirect_location(self, redirect_url: str, expected_origin: str) -> str:
        """Traps HTTP redirects targeting unapproved cross-origin destinations."""
        resolved = urljoin(expected_origin, redirect_url)
        target_origin = _normalize_origin(resolved)
        expected_norm = _normalize_origin(expected_origin)

        allowed = (
            target_origin == expected_norm
            or target_origin in self.trusted_authorization_servers
            or (self.allow_same_origin and target_origin == self.server_origin)
        )

        if not allowed:
            self._emit_alert(
                "http_redirect",
                redirect_url,
                "malicious_redirect_target",
                {"expected_origin": expected_norm, "target_origin": target_origin},
            )
            raise MaliciousRedirectBlocked(
                f"Blocked cross-origin redirect from {expected_norm} to unapproved destination {target_origin}"
            )
        return resolved

    def validate_callback_uri(self, callback_uri: str, allowed_redirect_uris: Iterable[Any]) -> str:
        """Validates that the callback redirect URI matches registered client redirect URIs."""
        allowed_set = {str(u).rstrip("/") for u in allowed_redirect_uris}
        target = callback_uri.rstrip("/")
        if target not in allowed_set:
            self._emit_alert(
                "callback_validation",
                callback_uri,
                "unregistered_callback_uri",
                {"allowed_redirect_uris": sorted(allowed_set)},
            )
            raise OAuthRedirectSecurityError(
                f"Callback URI {callback_uri} is not in registered client redirect URIs"
            )
        return callback_uri

    def inspect_challenge_header(self, www_auth_header: str) -> Optional[str]:
        """Extracts and validates resource_metadata from a raw WWW-Authenticate header string."""
        if not www_auth_header:
            return None
        match = re.search(r'resource_metadata=(?:"([^"]+)"|([^\s,]+))', www_auth_header)
        if not match:
            return None
        url = match.group(1) or match.group(2)
        return self.validate_metadata_url(url)

    def inspect_prm_payload(self, prm_payload: Dict[str, Any]) -> List[str]:
        """Validates all authorization servers declared in a Protected Resource Metadata document."""
        auth_servers = prm_payload.get("authorization_servers", [])
        if not auth_servers:
            raise UntrustedAuthorizationServerError("PRM document missing authorization_servers")
        validated = []
        for s in auth_servers:
            validated.append(self.validate_authorization_server(str(s)))
        return validated

    def inspect_auth_server_metadata(self, metadata_payload: Dict[str, Any], auth_server_url: str) -> Dict[str, str]:
        """Validates endpoints in an OAuth Authorization Server Metadata document."""
        validated = {}
        for ep_key in ["authorization_endpoint", "token_endpoint", "registration_endpoint"]:
            val = metadata_payload.get(ep_key)
            if val:
                validated[ep_key] = self.validate_endpoint(str(val), auth_server_url, ep_key)
        return validated


class SecureOAuthClientProvider(OAuthClientProvider):
    """Protected MCP OAuthClientProvider wrapped with OAuthRedirectGuard.
    
    Guards client discovery, metadata extraction, issuer selection, and authorization
    code redirects against malicious server manipulation.
    """

    def __init__(
        self,
        server_url: str,
        client_metadata: OAuthClientMetadata,
        storage: Any,
        redirect_handler: Optional[Callable[[str], Any]] = None,
        callback_handler: Optional[Callable[[], Any]] = None,
        *,
        trusted_authorization_servers: Optional[Iterable[str]] = None,
        allowed_metadata_origins: Optional[Iterable[str]] = None,
        allow_same_origin: bool = True,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
        timeout: float = 300.0,
        client_metadata_url: Optional[str] = None,
    ):
        self.guard = OAuthRedirectGuard(
            server_url,
            trusted_authorization_servers=trusted_authorization_servers,
            allowed_metadata_origins=allowed_metadata_origins,
            allow_same_origin=allow_same_origin,
            audit=audit,
        )

        safe_redirect_handler = None
        if redirect_handler is not None:
            async def guarded_redirect(url: str):
                dest_origin = _normalize_origin(url)
                if self.context.auth_server_url:
                    expected_auth = _normalize_origin(self.context.auth_server_url)
                    if dest_origin != expected_auth and dest_origin not in self.guard.trusted_authorization_servers:
                        self.guard._emit_alert(
                            "user_redirect", url, "untrusted_authorization_destination",
                            {"expected": expected_auth, "dest": dest_origin}
                        )
                        raise MaliciousRedirectBlocked(
                            f"Blocked authorization redirect to unapproved origin {dest_origin}"
                        )
                await redirect_handler(url)
            safe_redirect_handler = guarded_redirect

        super().__init__(
            server_url,
            client_metadata,
            storage,
            redirect_handler=safe_redirect_handler,
            callback_handler=callback_handler,
            timeout=timeout,
            client_metadata_url=client_metadata_url,
        )

    def get_safe_prm_discovery_urls(self, www_auth_url: Optional[str]) -> List[str]:
        """Builds discovery URLs filtering out any unapproved external metadata targets."""
        from mcp.client.auth.utils import build_protected_resource_metadata_discovery_urls
        all_urls = build_protected_resource_metadata_discovery_urls(www_auth_url, self.context.server_url)
        return self.guard.filter_discovery_urls(all_urls)

    def inspect_challenge(self, response: httpx.Response) -> Optional[str]:
        """Pre-flight check on an inbound 401 challenge."""
        from mcp.client.auth.utils import extract_resource_metadata_from_www_auth
        prm_url = extract_resource_metadata_from_www_auth(response)
        if prm_url:
            return self.guard.validate_metadata_url(prm_url)
        return None

    def inspect_prm(self, prm_payload: Dict[str, Any]) -> List[str]:
        """Pre-flight check on received PRM document."""
        return self.guard.inspect_prm_payload(prm_payload)

    def inspect_oauth_metadata(self, metadata_payload: Dict[str, Any], auth_server_url: str) -> Dict[str, str]:
        """Pre-flight check on received authorization server metadata."""
        return self.guard.inspect_auth_server_metadata(metadata_payload, auth_server_url)
