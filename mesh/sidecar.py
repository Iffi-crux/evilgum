"""
Capability tokens with real cryptographic attenuation (AG-04).

V5's MacaroonEvaluator took a root_key it NEVER used, and "verified" caveats that
arrived as comma-split plaintext in a client-controlled header. There was nothing
to forge because there was no signature. This is a genuine macaroon:

  sig_0        = HMAC(root_key, identifier)
  sig_{i+1}    = HMAC(sig_i, caveat_i)

Every caveat is folded into the chain, so a client cannot add, drop, reorder or
weaken a caveat without invalidating the final signature. verify() recomputes the
chain and constant-time compares before any caveat is trusted. Only then do we
evaluate first-party caveats (monotonic attenuation, path-segment resource scope).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Tuple


class SecurityError(Exception):
    pass


PRIVILEGE_LEVELS = {"deny": 0, "read": 1, "write": 2, "admin": 3}


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


class Macaroon:
    """Minimal, correct macaroon: identifier + ordered caveats + HMAC chain sig."""

    def __init__(self, identifier: str, caveats: List[str], signature: bytes):
        self.identifier = identifier
        self.caveats = caveats
        self.signature = signature

    @staticmethod
    def _chain(root_key: bytes, identifier: str, caveats: List[str]) -> bytes:
        sig = hmac.new(root_key, identifier.encode("utf-8"), hashlib.sha256).digest()
        for c in caveats:
            sig = hmac.new(sig, c.encode("utf-8"), hashlib.sha256).digest()
        return sig

    @classmethod
    def mint(cls, root_key: bytes, identifier: str, caveats: List[str] | None = None) -> "Macaroon":
        caveats = list(caveats or [])
        return cls(identifier, caveats, cls._chain(root_key, identifier, caveats))

    def attenuate(self, caveat: str) -> "Macaroon":
        """Append a caveat, extending the HMAC chain (only holder can do this correctly)."""
        new_sig = hmac.new(self.signature, caveat.encode("utf-8"), hashlib.sha256).digest()
        return Macaroon(self.identifier, self.caveats + [caveat], new_sig)

    def serialize(self) -> str:
        return _b64e(json.dumps(
            {"i": self.identifier, "c": self.caveats, "s": _b64e(self.signature)},
            separators=(",", ":"),
        ).encode("utf-8"))

    @classmethod
    def deserialize(cls, token: str) -> "Macaroon":
        try:
            obj = json.loads(_b64d(token))
            return cls(obj["i"], list(obj["c"]), _b64d(obj["s"]))
        except Exception as e:
            raise SecurityError("malformed macaroon token") from e


# First-party caveat vocabulary. Every caveat is a predicate that must hold for
# the request being authorized; a key this gateway does not understand fails
# closed, because an unknown restriction cannot be honoured.
TOOL_KEYS = ("tool", "tools", "allowed_tools")       # "|"-separated allow-list
TENANT_KEYS = ("tenant", "workspace")                 # must equal the JWT tenant
EXPIRY_KEYS = ("expires", "exp", "not_after")         # unix seconds; now < value
NOT_BEFORE_KEYS = ("not_before", "nbf")               # unix seconds; now >= value
KNOWN_CAVEATS = frozenset(
    ("action", "resource", "agent", "session", "method")
    + TOOL_KEYS + TENANT_KEYS + EXPIRY_KEYS + NOT_BEFORE_KEYS)
# Arguments that name the resource a tool call addresses. A "resource" caveat is
# enforced against these; a call that names no resource cannot be shown to stay
# inside the scope and is denied.
RESOURCE_ARGUMENTS = ("path", "file", "filename", "file_path", "filepath", "uri", "url",
                      "resource", "directory", "dir", "target")


def _tool_set(value: str) -> frozenset:
    return frozenset(p.strip() for p in value.split("|") if p.strip())


def _timestamp(key: str, value: str) -> int:
    try:
        ts = int(value, 10)
    except (TypeError, ValueError):
        raise SecurityError(f"malformed {key} caveat") from None
    if ts < 0:
        raise SecurityError(f"malformed {key} caveat")
    return ts


class MacaroonEvaluator:
    def __init__(self, root_key: bytes):
        if not root_key or len(root_key) < 16:
            raise ValueError("macaroon root_key must be >= 16 bytes")
        self.root_key = root_key

    def verify(self, token: str) -> Dict[str, str]:
        """Verify signature FIRST, then evaluate caveats. Raises SecurityError on any failure.

        This only proves the token is authentic and internally consistent; it
        does not authorize a request. Callers must use authorize()."""
        mac = Macaroon.deserialize(token)
        expected = Macaroon._chain(self.root_key, mac.identifier, mac.caveats)
        if not hmac.compare_digest(expected, mac.signature):
            raise SecurityError("macaroon signature verification failed (tampered or forged caveats)")
        return self._evaluate(mac.caveats)

    def authorize(self, token: str, *, tool: str | None, tenant: str, agent: str,
                  session: str = "", method: str = "tools/call", arguments: Any = None,
                  privilege: str = "write", now: float | None = None) -> Dict[str, str]:
        """Verify the token and enforce every caveat against this request.

        tool is None for non-tool reads (resources/read, prompts/get); a
        tool-scoped capability never authorizes those. privilege is the level
        the request needs ("read" or "write"). Raises SecurityError naming the
        first unmet caveat; never returns for a request the token does not cover.
        """
        state = self.verify(token)
        now = time.time() if now is None else now
        for key in TOOL_KEYS:
            if key in state and (tool is None or tool not in _tool_set(state[key])):
                raise SecurityError("macaroon does not authorize this tool")
        for key in TENANT_KEYS:
            if key in state and state[key] != tenant:
                raise SecurityError("macaroon is bound to another tenant")
        if "agent" in state and state["agent"] != agent:
            raise SecurityError("macaroon is bound to another agent")
        if "session" in state and state["session"] != session:
            raise SecurityError("macaroon is bound to another session")
        if "method" in state and state["method"] != method:
            raise SecurityError("macaroon does not authorize this method")
        for key in EXPIRY_KEYS:
            if key in state and not now < _timestamp(key, state[key]):
                raise SecurityError("macaroon has expired")
        for key in NOT_BEFORE_KEYS:
            if key in state and now < _timestamp(key, state[key]):
                raise SecurityError("macaroon is not yet valid")
        if "action" in state:
            granted = PRIVILEGE_LEVELS.get(state["action"])
            needed = PRIVILEGE_LEVELS.get(privilege)
            if granted is None or needed is None or granted < needed or granted == 0:
                raise SecurityError("macaroon privilege is insufficient for this request")
        if "resource" in state:
            targets = self._resource_targets(method, arguments)
            if not targets or not all(self._path_contains(state["resource"], t) for t in targets):
                raise SecurityError("request is outside the macaroon resource scope")
        return state

    @staticmethod
    def _resource_targets(method: str, arguments: Any) -> List[str]:
        if method == "resources/read":
            uri = arguments.get("uri") if isinstance(arguments, dict) else None
            return [uri] if isinstance(uri, str) else []
        if not isinstance(arguments, dict):
            return []
        targets = []
        for name in RESOURCE_ARGUMENTS:
            if name in arguments:
                value = arguments[name]
                if not isinstance(value, str):
                    return []          # a non-string resource cannot be scoped: deny
                targets.append(value)
        return targets

    def _evaluate(self, caveats: List[str]) -> Dict[str, str]:
        state: Dict[str, str] = {}
        for caveat in caveats:
            key, val = self._parse(caveat)
            if key not in KNOWN_CAVEATS:
                raise SecurityError(f"unknown macaroon caveat '{key[:64]}'")
            if key in EXPIRY_KEYS or key in NOT_BEFORE_KEYS:
                _timestamp(key, val)
            if key not in state:
                state[key] = val
                continue
            if key == "action":
                cur = PRIVILEGE_LEVELS.get(state[key], 0)
                new = PRIVILEGE_LEVELS.get(val, 0)
                if new > cur:
                    raise SecurityError(f"illegal privilege expansion: {state[key]} -> {val}")
                state[key] = val
            elif key == "resource":
                if not self._path_contains(state[key], val):
                    raise SecurityError(f"resource '{val}' escapes scope '{state[key]}'")
                state[key] = val
            elif key in TOOL_KEYS:
                # Attenuation narrows: the effective set is the intersection.
                state[key] = "|".join(sorted(_tool_set(state[key]) & _tool_set(val)))
            elif key in EXPIRY_KEYS:
                state[key] = str(min(_timestamp(key, state[key]), _timestamp(key, val)))
            elif key in NOT_BEFORE_KEYS:
                state[key] = str(max(_timestamp(key, state[key]), _timestamp(key, val)))
            else:
                if state[key] != val:
                    raise SecurityError(f"conflicting caveat {key}={val}")
        return state

    @staticmethod
    def _parse(caveat: str) -> Tuple[str, str]:
        parts = caveat.split("=", 1)
        if len(parts) != 2:
            raise SecurityError(f"malformed caveat: {caveat}")
        return parts[0].strip(), parts[1].strip()

    @staticmethod
    def _path_contains(scope: str, candidate: str) -> bool:
        """Path-SEGMENT containment, not string prefix. '/data' contains '/data/x'
        but NOT '/database' or '/data-secret' (the V5 startswith bug)."""
        s = [p for p in scope.strip("/").split("/") if p]
        c = [p for p in candidate.strip("/").split("/") if p]
        if ".." in c:
            return False
        return c[: len(s)] == s
