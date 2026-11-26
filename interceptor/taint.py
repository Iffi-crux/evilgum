"""
Information-Flow Control engine (AG-05 + AG-05 deep fix / R9).

Two modes, selected by cfg.taint_mode:

  "coarse" (default): call-graph IFC. A session that touched a SOURCE is tainted;
     a tainted session may not call a SINK. Capability-based (net_egress/shell/
     fs_write/state_write = sink), unclassified tools default-deny, fetch_url is an
     egress sink, taint scoped to the conversation session with a TTL and untaint.
     This is the tested C+H-tier fix.

  "value" (R9, the market differentiator): VALUE-LEVEL IFC. We fingerprint the data
     a source tool actually RETURNS, and block a sink only when its arguments carry
     one of those tainted values. This is precise — it blocks real exfiltration
     (secret read from read_email appears in an http_post body) while allowing a
     tainted session to make unrelated sink calls, cutting the coarse mode's false
     positives. No competitor documents this.

Value mode also fingerprints bounded common transformations (base64, URL-safe
base64, hex and URL quoting) of single tokens and whole values, and concatenated
token chunks in plain form. This is deterministic
tracking, not semantic proof: encryption, lossy transforms, model paraphrase and
unknown codecs remain outside its coverage. Coarse mode remains available for
high-risk environments.
"""
from __future__ import annotations

import os
import re
import hashlib
import base64
from urllib.parse import quote
import logging
from enum import Enum
from typing import Any, Iterable, Set

import redis.asyncio as redis

from interceptor.config import PolicyConfig

logger = logging.getLogger("gateway.taint")

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-@./+=]+")
_SATURATED = "fingerprint-budget-exhausted"


class TaintLevel(str, Enum):
    CLEAN = "CLEAN"
    TAINTED = "TAINTED"


class TaintEngine:
    def __init__(self, cfg: PolicyConfig, redis_client: "redis.Redis | None" = None):
        self.cfg = cfg
        self.ttl = cfg.taint_ttl_seconds
        if redis_client is not None:
            self.redis = redis_client
        else:
            url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
            self.redis = redis.from_url(url, decode_responses=True)

    # ---- locking + coarse state ----
    def get_lock(self, session_id: str):
        return self.redis.lock(f"lock:taint:{session_id}", timeout=5)

    async def get_level(self, session_id: str) -> TaintLevel:
        v = await self.redis.get(f"taint:{session_id}")
        return TaintLevel.TAINTED if v == TaintLevel.TAINTED.value else TaintLevel.CLEAN

    async def mark_tainted(self, session_id: str) -> None:
        await self.redis.set(f"taint:{session_id}", TaintLevel.TAINTED.value, ex=self.ttl)

    async def untaint(self, session_id: str) -> None:
        await self.redis.delete(f"taint:{session_id}", f"tvals:{session_id}")

    # ---- value-level fingerprints (R9) ----
    def _fingerprints(self, value: Any, skip_top=frozenset()) -> Set[str]:
        """Fingerprints of a value. Source replies and sink arguments use the
        same rules, so matching is symmetric.

        Encoded variants (base64, URL-safe base64, hex, URL quoting) are added
        for single tokens, the parts of a "key=value" token, key names and each
        whole string scalar. Joined windows of consecutive tokens are added in
        plain form only: they exist to catch a secret split across adjacent
        tokens, and encoding every window multiplied the count fivefold, which
        saturated the budget on ordinary file reads. An encoded token or whole
        value in a sink still matches because its encoded text is itself a
        plain token or scalar there. Above taint_max_tokens the set carries the
        saturation marker (fail closed), never a silently truncated set.
        """
        out: Set[str] = set()
        scalars = list(_scalar_texts(value))
        tokens = [tok for scalar in scalars for tok in _TOKEN_RE.findall(scalar)]
        # Consecutive windows recover short chunks without unrelated siblings
        # poisoning the combined value. Keys are scanned separately so metadata
        # does not interrupt a sequence of data values.
        def encoded_candidates():
            yield from tokens
            # "key=value" arrives as one token; the value alone must also match
            # so it cannot leave without its prefix.
            for tok in tokens:
                if "=" in tok:
                    yield from (part for part in tok.split("=") if part)
            yield from _key_texts(value, skip_top)
            yield from scalars
        def window_candidates():
            for start in range(len(tokens)):
                joined = tokens[start]
                for end in range(start+1, min(len(tokens), start+16)):
                    joined += tokens[end]
                    if len(joined) > 512:
                        break
                    yield joined
        min_len, budget = self.cfg.taint_min_token_len, self.cfg.taint_max_tokens
        def add(variants) -> bool:
            for variant in sorted(variants):
                out.add(hashlib.sha256(variant.encode("utf-8")).hexdigest()[:16])
                if len(out) >= budget:
                    out.remove(sorted(out)[0])
                    out.add(_SATURATED)
                    return False
            return True
        for tok in encoded_candidates():
            if len(tok) >= min_len:
                raw = tok.encode("utf-8")
                if not add({tok, base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode().rstrip("="),
                            raw.hex(), quote(tok, safe="")}):
                    return out
        for joined in window_candidates():
            if len(joined) >= min_len and not add((joined,)):
                return out
        return out

    def _source_fingerprints(self, result: Any, request_arguments: Any = None) -> Set[str]:
        """Fingerprints of what the source returned, minus values the agent itself
        sent in that same request: an echoed owner, repository or path is not new
        information from the source (GitHub echoes them in resource URIs), so it
        must not make a later write to the same repository look like exfiltration.
        A saturation marker is never removed."""
        fps = self._fingerprints(_source_payload(result))
        if request_arguments is not None and fps:
            fps -= self._fingerprints(request_arguments) - {_SATURATED}
        return fps

    def _argument_fingerprints(self, arguments: Any, declared_parameters=frozenset()) -> Set[str]:
        """A tool's declared top-level parameter names (from its pinned, reviewed
        schema) are its interface, not data. Undeclared or nested keys still count."""
        return self._fingerprints(arguments, skip_top=frozenset(declared_parameters or ()))

    async def capture_source_output(self, session_id: str, result: Any, request_arguments: Any = None) -> int:
        """Fingerprint values a source tool returned so a later sink can be checked
        against them. Bounded by taint_max_tokens. Returns count captured."""
        fps = self._source_fingerprints(result, request_arguments)
        if not fps:
            return 0
        key = f"tvals:{session_id}"
        await self.redis.sadd(key, *fps)
        await self.redis.expire(key, self.ttl)
        return len(fps)

    async def _args_carry_tainted(self, session_id: str, arguments: Any, declared_parameters=frozenset()) -> bool:
        arg_fps = self._argument_fingerprints(arguments, declared_parameters)
        if not arg_fps:
            return False
        # SMISMEMBER-style check; fall back to intersection for portability.
        stored = await self.redis.smembers(f"tvals:{session_id}")
        return _SATURATED in stored or (bool(stored) and _SATURATED in arg_fps) or bool(arg_fps & set(stored))

    # ---- decision ----
    async def evaluate_tool_call(self, session_id: str, tool_name: str, arguments: Any = None,
                                 declared_parameters=frozenset()) -> bool:
        """Return True if permitted. MUST run inside get_lock(session_id)."""
        level = await self.get_level(session_id)
        is_sink = self.cfg.is_sink(tool_name)
        is_source = self.cfg.is_source(tool_name)

        if is_sink:
            if self.cfg.taint_mode == "value":
                # Precise: block only when the sink actually carries tainted data.
                if await self._args_carry_tainted(session_id, arguments, declared_parameters):
                    logger.warning("IFC(value) block: tainted data -> sink '%s' (%s)", tool_name, session_id)
                    return False
            else:
                if level == TaintLevel.TAINTED:
                    logger.warning("IFC(coarse) block: tainted session %s -> sink '%s'", session_id, tool_name)
                    return False

        if is_source:
            await self.mark_tainted(session_id)

        return True

    async def close(self) -> None:
        try:
            await self.redis.aclose()
        except Exception:
            pass


def _dumps(v: Any) -> str:
    import json
    try:
        return json.dumps(v)
    except (TypeError, ValueError):
        return str(v)


def _scalar_texts(value: Any):
    """Yield data values without JSON object keys, which are metadata rather
    than pieces of a split secret."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _scalar_texts(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _scalar_texts(child)
    elif value is not None:
        yield str(value)


def _source_payload(result):
    """The data an MCP tool result carries, without its protocol scaffolding.

    Envelope key names and content-type words ("content", "type", "resource",
    "mimeType"...) occur in every reply and carry no information from the
    source; fingerprinting them made any sink parameter or ordinary word such as
    "content" look like exfiltration. Every value the agent can read is kept:
    texts, resource URIs and contents, binary data, structured content,
    annotations and metadata. Anything unrecognized is kept whole.
    """
    if not isinstance(result, dict):
        return result
    if isinstance(result.get("contents"), list):
        # resources/read: every text or blob the agent can read is source data.
        parts = []
        for item in result["contents"]:
            if isinstance(item, dict):
                parts.extend(_resource_parts(item))
            else:
                parts.append(item)
        parts.extend(v for k, v in result.items() if k != "contents")
        return [part for part in parts if part is not None]
    if isinstance(result.get("messages"), list):
        # prompts/get: message contents (one block, or a list of blocks) and
        # the prompt description; role names are protocol scaffolding.
        parts = []
        for message in result["messages"]:
            if not isinstance(message, dict):
                parts.append(message)
                continue
            content = message.get("content")
            for item in content if isinstance(content, list) else [content]:
                parts.extend(_content_parts(item))
            parts.extend(v for k, v in message.items() if k not in ("role", "content"))
        parts.extend(v for k, v in result.items() if k != "messages")
        return [part for part in parts if part is not None]
    if not isinstance(result.get("content"), list):
        return result
    parts = []
    for item in result["content"]:
        parts.extend(_content_parts(item))
    parts.extend(v for k, v in result.items() if k not in ("content", "isError"))
    return [part for part in parts if part is not None]


def _resource_parts(res, annotations=None):
    parts = [res.get("uri"), res.get("text"), res.get("blob"), res.get("_meta"), annotations]
    parts.extend(v for k, v in res.items() if k not in ("uri", "text", "blob", "_meta", "mimeType"))
    return parts


def _content_parts(item):
    if not isinstance(item, dict):
        return [item]
    kind = item.get("type")
    if kind == "text":
        return [item.get("text"), item.get("annotations")]
    if kind == "resource" and isinstance(item.get("resource"), dict):
        return _resource_parts(item["resource"], item.get("annotations"))
    if kind in ("image", "audio"):
        return [item.get("data"), item.get("annotations")]
    if kind == "resource_link":
        return [item.get(k) for k in ("uri", "name", "title", "description", "annotations")]
    return [item]


def _key_texts(value, skip_top=frozenset(), _top=True):
    """Key names as candidates; skip_top applies only to the outermost object
    (a sink tool's declared parameter names)."""
    if isinstance(value, dict):
        for key, child in value.items():
            if not (_top and key in skip_top):
                yield str(key)
            yield from _key_texts(child, skip_top, False)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _key_texts(child, skip_top, False)
