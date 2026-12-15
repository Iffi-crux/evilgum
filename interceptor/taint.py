"""
Information-Flow Control engine (AG-05 + AG-05 deep fix / R9).

Two modes, selected by cfg.taint_mode:

  "coarse" (default): call-graph IFC. A session that touched a SOURCE is tainted;
     a tainted session may not call a SINK. Capability-based (net_egress/shell/
     fs_write/state_write = sink), unclassified tools default-deny, fetch_url is an
     egress sink, taint scoped to the principal (or a verified task; see
     TaskScopedTaint and docs/CONTAINMENT.md, Boundaries) with a TTL and untaint.
     This is the tested C+H-tier fix.

  "value" (R9, the market differentiator): VALUE-LEVEL IFC. We fingerprint the data
     a source tool actually RETURNS, and block a sink only when its arguments carry
     one of those tainted values. This is precise — it blocks real exfiltration
     (secret read from read_email appears in an http_post body) while allowing a
     tainted session to make unrelated sink calls, cutting the coarse mode's false
     positives. No competitor documents this.

Value mode fingerprints tokens, short runs of joined tokens and the decoded
text of base64 / URL-safe base64 / hex / percent-encoded units (see
"Fingerprint selection" below). This is deterministic tracking, not semantic
proof: encryption, lossy transforms, model paraphrase and unknown codecs remain
outside its coverage. Coarse mode remains available for high-risk environments.

Fingerprint selection (identical for source replies and sink arguments, so
matching is symmetric). With L = taint_min_token_len (6) and
P = taint_max_join_tokens (4), a value's candidates are:

  C1  every token (maximal run of [A-Za-z0-9_-@./+=]), every non-empty part of
      a token split at "=", every object key (except a sink's declared
      top-level parameter names) and every whole string scalar, of length >= L;
  C2  every concatenation of 2..P consecutive tokens, and of P+1..S
      consecutive tokens that are each shorter than L (S =
      taint_max_short_join_tokens, 16), in document order and across scalar
      boundaries, of length L..512;
  C3  for every C1 unit, and every whole scalar with whitespace removed, that
      decodes as base64 (standard or URL-safe, padding optional), hex or
      percent-encoding to valid UTF-8 text different from the unit: C1 + C2 of
      the decoded text, its tokens forming their own sequence, recursively to
      two nested encodings.

Each candidate is hashed (SHA-256, 64 bits). Nothing is sampled: every
candidate is kept, so the guarantees below are exact (up to 64-bit hash
collisions). A sink is denied when any of its candidates was captured from a
source reply of the session. Detected:

  * a source token, "=" part, key or whole value of >= L chars copied verbatim,
    or encoded with base64 / URL-safe base64 / hex / percent-encoding (up to two
    nested layers) as a sink token, "=" part, key or whole value;
  * encoded text containing such a token anywhere (C3 tokenizes decoded text),
    e.g. base64 of a sentence or of a whole file;
  * a source token split in the sink into <= P consecutive pieces of any
    length, or into <= S pieces that are each shorter than L, and a value
    printed by the source as such pieces sent joined by the sink (or copied as
    the same pieces), when the joined text is L..512 chars;
  * saturation: a reply over its byte-aware budget, or a session over its
    durable cap, records a marker and every later data-bearing sink is denied.

Not detected: tokens shorter than L standing alone (and runs whose joins are
all shorter than L); splits into more than P pieces when any piece has L or
more chars, into more than S pieces, or with unrelated tokens interleaved; reordering; partial copies that do not end on token or "="
boundaries; case changes; other codecs (base32, compression, encryption);
base64 of data shifted inside a larger encoded blob; re-encoding of binary
(non-UTF-8) payloads; paraphrase.

Winnowing (keeping only the minimum hash of each window) was evaluated and not
used: it guarantees detection only of shared runs at least a window long, so a
single copied secret token, the primary threat, could go unselected. The
budget is kept small instead by (1) capping joins at P tokens (S for runs of
short pieces, which are rare in ordinary text), (2) decoding
encoded units on both sides instead of storing four encodings of every source
token, and (3) deduplication. Ordinary text, code and JSON produce about
0.2-0.5 fingerprints per byte, so the byte-aware per-reply budget
(max(taint_max_tokens, taint_fingerprints_per_byte * size), at most
taint_max_fingerprints) tracks replies of several hundred KB precisely.
"""
from __future__ import annotations

import os
import re
import hashlib
import base64
import binascii
from urllib.parse import unquote
import logging
from enum import Enum
from typing import Any, Dict, Iterable, NamedTuple, Optional, Set, Tuple

import redis.asyncio as redis

from interceptor.config import PolicyConfig
from interceptor.flow_exceptions import exceptable_property, value_exceptable

logger = logging.getLogger("gateway.taint")

_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-@./+=]+")
_SATURATED = "fingerprint-budget-exhausted"
_MAX_JOIN_CHARS = 512
_MAX_DECODE_DEPTH = 2
_B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2})+")


_LOOKUP_CHUNK = 500


class TaintLookup(NamedTuple):
    """Result of a membership query for a sink's fingerprints."""
    saturated: bool                 # the session holds the saturation marker
    nonempty: bool                  # the session holds any fingerprint at all
    found: Set[str]                 # queried fingerprints that are stored
    sources: "Optional[Dict[str, Set[Optional[str]]]]"   # provenance of found, when known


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
        key = f"tvals:{session_id}"
        sources = await self.redis.smembers(f"{key}:srcs")
        await self.redis.delete(f"taint:{session_id}", key, f"{key}:prov", f"{key}:srcs", f"{key}:unknown",
                                *(f"{key}:src:{_text(src)}" for src in sources))

    # ---- value-level fingerprints (R9) ----
    def _fingerprint_budget(self, size: int) -> int:
        """Per-value fingerprint budget, proportional to the value's size."""
        floor = self.cfg.taint_max_tokens
        per_byte = getattr(self.cfg, "taint_fingerprints_per_byte", 0.0)
        ceiling = getattr(self.cfg, "taint_max_fingerprints", floor)
        return max(1, min(max(floor, ceiling), max(floor, int(size * per_byte))))

    def _fingerprints(self, value: Any, skip_top=frozenset()) -> Set[str]:
        """Fingerprints of a value under the selection documented in the module
        docstring. Source replies and sink arguments use the same rules, so
        matching is symmetric. Above the byte-aware budget the result is the
        saturation marker alone (fail closed), never a silently truncated set.
        """
        scalars = list(_scalar_texts(value))
        keys = [k for k in _key_texts(value, skip_top)]
        size = sum(len(x) for x in scalars) + sum(len(k) for k in keys)
        min_len = self.cfg.taint_min_token_len
        max_join = max(1, int(getattr(self.cfg, "taint_max_join_tokens", 4)))
        max_short_join = int(getattr(self.cfg, "taint_max_short_join_tokens", 16))
        budget = self._fingerprint_budget(size)
        out: Set[str] = set()

        def add(text: str) -> bool:
            if len(text) >= min_len:
                out.add(_hash(text))
                if len(out) > budget:
                    return False
            return True

        def sequence(texts, units, depth) -> bool:
            """C1 + C2 over one token sequence, C3 for its encoded units."""
            tokens = [tok for text in texts for tok in _TOKEN_RE.findall(text)]
            decodable = []
            for unit in units:
                if not add(unit):
                    return False
                decodable.append(unit)
            for tok in tokens:
                if not add(tok):
                    return False
                decodable.append(tok)
                if "=" in tok:
                    for part in tok.split("="):
                        if part and not add(part):
                            return False
                        if part:
                            decodable.append(part)
            for start in range(len(tokens)):
                joined = tokens[start]
                short = len(joined) < min_len
                for end in range(start + 1, min(len(tokens), start + max(max_join, max_short_join))):
                    short = short and len(tokens[end]) < min_len
                    if end - start + 1 > max_join and not short:
                        break
                    joined += tokens[end]
                    if len(joined) > _MAX_JOIN_CHARS:
                        break
                    if not add(joined):
                        return False
            if depth >= _MAX_DECODE_DEPTH:
                return True
            for text in texts:
                compact = "".join(text.split())
                if compact != text:
                    decodable.append(compact)
            seen: Set[str] = set()
            for unit in decodable:
                if len(unit) < min_len or unit in seen:
                    continue
                seen.add(unit)
                for decoded in _decodings(unit):
                    if not sequence([decoded], [decoded], depth + 1):
                        return False
            return True

        if not sequence(scalars, scalars + keys, 0):
            return {_SATURATED}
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

    async def capture_source_output(self, session_id: str, result: Any, request_arguments: Any = None,
                                    source_tool: "str | None" = None) -> int:
        """Fingerprint values a source tool returned so a later sink can be checked
        against them, recording which tool produced them (provenance for flow
        exceptions; None = unknown). Bounded by taint_max_tokens. Returns count captured."""
        fps = self._source_fingerprints(result, request_arguments)
        if not fps:
            return 0
        key = f"tvals:{session_id}"
        # Provenance is trusted only for a session whose values were all recorded
        # with it. A session already holding values without the marker was
        # written before provenance existed, so all its values stay unknown.
        if not await self.redis.exists(f"{key}:prov") and not await self.redis.exists(key):
            await self.redis.set(f"{key}:prov", "1", ex=self.ttl)
        await self.redis.sadd(key, *fps)
        if source_tool:
            await self.redis.sadd(f"{key}:srcs", source_tool)
            await self.redis.sadd(f"{key}:src:{source_tool}", *fps)
            touched = (f"{key}:srcs", f"{key}:src:{source_tool}")
        else:
            await self.redis.sadd(f"{key}:unknown", *fps)
            touched = (f"{key}:unknown",)
        for name in (key, f"{key}:prov") + touched:
            await self.redis.expire(name, self.ttl)
        return len(fps)

    async def _stored_values(self, session_id: str) -> Set[str]:
        """Every stored fingerprint (diagnostics only; decisions use _lookup)."""
        return {_text(v) for v in await self.redis.smembers(f"tvals:{session_id}")}

    async def _lookup(self, session_id: str, fps: Iterable[str]) -> "TaintLookup":
        """Membership of the given fingerprints only, plus saturation and
        emptiness probes; never loads the whole session set."""
        key = f"tvals:{session_id}"
        fps = sorted(set(fps) - {_SATURATED})
        saturated = bool(await self.redis.sismember(key, _SATURATED))
        nonempty = saturated or bool(await self.redis.exists(key))
        found: Set[str] = set()
        if nonempty and fps:
            for start in range(0, len(fps), _LOOKUP_CHUNK):
                chunk = fps[start:start + _LOOKUP_CHUNK]
                flags = await self.redis.smismember(key, chunk)
                found.update(fp for fp, flag in zip(chunk, flags) if flag)
        return TaintLookup(saturated, nonempty, found, None)

    async def _value_sources(self, session_id: str, fps: Iterable[str]) -> Dict[str, Set[Optional[str]]]:
        """Recorded source tools per fingerprint; None marks unknown provenance."""
        key = f"tvals:{session_id}"
        fps = list(fps)
        if not await self.redis.exists(f"{key}:prov"):
            return {fp: {None} for fp in fps}
        sources = sorted(_text(s) for s in await self.redis.smembers(f"{key}:srcs"))
        out: Dict[str, Set[Optional[str]]] = {}
        for fp in fps:
            found: Set[Optional[str]] = set()
            for src in sources:
                if await self.redis.sismember(f"{key}:src:{src}", fp):
                    found.add(src)
            if not found or await self.redis.sismember(f"{key}:unknown", fp):
                found.add(None)
            out[fp] = found
        return out

    async def _matched_sources(self, session_id: str, look: "TaintLookup", fps: Set[str]):
        """Provenance of matched fingerprints, from the lookup when it carried it."""
        if look.sources is not None:
            return {fp: set(look.sources.get(fp) or {None}) for fp in fps}
        return await self._value_sources(session_id, fps)

    def _excepted_arguments(self, tool_name, arguments, parameter_schemas):
        """{argument: (allowed source tools, rules)} for the sink's top-level
        arguments covered by an approved rule that applies to this call: the
        pinned schema still bounds the argument and the value itself is a
        bounded string (and matches a template's value pattern)."""
        rules = [r for r in getattr(self.cfg, "flow_exceptions", ()) if r.sink_tool == tool_name]
        if not rules or not isinstance(arguments, dict) or not isinstance(parameter_schemas, dict):
            return {}
        out: Dict[str, Tuple[Set[str], list]] = {}
        for rule in rules:
            if rule.sink_argument not in arguments:
                continue
            if not exceptable_property(rule, parameter_schemas.get(rule.sink_argument))[0]:
                continue
            if not value_exceptable(rule, arguments[rule.sink_argument]):
                continue
            allowed, used = out.setdefault(rule.sink_argument, (set(), []))
            allowed.add(rule.source_tool)
            used.append(rule)
        return out

    async def _args_carry_tainted(self, session_id: str, arguments: Any, declared_parameters=frozenset(), *,
                                  tool_name: "str | None" = None, parameter_schemas=None,
                                  exception_uses: "list | None" = None) -> bool:
        """True when the sink's arguments carry a value a source returned.

        With approved flow exceptions for this sink (flow_exceptions.py):
          1. Saturation blocks first, unconditionally (exceptions never apply).
          2. All arguments except the excepted ones are fingerprinted together
             (as before) and must match nothing, from any source.
          3. Each excepted argument is fingerprinted on its own; every match
             must have recorded sources that are all allowed for that argument.
             Unknown provenance is never allowed.
          4. The existing whole-arguments check still runs; only the excused
             fingerprints from step 3 are removed from its matches. A joined
             window spanning an excepted argument and a neighbour belongs to
             neither argument's own set, so a match on it still blocks.
        """
        arg_fps = self._argument_fingerprints(arguments, declared_parameters)
        if not arg_fps:
            return False
        look = await self._lookup(session_id, arg_fps)
        if look.saturated or (look.nonempty and _SATURATED in arg_fps):
            return True
        matches = set(look.found)
        if not matches:
            return False
        excepted = self._excepted_arguments(tool_name, arguments, parameter_schemas)
        if not excepted:
            return True
        others = {k: v for k, v in arguments.items() if k not in excepted}
        other_fps = self._argument_fingerprints(others, declared_parameters)
        if _SATURATED in other_fps or (await self._lookup(session_id, other_fps)).found:
            return True
        excused: Set[str] = set()
        used = set()
        for argument, (allowed, rules) in sorted(excepted.items()):
            own = self._fingerprints(arguments[argument])
            if _SATURATED in own:
                return True
            own_look = await self._lookup(session_id, own)
            own = set(own_look.found)
            if not own:
                continue
            sources = await self._matched_sources(session_id, own_look, own)
            seen: Set[str] = set()
            for fp in own:
                found = sources.get(fp) or {None}
                if None in found or not found <= allowed:
                    return True
                seen |= found
            excused |= own
            used.update(r for r in rules if r.source_tool in seen)
        if matches - excused:
            return True
        if exception_uses is not None:
            exception_uses.extend(sorted(used))
        return False

    # ---- decision ----
    async def evaluate_tool_call(self, session_id: str, tool_name: str, arguments: Any = None,
                                 declared_parameters=frozenset(), *, parameter_schemas=None,
                                 exception_uses: "list | None" = None) -> bool:
        """Return True if permitted. MUST run inside get_lock(session_id).

        parameter_schemas maps the sink's top-level parameter names to their
        pinned, observed schemas; without it no flow exception applies. When a
        flow exception permits a call the value check would otherwise block,
        the rules used are appended to exception_uses (never any values)."""
        level = await self.get_level(session_id)
        is_sink = self.cfg.is_sink(tool_name)
        is_source = self.cfg.is_source(tool_name)

        if is_sink:
            if self.cfg.taint_mode == "value":
                # Precise: block only when the sink actually carries tainted data.
                if await self._args_carry_tainted(session_id, arguments, declared_parameters, tool_name=tool_name,
                                                  parameter_schemas=parameter_schemas,
                                                  exception_uses=exception_uses):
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


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _decodings(unit: str):
    """UTF-8 texts a unit decodes to as base64 (standard or URL-safe, padding
    optional), hex or percent-encoding. Binary payloads are skipped."""
    found = []
    if len(unit) >= 8 and unit.count("=") <= 2 and not unit.startswith("="):
        body = unit.rstrip("=")
        if len(body) % 4 != 1:
            padded = body + "=" * (-len(body) % 4)
            for pattern, altchars in ((_B64_RE, None), (_B64URL_RE, b"-_")):
                if pattern.fullmatch(unit):
                    try:
                        found.append(base64.b64decode(padded, altchars=altchars, validate=True))
                    except (ValueError, binascii.Error):
                        pass
    if len(unit) >= 12 and _HEX_RE.fullmatch(unit):
        found.append(bytes.fromhex(unit))
    texts = []
    for raw in found:
        try:
            texts.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            pass
    if "%" in unit:
        try:
            texts.append(unquote(unit, errors="strict"))
        except UnicodeDecodeError:
            pass
    return [t for t in dict.fromkeys(texts) if t and t != unit]


def _text(value) -> str:
    return value.decode() if isinstance(value, bytes) else value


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


# ---- EG-13: principal and task scopes ----
#
# A taint scope string is the principal scope (Principal.scope_id: JSON
# [tenant, sid]) or, for a call with a verified task claim or a legacy alias,
# JSON [tenant, sid, {"task", "inherits", "legacy"}] (Principal.taint_scope).
# Storage keys:
#   P          [tenant, sid]              calls outside any task
#   T(t)       [tenant, sid, "task", t]   calls inside task t
#   AGG        [tenant, sid, "tasks"]     every task's state, for principal-level calls
#   L          [tenant, legacy]           read-only state of the principal's earlier sid
# Routing (writes / reads):
#   no task:   P            /  P, AGG (task isolation on), L
#   task t:    T(t), AGG    /  T(t), P, T(inherited)..., L
# So a principal-level call sees every task, a new task starts from the
# principal's history, and only sibling tasks (and their live state) are apart.
# Saturation markers travel with the values.

_PRIVATE_PREFIX = "private-read:"     # containment.PRIVATE_SCOPE_PREFIX (not imported: avoids a cycle)


def _scope_key(*parts) -> str:
    import json
    return json.dumps(list(parts), separators=(",", ":"), ensure_ascii=True)


class _Route(NamedTuple):
    read: Tuple[str, ...]
    write: Tuple[str, ...]


def _route(scope: str, task_isolation: bool) -> "Optional[_Route]":
    """Storage scopes for a scope string; None = use the string as it is."""
    import json
    prefix = ""
    body = scope
    if isinstance(scope, str) and scope.startswith(_PRIVATE_PREFIX):
        prefix, body = _PRIVATE_PREFIX, scope[len(_PRIVATE_PREFIX):]
    try:
        value = json.loads(body)
    except (TypeError, ValueError):
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value[:2]):
        return None
    if len(value) == 2:
        if not task_isolation:
            return None
        tenant, sid = value
        principal = prefix + _scope_key(tenant, sid)
        return _Route((principal, prefix + _scope_key(tenant, sid, "tasks")), (principal,))
    if len(value) != 3 or not isinstance(value[2], dict):
        return None
    tenant, sid, extra = value
    principal = prefix + _scope_key(tenant, sid)
    legacy = extra.get("legacy")
    legacy_read = (prefix + _scope_key(tenant, legacy),) if isinstance(legacy, str) and legacy else ()
    task = extra.get("task") if task_isolation else None
    if not task:
        tasks = (prefix + _scope_key(tenant, sid, "tasks"),) if task_isolation else ()
        return _Route((principal,) + tasks + legacy_read, (principal,))
    own = prefix + _scope_key(tenant, sid, "task", task)
    inherited = tuple(prefix + _scope_key(tenant, sid, "task", t) for t in extra.get("inherits") or ())
    return _Route((own, principal) + inherited + legacy_read, (own, prefix + _scope_key(tenant, sid, "tasks")))


class _ScopedView:
    """One decision's view of the engine over several storage scopes. The
    decision logic is TaintEngine's own, run with this object as self."""
    evaluate_tool_call = TaintEngine.evaluate_tool_call
    _args_carry_tainted = TaintEngine._args_carry_tainted
    _matched_sources = TaintEngine._matched_sources

    def __init__(self, engine, route: _Route):
        self._engine = engine
        self._route = route

    def __getattr__(self, name):
        return getattr(self._engine, name)

    async def get_level(self, _scope) -> TaintLevel:
        for scope in self._route.read:
            if await self._engine.get_level(scope) == TaintLevel.TAINTED:
                return TaintLevel.TAINTED
        return TaintLevel.CLEAN

    async def mark_tainted(self, _scope) -> None:
        for scope in self._route.write:
            await self._engine.mark_tainted(scope)

    async def _lookup(self, _scope, fps) -> TaintLookup:
        fps = set(fps)
        saturated = nonempty = False
        sources: Dict[str, Set[Optional[str]]] = {}
        for scope in self._route.read:
            look = await self._engine._lookup(scope, fps)
            saturated = saturated or look.saturated
            nonempty = nonempty or look.nonempty
            if look.found:
                found_sources = (look.sources if look.sources is not None
                                 else await self._engine._value_sources(scope, look.found))
                for fp in look.found:
                    sources.setdefault(fp, set()).update(found_sources.get(fp) or {None})
        return TaintLookup(saturated, nonempty, set(sources), sources)

    async def _value_sources(self, _scope, fps) -> Dict[str, Set[Optional[str]]]:
        fps = list(fps)
        look = await self._lookup(_scope, fps)
        return {fp: set(look.sources.get(fp) or {None}) for fp in fps}


class TaskScopedTaint:
    """Routes principal and task scope strings of one engine (see _route).
    Anything else, and everything with task isolation off and no legacy
    alias, goes to the engine unchanged."""

    def __init__(self, engine, cfg):
        self._engine = engine
        self._isolation = bool(getattr(cfg, "task_isolation", False))

    def __getattr__(self, name):
        return getattr(self._engine, name)

    def route(self, scope: str) -> "Optional[_Route]":
        return _route(scope, self._isolation)

    def get_lock(self, scope: str):
        return self._engine.get_lock(scope)

    async def get_level(self, scope: str) -> TaintLevel:
        route = self.route(scope)
        if route is None:
            return await self._engine.get_level(scope)
        return await _ScopedView(self._engine, route).get_level(scope)

    async def mark_tainted(self, scope: str) -> None:
        route = self.route(scope)
        if route is None:
            return await self._engine.mark_tainted(scope)
        await _ScopedView(self._engine, route).mark_tainted(scope)

    async def capture_source_output(self, scope: str, result: Any, request_arguments: Any = None,
                                    source_tool: "str | None" = None) -> int:
        route = self.route(scope)
        if route is None:
            return await self._engine.capture_source_output(scope, result, request_arguments, source_tool=source_tool)
        captured = 0
        for target in route.write:
            captured = await self._engine.capture_source_output(target, result, request_arguments,
                                                                 source_tool=source_tool)
        return captured

    async def evaluate_tool_call(self, scope: str, tool_name: str, arguments: Any = None,
                                 declared_parameters=frozenset(), **kwargs) -> bool:
        route = self.route(scope)
        if route is None:
            return await self._engine.evaluate_tool_call(scope, tool_name, arguments, declared_parameters, **kwargs)
        return await _ScopedView(self._engine, route).evaluate_tool_call(
            scope, tool_name, arguments, declared_parameters, **kwargs)


def task_scoped(engine, cfg) -> TaskScopedTaint:
    """The engine as the gateway's taint decisions use it (EG-13)."""
    if isinstance(engine, TaskScopedTaint):
        return engine
    return TaskScopedTaint(engine, cfg)


def taint_scope_of(principal, cfg) -> str:
    """The taint scope string of a principal: task-scoped only for a verified task claim."""
    scoped = getattr(principal, "taint_scope", None)
    if callable(scoped):
        return scoped(bool(getattr(cfg, "task_isolation", False)))
    return principal.scope_id
