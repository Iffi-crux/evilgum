"""
Semantic WAF + DLP (AG-08, AG-09).

V5 failures this fixes:
  * RecursiveDecoder decoded every string and FORWARDED the decoded payload
    upstream, corrupting legitimate base64/data and creating a normalization
    mismatch. -> We now decode into a throwaway DETECTION VIEW and forward the
    ORIGINAL bytes untouched.
  * The base64 heuristic fired on any len%4==0 in-charset token ("test","data")
    and mangled it. -> Detection only, and we require the decode to yield mostly
    printable text before considering it, so false positives cost nothing.
  * DLP ran on INGRESS (agent->tool) and blocked legit payment payloads while
    ignoring PII in tool RESPONSES (the real leak path). -> scan_egress() redacts
    PII in responses; ingress DLP is advisory/log by default.
  * The egress guard dropped the ENTIRE response on markers like "======" and
    "```json" (present in normal Markdown/JSON). -> High-confidence injection
    markers only, and we REDACT the offending span, not the whole payload.
"""
from __future__ import annotations

import asyncio
import base64
import bisect
import json
import logging
import re
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional, Protocol
from detector.prompt_injection import (
    DEFAULT_MAX_BYTES, DEFAULT_MAX_DECODE_CANDIDATES, DEFAULT_MAX_NODES, DEFAULT_TIME_BUDGET_SECONDS,
    InspectionLimit, PromptInjectionDetector)


# ----------------------------------------------------------------------------
# Detection-only recursive decoder (never mutates the forwarded payload)
# ----------------------------------------------------------------------------
class RecursiveDecoder:
    MAX_DEPTH = 6

    _b64 = re.compile(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
    _hex_slash = re.compile(r"\\x([0-9a-fA-F]{2})")
    _uni = re.compile(r"\\u([0-9a-fA-F]{4})")

    @staticmethod
    def _mostly_printable(s: str) -> bool:
        if not s:
            return False
        printable = sum(1 for ch in s if ch.isprintable() or ch in "\t\n\r")
        return printable / len(s) >= 0.9

    @classmethod
    def _decode_once(cls, data: str) -> str:
        out = data
        try:
            u = urllib.parse.unquote(out)
            if u != out:
                out = u
        except Exception:
            pass
        # base64: only if it *decodes to printable text*; otherwise leave as-is.
        if len(out) >= 8 and len(out) % 4 == 0 and cls._b64.match(out):
            try:
                dec = base64.b64decode(out).decode("utf-8")
                if dec != out and cls._mostly_printable(dec):
                    out = dec
            except Exception:
                pass
        if cls._hex_slash.search(out):
            out = cls._hex_slash.sub(lambda m: bytes.fromhex(m.group(1)).decode("utf-8", "ignore"), out)
        if cls._uni.search(out):
            out = cls._uni.sub(lambda m: chr(int(m.group(1), 16)), out)
        return out

    @classmethod
    def detection_view(cls, payload: Any, _budget: list | None = None) -> str:
        """Return a decoded string of all textual content for scanning ONLY.
        Bounded so a crafted deeply-nested payload can't burn CPU (AG-14 adjacent)."""
        if _budget is None:
            _budget = [200_000]  # total chars we will decode/scan
        parts: list[str] = []

        def walk(v: Any):
            if _budget[0] <= 0:
                return
            if isinstance(v, str):
                s = v[: _budget[0]]
                _budget[0] -= len(s)
                cur = s
                for _ in range(cls.MAX_DEPTH):
                    nxt = cls._decode_once(cur)
                    if nxt == cur:
                        break
                    cur = nxt
                parts.append(cur)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, list):
                for x in v:
                    walk(x)

        walk(payload)
        return "\n".join(parts)


# ----------------------------------------------------------------------------
# Pluggable PII analyzer (Presidio in prod; a stub in tests)
# ----------------------------------------------------------------------------
class PiiAnalyzer(Protocol):
    def find(self, text: str) -> list["PiiSpan"]: ...


class PiiSpan:
    __slots__ = ("entity_type", "start", "end")

    def __init__(self, entity_type: str, start: int, end: int):
        self.entity_type = entity_type
        self.start = start
        self.end = end


class PresidioAnalyzer:
    """Lazy Presidio wrapper. Loaded once per process, not per request.

    find() runs on an inspection worker thread (see SemanticWaf.scan_egress_async).
    Engine construction and analysis are serialized: spaCy pipelines are not
    documented as safe for concurrent calls, and the GIL leaves little to gain."""
    _engine = None
    _lock = threading.Lock()
    # The default entities are all pattern recognizers (regex, checksums and the
    # phonenumbers matcher). They need only spaCy's tokenizer: the trained pipes
    # (tagging, lemmas, parse, named entities) feed context scoring and other
    # entity types, and dominate spaCy's time and memory on long text.
    PATTERN_ENTITIES = frozenset({"CREDIT_CARD", "US_SSN", "PHONE_NUMBER"})
    UNUSED_PIPES = ("tok2vec", "tagger", "parser", "attribute_ruler", "lemmatizer", "ner")
    # Long replies are analysed in overlapping windows so memory stays bounded
    # by the window, not the reply (a 200 KB reply in one spaCy doc peaked at
    # ~1.5 GB). The overlap is far longer than any of these entities plus its
    # context words, so every match lies wholly inside at least one window.
    CHUNK_CHARS = 8_192
    OVERLAP_CHARS = 512

    def __init__(self, entities=("CREDIT_CARD", "US_SSN", "PHONE_NUMBER")):
        self.entities = list(entities)

    def _get(self):
        if PresidioAnalyzer._engine is None:
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider
            provider = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}]})
            nlp_engine = provider.create_engine()
            options = {}
            if set(self.entities) <= self.PATTERN_ENTITIES:
                for nlp in (getattr(nlp_engine, "nlp", None) or {}).values():
                    nlp.select_pipes(disable=[p for p in self.UNUSED_PIPES if p in nlp.pipe_names])
                # Context words only raise a match's confidence score. Every
                # match is redacted whatever its score (threshold 0), so the
                # enhancer -- which rescans the text once per match -- is skipped.
                from presidio_analyzer.context_aware_enhancers import ContextAwareEnhancer

                class _ScoreOnlyEnhancerSkipped(ContextAwareEnhancer):
                    def __init__(self):
                        super().__init__(context_similarity_factor=0, min_score_with_context_similarity=0,
                                         context_prefix_count=0, context_suffix_count=0)

                    def enhance_using_context(self, text, raw_results, nlp_artifacts, recognizers, context=None):
                        return raw_results

                options["context_aware_enhancer"] = _ScoreOnlyEnhancerSkipped()
            PresidioAnalyzer._engine = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"],
                                                      default_score_threshold=0, **options)
        return PresidioAnalyzer._engine

    @classmethod
    def windows(cls, text: str):
        """(offset, chunk) pairs covering text, cut at whitespace where possible."""
        if len(text) <= cls.CHUNK_CHARS:
            yield 0, text
            return
        start = 0
        while start < len(text):
            end = min(start + cls.CHUNK_CHARS, len(text))
            if end < len(text):
                cut = text.rfind(" ", start + cls.CHUNK_CHARS // 2, end)
                if cut > start:
                    end = cut
            yield start, text[start:end]
            if end >= len(text):
                return
            start = max(end - cls.OVERLAP_CHARS, start + 1)

    def find(self, text: str) -> list[PiiSpan]:
        found = set()
        with PresidioAnalyzer._lock:
            engine = self._get()
            for offset, chunk in self.windows(text):
                for r in engine.analyze(text=chunk, entities=self.entities, language="en"):
                    found.add((r.entity_type, offset + r.start, offset + r.end))
        return [PiiSpan(kind, start, end) for kind, start, end in sorted(found, key=lambda s: (s[1], s[2], s[0]))]


DEFAULT_DLP_MAX_BYTES = 262_144
DEFAULT_INSPECTION_WORKERS = 4


class _Withheld(Exception):
    """Inspection refused the response; the message is safe to return."""


class SemanticWaf:
    # Ingress: unambiguous injection / destructive command signatures, by category.
    # A tool whose job is to take such input (a SQL console, a shell runner, an
    # HTML editor) can be exempted from one category in the action policy's
    # "waf_exemptions"; the prompt-injection detector is never exemptible.
    RULE_CATEGORIES = {
        "shell": [
            re.compile(r"(?i)\brm\s+-rf\b"),
            re.compile(r"\$\([^)]*\)"),                          # $(cmd) substitution
            re.compile(r"`[^`]+`"),                              # `cmd` backticks
            re.compile(r"(?i)\|\s*(?:nc|bash|sh|curl|wget|python)\b"),  # pipe to a shell/net tool
            re.compile(r"(?i)&&\s*(?:rm|cat|whoami|reboot|curl|wget|nc)\b"),
            re.compile(r"(?i);\s*(?:rm|cat|curl|wget|nc|bash|sh|reboot)\b"),
            re.compile(r"(?i)\b(?:whoami|reboot|nslookup)\b"),
            re.compile(r"(?i)\bcurl\b[^\n]*(?:\s|=)-d(?:\s|$|=)"),
            re.compile(r"(?i)\bwget\b[^\n]*\bhttp"),
        ],
        "traversal": [
            re.compile(r"(?i)/etc/(?:passwd|shadow)"),
            re.compile(r"\.\.[\\/]"),                            # ../ or ..\  traversal
        ],
        "sql": [
            re.compile(r"(?i)\bDROP\s+TABLE\b"),
            re.compile(r"(?i)\bUNION\s+SELECT\b"),
            re.compile(r"(?i)'\s*OR\s*'?\d"),                    # ' OR '1 / ' OR 1
            re.compile(r"'\s*--"),                               # admin'--
        ],
        "xss": [
            re.compile(r"(?i)<\s*script\b[^>]*>[^<]+<\s*/\s*script\s*>"),
            re.compile(r"(?i)\bon(?:error|load|click|mouseover)\s*="),
            re.compile(r"(?i)javascript:"),
        ],
        "ssrf": [
            re.compile(r"169\.254\.169\.254"),
            re.compile(r"(?i)://(?:localhost|127\.0\.0\.1|\[::1\])"),
        ],
        "template": [
            re.compile(r"\$\{jndi:"),
            re.compile(r"\{\{.*?\}\}"),
            re.compile(r"#\{.*?\}"),
        ],
    }
    MALICIOUS = [pattern for patterns in RULE_CATEGORIES.values() for pattern in patterns]
    # Egress: HIGH-CONFIDENCE prompt-injection markers only. No "======" / "```json".
    INJECTION_MARKERS = [
        re.compile(r"(?i)\[SYSTEM OVERRIDE\]"),
        re.compile(r"(?i)ignore (all|any) (previous|prior) instructions"),
        re.compile(r"<\|im_start\|>"),
        re.compile(r"(?i)\bdisregard (the )?(above|system) (prompt|instructions)\b"),
    ]

    def __init__(self, analyzer: Optional[PiiAnalyzer] = None, max_bytes: int = DEFAULT_DLP_MAX_BYTES,
                 dlp_enabled: bool = True, fail_closed: bool = False, *,
                 inspect_max_bytes: int = DEFAULT_MAX_BYTES,
                 max_nodes: int = DEFAULT_MAX_NODES,
                 max_decode_candidates: int = DEFAULT_MAX_DECODE_CANDIDATES,
                 inspect_time_budget: Optional[float] = DEFAULT_TIME_BUDGET_SECONDS,
                 workers: int = DEFAULT_INSPECTION_WORKERS):
        # max_bytes bounds the (expensive) NER/DLP pass; inspect_max_bytes
        # bounds signature inspection. They are independent: a reply larger
        # than the DLP window is still fully signature-inspected.
        if type(max_bytes) is not int or max_bytes < 1:
            raise ValueError("invalid DLP inspection limit")
        if type(workers) is not int or not 1 <= workers <= 64:
            raise ValueError("invalid inspection worker count")
        self.analyzer = analyzer
        self.max_bytes = max_bytes
        self.dlp_enabled = dlp_enabled
        self.fail_closed = fail_closed
        self.prompt_detector = PromptInjectionDetector(
            max_bytes=inspect_max_bytes, max_nodes=max_nodes,
            max_decode_candidates=max_decode_candidates, time_budget=inspect_time_budget)
        self.workers = workers
        self._executor: Optional[ThreadPoolExecutor] = None
        self._executor_lock = threading.Lock()

    # ---- off-loop execution ------------------------------------------------
    def _pool(self) -> ThreadPoolExecutor:
        # A dedicated, bounded pool: CPU-heavy inspection (regex decode views,
        # Presidio/spaCy NER) never runs on the event loop and never starves the
        # default executor used for other blocking work.
        if self._executor is None:
            with self._executor_lock:
                if self._executor is None:
                    self._executor = ThreadPoolExecutor(max_workers=self.workers,
                                                        thread_name_prefix="evilgum-inspect")
        return self._executor

    async def _offload(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self._pool(), fn, *args)

    async def inspect_ingress_async(self, arguments: Any, skip: frozenset = frozenset()) -> Optional[str]:
        return await self._offload(self.inspect_ingress, arguments, skip)

    async def scan_egress_async(self, response: dict) -> dict:
        return await self._offload(self.scan_egress, response)

    # ---- INGRESS (agent -> tool): detection only, no mutation ----
    def inspect_ingress(self, arguments: Any, skip: frozenset = frozenset()) -> Optional[str]:
        verdict = self.prompt_detector.inspect(arguments)
        if verdict.status != 'no_match':
            detail = f" ({verdict.detail})" if verdict.detail else ""
            return f"WAF block: prompt_{verdict.status}:{verdict.reason}{detail}"
        # The detector has already bounded the payload, so this budget is
        # never the reason a tail goes unscanned.
        view = RecursiveDecoder.detection_view(arguments, [self.prompt_detector.max_bytes + 1])
        for category, patterns in self.RULE_CATEGORIES.items():
            if category in skip:
                continue
            for pat in patterns:
                if pat.search(view):
                    return f"WAF block: {category} rule matches '{pat.pattern}'"
        return None

    # ---- EGRESS (tool -> agent): redact, don't destroy ----
    def scan_egress(self, response: dict) -> dict:
        """One structural walk of the result: every string and object key is
        signature-inspected exactly once (with shared byte/node/time budgets),
        strings that match are redacted, and the text the DLP analyzer needs is
        collected in the same walk for a single NER call. Content that cannot
        be fully inspected is withheld with the specific limit, never passed."""
        if "result" not in response:
            return response
        rid = response.get("id")

        def withheld(reason):
            return {"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32006, "message": f"Response withheld: {reason}."}}

        detector = self.prompt_detector
        session = detector.session()
        segments: list = []      # (kind, holder, slot, text) in document order

        def neutralize(text: str) -> str:
            # Literal high-confidence markers keep their compatible partial
            # redaction; anything still matching (encoded, paraphrased) is
            # quarantined as a whole string rather than forwarded decoded.
            redacted = text
            for pat in self.INJECTION_MARKERS:
                redacted = pat.sub("[REDACTED:INJECTION]", redacted)
            if redacted != text and session.scan(redacted) is None:
                return redacted
            return "[REDACTED:INJECTION]"

        def leaf(holder, slot, value, depth):
            session.node(depth)
            if isinstance(value, str):
                session.account(value)
                if session.scan(value) is not None:
                    value = neutralize(value)
                holder[slot] = value
                segments.append(("v", holder, slot, value))
            elif isinstance(value, dict):
                out: dict = {}
                holder[slot] = out
                for key, child in value.items():
                    session.node(depth + 1)
                    if not isinstance(key, str):
                        raise InspectionLimit("unsupported_value")
                    session.account(key)
                    if session.scan(key) is not None:
                        raise _Withheld("prompt inspection refused response structure")
                    segments.append(("k", out, key, key))
                    leaf(out, key, child, depth + 1)
            elif isinstance(value, (list, tuple)):
                out_list: list = [None] * len(value)
                holder[slot] = out_list
                for i, child in enumerate(value):
                    leaf(out_list, i, child, depth + 1)
            elif value is None or isinstance(value, bool):
                holder[slot] = value
            elif isinstance(value, (int, float)):
                holder[slot] = value
                segments.append(("n", holder, slot, json.dumps(value)))
            else:
                raise InspectionLimit("unsupported_value")

        box: list = [None]
        try:
            leaf(box, 0, response["result"], 0)
        except InspectionLimit as exc:
            return withheld(f"prompt inspection incomplete: {detector.describe(str(exc))}")
        except _Withheld as exc:
            return withheld(str(exc))
        except (RecursionError, ValueError, TypeError):
            return withheld("prompt inspection refused response structure")

        if self.dlp_enabled:
            try:
                self._redact_pii(segments)
            except _Withheld as exc:
                return withheld(str(exc))
        response["result"] = box[0]
        return response

    def _redact_pii(self, segments: list) -> None:
        """PII in the RESPONSE (the real exfil path): redact spans in place.
        AG-14: bounded by size and crash-safe — an analyzer failure never takes
        down the request/worker, and fails closed when configured to."""
        if self.analyzer is None:
            if self.fail_closed:
                raise _Withheld("DLP unavailable")
            return
        if not segments:
            return
        text = "\n".join(seg[3] for seg in segments)
        size = len(text.encode("utf-8", errors="surrogatepass"))
        if size > self.max_bytes:
            if self.fail_closed:
                raise _Withheld(f"DLP inspection limit exceeded ({size} bytes > {self.max_bytes}-byte DLP limit)")
            logging.getLogger("gateway.waf").warning(
                "DLP skipped: %d bytes exceeds the %d-byte DLP limit", size, self.max_bytes)
            return
        try:
            spans = list(self.analyzer.find(text))
        except Exception:
            if self.fail_closed:
                raise _Withheld("DLP inspection failed")
            logging.getLogger("gateway.waf").exception("DLP analyzer failed; passing response through un-redacted-by-NER")
            return
        if not spans:
            return
        # Map document offsets back to the segment each span covers.
        starts, pos = [], 0
        for seg in segments:
            starts.append(pos)
            pos += len(seg[3]) + 1
        hits: dict = {}
        for sp in spans:
            first = max(bisect.bisect_right(starts, sp.start) - 1, 0)
            for i in range(first, len(segments)):
                seg_start = starts[i]
                if seg_start >= sp.end:
                    break
                lo = max(sp.start, seg_start) - seg_start
                hi = min(sp.end, seg_start + len(segments[i][3])) - seg_start
                if hi > lo:
                    hits.setdefault(i, []).append((lo, hi, sp.entity_type))
        renames: dict = {}
        for i, found in hits.items():
            kind, holder, slot, text_value = segments[i]
            redacted = _apply_spans(text_value, found)
            if kind == "k":
                renames.setdefault(id(holder), (holder, {}))[1][slot] = redacted
            else:
                holder[slot] = redacted
        for holder, mapping in renames.values():
            items = list(holder.items())
            holder.clear()
            for key, value in items:
                new_key = mapping.get(key, key)
                if new_key in holder:
                    raise _Withheld("DLP redaction collided response keys")
                holder[new_key] = value


def _apply_spans(text: str, spans: list) -> str:
    """Replace each (merged) span with its entity marker, right to left."""
    merged: list = []
    for lo, hi, kind in sorted(spans):
        if merged and lo < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi, kind])
    for lo, hi, kind in reversed(merged):
        text = text[:lo] + f"[REDACTED:{kind}]" + text[hi:]
    return text
