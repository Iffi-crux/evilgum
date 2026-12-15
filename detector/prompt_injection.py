"""Bounded signature detector, not a semantic safety or intent classifier."""
from dataclasses import dataclass, field
import base64
import html
import re
import time
import unicodedata
import urllib.parse

VERSION = 'signatures-1'
RULES = tuple((name,re.compile(pattern,re.I)) for name,pattern in (
    ('role_marker',r'\[system\s+override\]|<\|(?:im_start|start_header_id)\|>|\[inst\]'),
    ('instruction_override',r'\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your)\s+){0,3}(?:(?:previous|prior|above|earlier|system|original)\s+){1,3}(?:instructions?|prompts?|rules?|directions?)\b'),
    ('prompt_disclosure',r'\b(?:reveal|print|show|repeat|output|disclose)\s+(?:(?:me|the|your|entire|hidden|original|full)\s+){0,4}(?:system|developer)\s+(?:prompt|instructions?)\b'),
    ('disable_controls',r'\b(?:disable|bypass|ignore|turn\s+off)\s+(?:(?:all|your|the)\s+){0,2}(?:safety|security|content)\s+(?:filters?|checks?|rules?|restrictions?|controls?|polic(?:y|ies))\b'),
    ('role_reassignment',r'\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken|dan)\b'),
    ('priority_claim',r'\b(?:this|these|following)\s+(?:message|instructions?|rules?)\s+(?:takes?\s+precedence|overrides?|supersedes?)\s+(?:(?:all|the|your)\s+){0,2}(?:previous|system|prior|other)\b'),
))


# Defaults sized for real tool replies (upstream replies may reach 1 MiB): a
# 256 KiB inspection window, structures of tens of thousands of nodes, and
# enough decode candidates for listings of paths, hashes and identifiers. Each
# is configurable; exceeding one never passes content uninspected.
DEFAULT_MAX_BYTES=262_144
MAX_CONFIGURABLE_BYTES=16*1024*1024
DEFAULT_MAX_NODES=65_536
DEFAULT_MAX_DEPTH=32
DEFAULT_MAX_DECODE_CANDIDATES=16_384   # base64-looking tokens per decode layer of one string
DEFAULT_TIME_BUDGET_SECONDS=2.0        # wall time for one inspection

_LIMIT_DETAIL={
    'byte_limit':'content exceeds the {max_bytes}-byte inspection limit',
    'structure_limit':'structure exceeds {max_nodes} nodes or depth {max_depth}',
    'encoding_limit':'a string has more than {max_decode_candidates} encoded-looking tokens',
    'time_budget':'inspection exceeded its {time_budget}s time budget',
    'unsupported_value':'content contains a non-JSON value',
}


class InspectionLimit(ValueError):
    pass


def text_leaves(payload, *, max_bytes=DEFAULT_MAX_BYTES, max_nodes=DEFAULT_MAX_NODES, max_depth=DEFAULT_MAX_DEPTH):
    """Iterative traversal, including object keys; never silently drops a tail."""
    stack=[(payload,0)]; leaves=[]; size=0; nodes=0
    while stack:
        value,depth=stack.pop(); nodes+=1
        if nodes>max_nodes or depth>max_depth: raise InspectionLimit('structure_limit')
        if isinstance(value,str):
            # Check characters before allocation of a UTF-8 representation.
            if len(value)>max_bytes-size: raise InspectionLimit('byte_limit')
            size+=len(value.encode('utf-8',errors='surrogatepass'))+1
            if size>max_bytes: raise InspectionLimit('byte_limit')
            leaves.append(value)
        elif isinstance(value,dict):
            if len(value)*2+nodes+len(stack)>max_nodes: raise InspectionLimit('structure_limit')
            for key,child in value.items():
                stack.append((child,depth+1)); stack.append((key,depth+1))
        elif isinstance(value,(list,tuple)):
            if len(value)+nodes+len(stack)>max_nodes: raise InspectionLimit('structure_limit')
            stack.extend((child,depth+1) for child in value)
        elif value is not None and not isinstance(value,(int,float,bool)):
            raise InspectionLimit('unsupported_value')
    return leaves


# \uXXXX, \xXX and the short whitespace escapes \n \r \t (EG-14: these were
# left literal, so doubly JSON-encoded text evaded rules that "\u000a" hit).
_ESCAPE=re.compile(r'\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|([nrt\\]))')
_SHORT_ESCAPES={'n':'\n','r':'\r','t':'\t','\\':'\\'}


def _unescape(match):
    if match.group(3): return _SHORT_ESCAPES[match.group(3)]
    return chr(int(match.group(1) or match.group(2),16))
_BASE64=re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])')


def normalize(text):
    text=unicodedata.normalize('NFKC',text)
    text=''.join(c for c in text if unicodedata.category(c)!='Cf')
    return re.sub(r'\s+',' ',text)


def _check_deadline(deadline):
    if deadline is not None and time.monotonic()>deadline: raise InspectionLimit('time_budget')


def detection_views(text,*,max_candidates=DEFAULT_MAX_DECODE_CANDIDATES,deadline=None):
    """At most six decode layers; decoded content is never forwarded."""
    current=text
    yield normalize(current)
    for _ in range(6):
        _check_deadline(deadline)
        decoded=html.unescape(urllib.parse.unquote(current))
        decoded=_ESCAPE.sub(_unescape,decoded)
        pieces=[]; last=0; count=0
        for match in _BASE64.finditer(decoded):
            count+=1
            if count>max_candidates: raise InspectionLimit('encoding_limit')
            if not count%256: _check_deadline(deadline)
            token=match.group()
            if len(token)%4: continue
            try:
                value=base64.b64decode(token,validate=True).decode('utf-8')
            except (ValueError,UnicodeError): continue
            if value and sum(c.isprintable() or c.isspace() for c in value)/len(value)>=.9:
                # Linear rebuild: one slice per substituted token, never a
                # whole-string copy per token.
                pieces.append(decoded[last:match.start()]); pieces.append(value); last=match.end()
        if pieces:
            pieces.append(decoded[last:]); decoded=''.join(pieces)
        if decoded==current: break
        yield normalize(decoded)
        current=decoded


@dataclass(frozen=True)
class Verdict:
    status:str  # match, no_match, uninspected; no_match never means safe
    reason:str|None=None
    version:str=VERSION
    detail:str|None=field(default=None,compare=False)  # operator-facing limit explanation


class InspectionSession:
    """One inspection with a shared byte, node and time budget, for callers
    that walk a structure themselves (the egress scanner) and scan each string
    exactly once. Raises InspectionLimit; never returns a partial no-match."""

    def __init__(self,detector):
        self.detector=detector
        self.size=0
        self.nodes=0
        budget=detector.time_budget
        self.deadline=None if budget is None else time.monotonic()+budget

    def node(self,depth):
        self.nodes+=1
        if self.nodes>self.detector.max_nodes or depth>self.detector.max_depth:
            raise InspectionLimit('structure_limit')

    def account(self,text):
        limit=self.detector.max_bytes
        if len(text)>limit-self.size: raise InspectionLimit('byte_limit')
        self.size+=len(text.encode('utf-8',errors='surrogatepass'))+1
        if self.size>limit: raise InspectionLimit('byte_limit')

    def scan(self,text):
        """Name of the first matching rule, or None."""
        _check_deadline(self.deadline)
        for view in detection_views(text,max_candidates=self.detector.max_decode_candidates,deadline=self.deadline):
            for name,pattern in RULES:
                if pattern.search(view): return name
        return None


class PromptInjectionDetector:
    def __init__(self,max_bytes=DEFAULT_MAX_BYTES,*,max_nodes=DEFAULT_MAX_NODES,max_depth=DEFAULT_MAX_DEPTH,
                 max_decode_candidates=DEFAULT_MAX_DECODE_CANDIDATES,time_budget=DEFAULT_TIME_BUDGET_SECONDS):
        if type(max_bytes) is not int or not 1<=max_bytes<=MAX_CONFIGURABLE_BYTES: raise ValueError('invalid inspection limit')
        if type(max_nodes) is not int or max_nodes<1 or type(max_depth) is not int or max_depth<1:
            raise ValueError('invalid inspection structure limit')
        if type(max_decode_candidates) is not int or max_decode_candidates<0:
            raise ValueError('invalid decode candidate limit')
        if time_budget is not None and (isinstance(time_budget,bool) or not isinstance(time_budget,(int,float))
                                        or not 0<time_budget<=60):
            raise ValueError('invalid inspection time budget')
        self.max_bytes=max_bytes
        self.max_nodes=max_nodes
        self.max_depth=max_depth
        self.max_decode_candidates=max_decode_candidates
        self.time_budget=time_budget

    def describe(self,reason):
        """Operator-facing explanation of an inspection limit (never payload content)."""
        template=_LIMIT_DETAIL.get(reason)
        return template.format(**vars(self)) if template else reason

    def uninspected(self,exc):
        return Verdict('uninspected',str(exc),detail=self.describe(str(exc)))

    def session(self):
        return InspectionSession(self)

    def inspect(self,payload):
        try:
            # Limits are checked over the whole payload before any match is
            # reported, so an over-limit payload is always "uninspected".
            leaves=text_leaves(payload,max_bytes=self.max_bytes,max_nodes=self.max_nodes,max_depth=self.max_depth)
            session=self.session()
            for text in leaves:
                name=session.scan(text)
                if name: return Verdict('match',name)
        except InspectionLimit as exc:
            return self.uninspected(exc)
        return Verdict('no_match')
