"""Bounded signature detector, not a semantic safety or intent classifier."""
from dataclasses import dataclass
import base64
import html
import re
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


class InspectionLimit(ValueError):
    pass


def text_leaves(payload, *, max_bytes=200_000, max_nodes=4096, max_depth=32):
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


_ESCAPE=re.compile(r'\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))')
_BASE64=re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])')


def normalize(text):
    text=unicodedata.normalize('NFKC',text)
    text=''.join(c for c in text if unicodedata.category(c)!='Cf')
    return re.sub(r'\s+',' ',text)


def detection_views(text):
    """At most six decode layers; decoded content is never forwarded."""
    current=text
    yield normalize(current)
    for _ in range(6):
        decoded=html.unescape(urllib.parse.unquote(current))
        decoded=_ESCAPE.sub(lambda m:chr(int(m.group(1) or m.group(2),16)),decoded)
        tokens=list(_BASE64.finditer(decoded))
        if len(tokens)>64: raise InspectionLimit('encoding_limit')
        for match in reversed(tokens):
            token=match.group()
            if len(token)%4: continue
            try:
                value=base64.b64decode(token,validate=True).decode('utf-8')
            except (ValueError,UnicodeError): continue
            if value and sum(c.isprintable() or c.isspace() for c in value)/len(value)>=.9:
                decoded=decoded[:match.start()]+value+decoded[match.end():]
        if decoded==current: break
        yield normalize(decoded)
        current=decoded


@dataclass(frozen=True)
class Verdict:
    status:str  # match, no_match, uninspected; no_match never means safe
    reason:str|None=None
    version:str=VERSION


class PromptInjectionDetector:
    def __init__(self,max_bytes=200_000):
        if not 1<=max_bytes<=200_000: raise ValueError('invalid inspection limit')
        self.max_bytes=max_bytes

    def inspect(self,payload):
        try:
            leaves=text_leaves(payload,max_bytes=self.max_bytes)
            for text in leaves:
                for view in detection_views(text):
                    for name,pattern in RULES:
                        if pattern.search(view): return Verdict('match',name)
        except InspectionLimit as exc:
            return Verdict('uninspected',str(exc))
        return Verdict('no_match')
