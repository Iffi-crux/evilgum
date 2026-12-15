"""Bounded, offline JSON Schema validation without silently dropping constraints.

This intentionally supports a documented subset of draft 2020-12 (and the
draft-07 schemas that use only keywords with identical meaning). Anything
outside the allow-list is rejected, never flattened, guessed or fetched:

* ``format`` is accepted as an annotation only. As in 2020-12's default
  vocabulary it is NOT enforced (no format assertion); a tool that relies on
  ``format`` for safety must also carry an enforced constraint.
* ``pattern`` / ``patternProperties`` are enforced, but only for regexes that
  pass a conservative ReDoS and dialect check (see ``_safe_pattern``). The
  regex is translated so that Python matches with ECMA-262 meaning for
  ``$``, ``.``, ``\\d``, ``\\w`` and ``\\s``.
* Local ``$ref`` of the form ``#/$defs/Name`` or ``#/definitions/Name`` is
  inlined (no cycles, chain depth <= 20, bounded expansion) and the result is
  checked against the same allow-list. Remote, relative, ``$id``-based and
  escaped pointers are rejected; nothing is ever resolved over the network.

Lowercase vendor extension keys (``x-...``, for example GitHub's
``x-mcp-header``) are annotations: never interpreted, never traversed as
schemas, and still covered by the tool's schema pin.
"""
from copy import deepcopy
import math
import re
import warnings
from jsonschema import Draft202012Validator

try:  # Python >= 3.11
    from re import _parser as _sre_parse, _constants as _sre
except ImportError:  # pragma: no cover - older interpreters
    import sre_parse as _sre_parse
    import sre_constants as _sre

SCALARS = {'type', 'enum', 'const', 'required', 'minimum', 'maximum',
           'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf', 'minLength',
           'maxLength', 'minItems', 'maxItems', 'uniqueItems', 'minProperties',
           'maxProperties', 'title', 'description', 'default', 'examples',
           'deprecated', 'readOnly', 'writeOnly', '$comment',
           'format'}  # annotation only: never asserted (see module docstring)
CHILDREN = {'items', 'additionalProperties', 'not', 'if', 'then', 'else'}
LISTS = {'allOf', 'anyOf', 'oneOf', 'prefixItems'}
PATTERN_MAPS = {'patternProperties'}
DIALECT = 'https://json-schema.org/draft/2020-12/schema'
DRAFT07_DIALECTS = frozenset({
    'http://json-schema.org/draft-07/schema#', 'http://json-schema.org/draft-07/schema',
    'https://json-schema.org/draft-07/schema#', 'https://json-schema.org/draft-07/schema'})
VENDOR_EXTENSION = re.compile(r'x-[a-z0-9]+(?:-[a-z0-9]+)*')
# Keywords that never constrain an instance; safe to merge next to an inlined $ref.
ANNOTATIONS = {'title', 'description', 'default', 'examples', 'deprecated',
               'readOnly', 'writeOnly', '$comment', 'format', '$schema'}
# 2020-12 keywords a draft-07 validator would ignore: enforcing them would not
# be the reviewed draft-07 semantics, so they are refused under draft-07.
DRAFT07_FORBIDDEN = {'prefixItems'}

LOCAL_REF = re.compile(r'#/(\$defs|definitions)/([A-Za-z0-9_.-]{1,128})')
MAX_REF_DEPTH = 20
EXPANDED_BUDGET = 8192
EXPANDED_DEPTH = 64


def bounded_json(value, *, budget=4096, depth=24):
    pending = [(value, 0)]
    while pending:
        item, level = pending.pop()
        budget -= 1
        if budget < 0 or level > depth:
            raise ValueError('JSON complexity limit exceeded')
        if isinstance(item, dict):
            if any(not isinstance(k, str) or len(k) > 16384 for k in item):
                raise ValueError('Invalid JSON keys')
            pending.extend((v, level + 1) for v in item.values())
        elif isinstance(item, list):
            pending.extend((v, level + 1) for v in item)
        elif isinstance(item, str):
            if len(item) > 16384:
                raise ValueError('JSON string limit exceeded')
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError('Nonfinite JSON number')
        elif item is not None and not isinstance(item, (str, int, float, bool)):
            raise ValueError('Not a JSON value')


# --------------------------------------------------------------------------
# Regex safety (pattern / patternProperties)
# --------------------------------------------------------------------------
PATTERN_MAX_LENGTH = 512
_WIDE_REPEAT = 64          # a repeat whose upper bound exceeds this is "wide"
_AMBIGUITY_BUDGET = 256    # max product of backtracking choices per match start
_ENUM_LIMIT = 4096

_ECMA_WS = r'\t\n\x0b\x0c\r \xa0  -     　﻿'
_ECMA_NOT_WS = (r'\x00-\x08\x0e-\x1f\x21-\x9f\xa1-ᙿᚁ-῿​-‧'
                r'‪-‮‰-⁞⁠-⿿、-﻾＀-\U0010ffff')
_ECMA_DIGIT = '0-9'
_ECMA_NOT_DIGIT = r'\x00-\x2f\x3a-\U0010ffff'
_ECMA_WORD = '0-9A-Za-z_'
_ECMA_NOT_WORD = r'\x00-\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\U0010ffff'
_CLASS_ESCAPES = {'s': _ECMA_WS, 'S': _ECMA_NOT_WS, 'd': _ECMA_DIGIT,
                  'D': _ECMA_NOT_DIGIT, 'w': _ECMA_WORD, 'W': _ECMA_NOT_WORD}
_PLAIN_ESCAPES = set('tnvfrxu0')   # same meaning in ECMA-262 and Python re

_REPEATS = {_sre.MAX_REPEAT, _sre.MIN_REPEAT}
_SINGLE = {_sre.LITERAL, _sre.NOT_LITERAL, _sre.ANY, _sre.IN}
_ALLOWED_AT = {_sre.AT_BEGINNING, _sre.AT_END_STRING}
_FORBIDDEN_OPS = {getattr(_sre, name) for name in (
    'GROUPREF', 'GROUPREF_EXISTS', 'GROUPREF_IGNORE', 'GROUPREF_LOC_IGNORE',
    'GROUPREF_UNI_IGNORE', 'ASSERT', 'ASSERT_NOT', 'ATOMIC_GROUP',
    'POSSESSIVE_REPEAT', 'CALL') if hasattr(_sre, name)}


def _reject_pattern():
    return ValueError('Unsupported schema keyword')


def _ecma_to_python(pattern):
    """Rewrite an ECMA-262 regex into Python syntax with the same meaning.

    Only a conservative subset is accepted: no lookaround, backreferences,
    named groups, inline flags, possessive/atomic syntax or Python-only
    escapes. ``$`` becomes ``\\Z`` (Python's ``$`` also matches before a
    trailing newline), ``.`` excludes ECMA line terminators and the
    ``\\d \\w \\s`` classes get their ECMA ranges.
    """
    out, i, n, in_class = [], 0, len(pattern), False
    while i < n:
        c = pattern[i]
        if c == '\\':
            if i + 1 >= n:
                raise _reject_pattern()
            e = pattern[i + 1]
            if e in _CLASS_ESCAPES:
                body = _CLASS_ESCAPES[e]
                out.append(body if in_class else '[' + body + ']')
            elif e in _PLAIN_ESCAPES or (in_class and e == 'b') or not e.isalnum():
                out.append(c + e)
            else:  # \1-\9 backrefs, \b \B \A \Z \N \U \c \p \k ...
                raise _reject_pattern()
            i += 2
            continue
        if in_class:
            if c == ']':
                in_class = False
            out.append(c)
            i += 1
            continue
        if c == '[':
            in_class = True
            out.append(c)
            i += 1
            if i < n and pattern[i] == '^':
                out.append('^')
                i += 1
            if i < n and pattern[i] == ']':  # leading ']' is literal in Python
                raise _reject_pattern()        # but means an empty class in ECMA
            continue
        if c == '(' and pattern.startswith('(?', i) and not pattern.startswith('(?:', i):
            raise _reject_pattern()  # lookaround, named groups, flags, atomic
        if c == '{' and pattern.startswith('{,', i):
            raise _reject_pattern()  # quantifier in Python, literal in ECMA
        if c in '*+?}' and pattern.startswith('+', i + 1):
            raise _reject_pattern()  # possessive quantifier
        out.append({'.': r'[^\n\r  ]', '$': r'\Z'}.get(c, c))
        i += 1
    if in_class:
        raise _reject_pattern()
    return ''.join(out)


def _flatten(subpattern):
    """Items of a parsed sequence with plain (non-flag) groups spliced in."""
    items = []
    for op, av in subpattern.data if hasattr(subpattern, 'data') else subpattern:
        if op is _sre.SUBPATTERN:
            _group, add_flags, del_flags, body = av
            if add_flags or del_flags:
                raise _reject_pattern()
            items.extend(_flatten(body))
        else:
            items.append((op, av))
    return items


def _check_structure(items, in_repeat):
    """Reject constructs with exponential backtracking or non-regular power."""
    for op, av in items:
        if op in _FORBIDDEN_OPS:
            raise _reject_pattern()
        if op in _REPEATS:
            if in_repeat:  # nested quantifier, e.g. (a+)+ (a*)* (.*a){20} (a?)+
                raise _reject_pattern()
            _lo, hi, body = av
            _check_structure(_flatten(body), hi > 1)
        elif op is _sre.BRANCH:
            branches = [_flatten(b) for b in av[1]]
            for branch in branches:
                _check_structure(branch, in_repeat)
            if in_repeat and not _deterministic(branches):  # e.g. (a|aa)+
                raise _reject_pattern()
        elif op is _sre.AT:
            if av not in _ALLOWED_AT:
                raise _reject_pattern()
        elif op not in _SINGLE:
            raise _reject_pattern()


def _deterministic(branches):
    """Every branch starts with a distinct literal character."""
    seen = set()
    for branch in branches:
        if not branch or branch[0][0] is not _sre.LITERAL or branch[0][1] in seen:
            return False
        seen.add(branch[0][1])
    return True


def _member(item, code):
    """Could single-character ``item`` match code point ``code``? (conservative)."""
    op, av = item
    if op is _sre.LITERAL:
        return code == av
    if op is _sre.NOT_LITERAL:
        return code != av
    if op is _sre.IN:
        negate, hit = False, False
        for sub_op, sub_av in av:
            if sub_op is _sre.NEGATE:
                negate = True
            elif sub_op is _sre.LITERAL:
                hit = hit or code == sub_av
            elif sub_op is _sre.RANGE:
                hit = hit or sub_av[0] <= code <= sub_av[1]
            else:
                return True
        return hit != negate
    return True


def _enumerate(item):
    """The finite set of code points ``item`` matches, or None."""
    op, av = item
    if op is _sre.LITERAL:
        return {av}
    if op is not _sre.IN:
        return None
    chars = set()
    for sub_op, sub_av in av:
        if sub_op is _sre.LITERAL:
            chars.add(sub_av)
        elif sub_op is _sre.RANGE and sub_av[1] - sub_av[0] < _ENUM_LIMIT:
            chars.update(range(sub_av[0], sub_av[1] + 1))
        else:
            return None
        if len(chars) > _ENUM_LIMIT:
            return None
    return chars


def _first_items(items):
    """Single-char items one of which must start any match of ``items``."""
    if not items:
        return None
    op, av = items[0]
    if op in _SINGLE:
        return [(op, av)]
    if op in _REPEATS and av[0] >= 1:
        return _first_items(_flatten(av[2]))
    if op is _sre.BRANCH:
        firsts = []
        for branch in av[1]:
            sub = _first_items(_flatten(branch))
            if sub is None:
                return None
            firsts.extend(sub)
        return firsts
    return None


def _follow_chars(follow):
    """Code points that can immediately follow, or None if not enumerable."""
    chars = set()
    for op, av in follow:
        if op is _sre.AT:
            if av == _sre.AT_END_STRING:
                return chars
            continue
        if op in _REPEATS:
            firsts, mandatory = _first_items(_flatten(av[2])), av[0] >= 1
        else:
            firsts, mandatory = _first_items([(op, av)]), True
        if firsts is None:
            return None
        for item in firsts:
            enumerated = _enumerate(item)
            if enumerated is None:
                return None
            chars |= enumerated
        if mandatory:
            return chars
    return chars


def _separated(body, follow):
    """True when backtracking out of a repeat of ``body`` fails immediately."""
    firsts = _first_items(body)
    following = _follow_chars(follow)
    if firsts is None or following is None:
        return False
    return not any(_member(item, code) for item in firsts for code in following)


def _ambiguity(items, cont):
    """Upper bound on backtracking choices per match start (polynomial ReDoS)."""
    total = 1
    for index, (op, av) in enumerate(items):
        follow = items[index + 1:] + cont
        if op in _REPEATS:
            lo, hi, body = av
            body = _flatten(body)
            total *= _ambiguity(body, follow if hi <= 1 else [])
            freedom = math.inf if hi == _sre.MAXREPEAT else hi - lo
            if freedom and not _separated(body, follow):
                if freedom > _WIDE_REPEAT:  # e.g. a*a*b  ^\w+\s?\w+$
                    raise _reject_pattern()
                total *= freedom + 1
        elif op is _sre.BRANCH:
            branches = [_flatten(b) for b in av[1]]
            costs = [_ambiguity(b, follow) for b in branches]
            total *= max(costs) if _deterministic(branches) else sum(costs)
        if total > _AMBIGUITY_BUDGET:
            raise _reject_pattern()
    return total


def _has_wide_repeat(items):
    for op, av in items:
        if op in _REPEATS:
            if av[1] == _sre.MAXREPEAT or av[1] > _WIDE_REPEAT or _has_wide_repeat(_flatten(av[2])):
                return True
        elif op is _sre.BRANCH and any(_has_wide_repeat(_flatten(b)) for b in av[1]):
            return True
    return False


def _safe_pattern(pattern):
    """Return the enforced Python regex for an accepted ECMA ``pattern``.

    Accepted only if it is at most 512 characters, compiles, and the parsed
    regex has: no backreferences, lookaround, atomic groups, possessive
    quantifiers or inline flags; no quantifier inside a repeated group; only
    deterministic alternation (distinct leading literals) inside repeats; a
    bounded product of ambiguous adjacent repeats; and, if any repeat is
    wide, a leading ``^`` anchor (an unanchored search multiplies the work by
    the input length). Everything else raises ``Unsupported schema keyword``.
    """
    if not isinstance(pattern, str) or len(pattern) > PATTERN_MAX_LENGTH:
        raise _reject_pattern()
    translated = _ecma_to_python(pattern)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error')
            re.compile(pattern)
            re.compile(translated)
            parsed = _sre_parse.parse(translated)
    except (re.error, Warning, RecursionError, OverflowError, ValueError):
        raise _reject_pattern() from None
    if parsed.state.flags & ~_sre.SRE_FLAG_UNICODE:
        raise _reject_pattern()
    items = _flatten(parsed)
    _check_structure(items, False)
    _ambiguity(items, [])
    anchored = bool(items) and items[0] == (_sre.AT, _sre.AT_BEGINNING)
    if not anchored and _has_wide_repeat(items):
        raise _reject_pattern()
    return translated


# --------------------------------------------------------------------------
# Local $ref inlining
# --------------------------------------------------------------------------
def _json_size(value):
    size, pending = 0, [value]
    while pending:
        item = pending.pop()
        size += 1
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return size


def _merge_ref(siblings, target, draft07):
    constraints = [k for k in siblings if k not in ANNOTATIONS and not VENDOR_EXTENSION.fullmatch(k)]
    if not constraints:
        if isinstance(target, bool):
            return {**siblings, 'allOf': [target]} if siblings else target
        merged = dict(target)
        merged.update(siblings)
        return merged
    if draft07:  # draft-07 ignores $ref siblings; refuse rather than change meaning
        raise ValueError('Unsupported schema keyword')
    allof = siblings.get('allOf', [])
    if not isinstance(allof, list):
        raise ValueError('Invalid schema alternatives')
    merged = dict(siblings)
    merged['allOf'] = list(allof) + [target]  # 2020-12: $ref applies alongside siblings
    return merged


def _inline_local_refs(schema, draft07):
    """Return (expanded schema, expanded definitions) with local $refs inlined."""
    if not isinstance(schema, dict):
        return schema, []
    root = dict(schema)
    defs = {}
    for keyword in ('$defs', 'definitions'):
        if keyword in root:
            table = root.pop(keyword)
            if not isinstance(table, dict):
                raise ValueError('Invalid input schema')
            defs.update({(keyword, name): sub for name, sub in table.items()})
    budget = [EXPANDED_BUDGET]

    def charge(amount):
        budget[0] -= amount
        if budget[0] < 0:
            raise ValueError('Schema reference expansion limit exceeded')

    def resolve(ref, stack, level):
        if not isinstance(ref, str):
            raise ValueError('Unsupported schema reference')
        match = LOCAL_REF.fullmatch(ref)
        key = (match.group(1), match.group(2)) if match else None
        if key is None or key not in defs:
            raise ValueError('Unsupported schema reference')
        if key in stack:
            raise ValueError('Recursive schema reference')
        if len(stack) >= MAX_REF_DEPTH:
            raise ValueError('Schema reference depth exceeded')
        return expand(defs[key], stack + (key,), level)

    def expand(node, stack, level):
        if level > EXPANDED_DEPTH:
            raise ValueError('JSON complexity limit exceeded')
        if isinstance(node, bool):
            charge(1)
            return node
        if not isinstance(node, dict):
            raise ValueError('Invalid input schema')
        charge(1 + len(node))
        out = {}
        for key, value in node.items():
            if key == '$ref':
                continue
            if key in CHILDREN:
                out[key] = expand(value, stack, level + 1)
            elif key in LISTS:
                if not isinstance(value, list):
                    raise ValueError('Invalid schema alternatives')
                out[key] = [expand(v, stack, level + 1) for v in value]
            elif key == 'properties' or key in PATTERN_MAPS:
                if not isinstance(value, dict):
                    raise ValueError('Invalid properties')
                out[key] = {k: expand(v, stack, level + 2) for k, v in value.items()}
            else:  # annotation/scalar/unknown: copied verbatim, checked later
                charge(_json_size(value))
                out[key] = deepcopy(value)
        if '$ref' in node:
            return _merge_ref(out, resolve(node['$ref'], stack, level + 1), draft07)
        return out

    expanded = expand(root, (), 0)
    # Unreferenced definitions apply no constraint, but are still checked so a
    # cyclic, remote or unsupported definition is never accepted silently.
    definitions = [expand(sub, (key,), 1) for key, sub in defs.items()]
    return expanded, definitions


# --------------------------------------------------------------------------
# Allow-list and compilation
# --------------------------------------------------------------------------
def _dialect(schema):
    value = schema.get('$schema', DIALECT) if isinstance(schema, dict) else DIALECT
    if not isinstance(value, str):
        raise ValueError('Unsupported schema dialect')
    if value == DIALECT:
        return False
    if value in DRAFT07_DIALECTS:
        return True
    raise ValueError('Unsupported schema dialect')


def _allow_list(node, draft07):
    """Check every keyword against the allow-list; return the enforced copy."""
    if isinstance(node, bool):
        return node
    if not isinstance(node, dict):
        raise ValueError('Invalid input schema')
    out = {}
    for key, value in node.items():
        if key in SCALARS or VENDOR_EXTENSION.fullmatch(key):
            out[key] = deepcopy(value)
        elif key == '$schema':
            if not isinstance(value, str) or value not in (DRAFT07_DIALECTS if draft07 else {DIALECT}):
                raise ValueError('Unsupported schema dialect')
        elif draft07 and key in DRAFT07_FORBIDDEN:
            raise ValueError('Unsupported schema keyword')
        elif key == 'pattern':
            out[key] = _safe_pattern(value)
        elif key in CHILDREN:
            out[key] = _allow_list(value, draft07)
        elif key in LISTS:
            if not isinstance(value, list):
                raise ValueError('Invalid schema alternatives')
            out[key] = [_allow_list(v, draft07) for v in value]
        elif key == 'properties':
            if not isinstance(value, dict):
                raise ValueError('Invalid properties')
            out[key] = {k: _allow_list(v, draft07) for k, v in value.items()}
        elif key in PATTERN_MAPS:
            if not isinstance(value, dict):
                raise ValueError('Invalid properties')
            translated = {}
            for regex, sub in value.items():
                python_regex = _safe_pattern(regex)
                if python_regex in translated:  # two keys collapsing would drop one
                    raise ValueError('Unsupported schema keyword')
                translated[python_regex] = _allow_list(sub, draft07)
            out[key] = translated
        else:
            raise ValueError('Unsupported schema keyword')
    return out


def compile_input_schema(schema):
    bounded_json(schema, budget=1024, depth=20)
    draft07 = _dialect(schema)
    expanded, definitions = _inline_local_refs(schema, draft07)
    bounded_json(expanded, budget=EXPANDED_BUDGET, depth=EXPANDED_DEPTH)
    for definition in definitions:
        _allow_list(definition, draft07)
    enforced = _allow_list(expanded, draft07)
    Draft202012Validator.check_schema(enforced)
    # format_checker=None: ``format`` stays an annotation, never an assertion.
    return Draft202012Validator(enforced, format_checker=None)


def accepts(validator, arguments):
    try:
        bounded_json(arguments)
        return validator.is_valid(arguments)
    except Exception:
        return False
