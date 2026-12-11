"""Customer-approved, narrowly scoped exceptions to value-level IFC.

A rule ``{sink_tool, sink_argument, source_tool}`` means: values that came
from ``source_tool``'s output may appear in ``sink_tool``'s top-level argument
``sink_argument``. Nothing broader exists: no wildcards, no nested paths, no
whole-tool exemptions. Every other argument of the sink, every other source
and every value of unknown provenance is still checked exactly as before, and
a saturated session ignores all exceptions.

Which arguments may be excepted at all (the guard) is decided by
``exceptable``: a top-level string parameter whose pinned schema bounds it
(``maxLength`` <= 256, a ``pattern`` or an ``enum``), or one of the documented
built-in templates below. The portal enforces the guard when the customer
approves a rule; the gateway enforces it again on every call against the
pinned, observed schema, and additionally never excepts a value that is not
a string of at most ``MAX_EXCEPTED_VALUE_LEN`` characters (or, for a
template, one that does not match the template's value pattern).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Tuple

NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,128}")
RULE_KEYS = frozenset({"sink_tool", "sink_argument", "source_tool"})
MAX_RULES = 32
MAX_BOUNDED_LENGTH = 256
MAX_EXCEPTED_VALUE_LEN = 256


@dataclass(frozen=True, order=True)
class FlowException:
    sink_tool: str
    sink_argument: str
    source_tool: str

    def as_dict(self) -> dict:
        return {"sink_tool": self.sink_tool, "sink_argument": self.sink_argument,
                "source_tool": self.source_tool}


@dataclass(frozen=True)
class FlowTemplate:
    rule: FlowException
    value_pattern: str
    explanation: str

    def value_allowed(self, value: Any) -> bool:
        return isinstance(value, str) and re.fullmatch(self.value_pattern, value) is not None


_GIT_OBJECT_ID = r"[0-9a-f]{40}|[0-9a-f]{64}"   # SHA-1 or SHA-256 git object id

# Documented built-in templates. Content-bearing arguments (push_files.files,
# create_or_update_file.content, ...) are deliberately never templates.
BUILTIN_TEMPLATES: Tuple[FlowTemplate, ...] = (
    FlowTemplate(FlowException("create_or_update_file", "sha", "get_file_contents"), _GIT_OBJECT_ID,
                 "Allow create_or_update_file to send back the file sha it got from get_file_contents, "
                 "so files can be updated."),
    FlowTemplate(FlowException("delete_file", "sha", "get_file_contents"), _GIT_OBJECT_ID,
                 "Allow delete_file to send back the file sha it got from get_file_contents, "
                 "so files can be deleted."),
)


def template_for(rule: FlowException) -> Optional[FlowTemplate]:
    return next((t for t in BUILTIN_TEMPLATES if t.rule == rule), None)


def parse_rules(raw: Any) -> Tuple[FlowException, ...]:
    """Strictly parse a rule list; raise ValueError on anything malformed."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > MAX_RULES:
        raise ValueError("Flow exceptions must be a list of at most %d rules" % MAX_RULES)
    rules = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != RULE_KEYS:
            raise ValueError("Each flow exception needs exactly sink_tool, sink_argument and source_tool")
        if any(not isinstance(item[k], str) or not NAME_RE.fullmatch(item[k]) for k in RULE_KEYS):
            raise ValueError("Flow exception names must be plain tool and argument names")
        rules.append(FlowException(item["sink_tool"], item["sink_argument"], item["source_tool"]))
    if len(set(rules)) != len(rules):
        raise ValueError("Duplicate flow exception")
    return tuple(sorted(rules))


def _is_string_type(prop: dict) -> bool:
    kind = prop.get("type")
    return kind == "string"


def exceptable(rule: FlowException, input_schema: Any) -> Tuple[bool, str]:
    """Whether rule.sink_argument may be excepted given the sink's pinned input
    schema. Returns (ok, reason)."""
    if not isinstance(input_schema, dict) or not isinstance(input_schema.get("properties"), dict):
        return False, "sink tool has no reviewed top-level parameters"
    return exceptable_property(rule, input_schema["properties"].get(rule.sink_argument))


def exceptable_property(rule: FlowException, prop: Any) -> Tuple[bool, str]:
    if not isinstance(prop, dict):
        return False, "argument is not a declared top-level parameter"
    if not _is_string_type(prop):
        return False, "only string parameters can be excepted"
    if template_for(rule) is not None:
        return True, "built-in template"
    max_length = prop.get("maxLength")
    if type(max_length) is int and 0 <= max_length <= MAX_BOUNDED_LENGTH:
        return True, "bounded by maxLength"
    pattern = prop.get("pattern")
    if isinstance(pattern, str) and pattern:
        return True, "bounded by pattern"
    enum = prop.get("enum")
    if isinstance(enum, list) and enum and all(isinstance(v, str) for v in enum):
        return True, "bounded by enum"
    return False, "argument is an unbounded string; it could carry arbitrary content"


def value_exceptable(rule: FlowException, value: Any) -> bool:
    """Runtime bound on the excepted value itself, independent of the schema."""
    if not isinstance(value, str) or len(value) > MAX_EXCEPTED_VALUE_LEN:
        return False
    template = template_for(rule)
    return template is None or template.value_allowed(value)


def explain(rule: FlowException) -> str:
    template = template_for(rule)
    if template is not None:
        return template.explanation
    return ("Allow %s to send, in its %s argument, a value it got from %s."
            % (rule.sink_tool, rule.sink_argument, rule.source_tool))


def applicable_templates(tools: Iterable[str]) -> Tuple[FlowTemplate, ...]:
    tools = set(tools)
    return tuple(t for t in BUILTIN_TEMPLATES if t.rule.sink_tool in tools and t.rule.source_tool in tools)
