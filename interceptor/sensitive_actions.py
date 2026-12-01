"""Bounded, deterministic argument checks; not general PII detection.

Only category names leave this module. Values are never included in evidence.
Rules inspect JSON keys and values, including nested objects, before dispatch.
"""
import json
import re
import unicodedata

PATTERNS = {
    "email": re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}", re.I),
    "us_ssn": re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
}


def validate_sensitive_policy(value):
    if not isinstance(value, dict) or set(value) != {"mode", "categories"}:
        raise ValueError("sensitive_data requires mode and categories")
    if value["mode"] not in ("block", "approval"):
        raise ValueError("invalid sensitive_data mode")
    categories = value["categories"]
    if (not isinstance(categories, list) or not categories
            or any(not isinstance(c, str) or c not in PATTERNS for c in categories)
            or len(set(categories)) != len(categories)):
        raise ValueError("invalid sensitive_data categories")


def classify_arguments(arguments, policy):
    validate_sensitive_policy(policy)
    try:
        raw = json.dumps(arguments, ensure_ascii=False, allow_nan=False)
        if len(raw.encode("utf-8")) > 65536:
            raise ValueError("sensitive argument inspection limit exceeded")
        text = unicodedata.normalize("NFKC", raw)
    except (TypeError, RecursionError, UnicodeError) as exc:
        raise ValueError("sensitive argument inspection failed") from exc
    return sorted(category for category in policy["categories"]
                  if PATTERNS[category].search(text))
