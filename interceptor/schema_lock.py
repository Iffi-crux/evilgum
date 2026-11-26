"""
Schema-lock / rug-pull detection (AG-07).

V5 problems this fixes:
  * The shipped lockfile was all "dummy_hash", which the code explicitly skipped,
    so the feature was OFF by default. -> No dummy skip; enforcement is the default.
  * Missing lockfile dropped into silent "learning mode" (enforce nothing). ->
    Learning is opt-in (SCHEMA_LOCK_LEARN); otherwise an unpinned tool is flagged.
  * It hashed the whole tool object, so a benign description edit was a false
    "RUG PULL" while it also missed description POISONING. -> We hash the
    security-relevant surface (name + inputSchema + description) deliberately:
    a changed description IS an attack we want to catch; re-pinning is an explicit
    operator action, which is the point of a lock.

Returns a verdict per tool so the caller can block on drift and (optionally)
auto-pin first-seen tools in learning mode.
"""
from __future__ import annotations

import json
import hashlib
import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional

logger = logging.getLogger("gateway.schema_lock")


def compute_hash(tool: Dict[str, Any]) -> str:
    surface = {
        "name": tool.get("name"),
        "description": tool.get("description"),
        "inputSchema": tool.get("inputSchema", tool.get("input_schema")),
    }
    # Preserve existing approved pins when these optional modern fields are
    # absent. Once either field is advertised, it becomes part of the signed
    # security surface and any later addition/removal/change is drift.
    if "outputSchema" in tool or "output_schema" in tool:
        surface["outputSchema"] = tool.get("outputSchema", tool.get("output_schema"))
    if "annotations" in tool:
        surface["annotations"] = tool.get("annotations")
    canonical = json.dumps(surface, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class Verdict:
    ok: bool
    reason: str = ""
    newly_pinned: bool = False


class SchemaLock:
    def __init__(self, locks: Dict[str, str], enforce: bool = True, learn: bool = False):
        self.locks = dict(locks or {})
        self.enforce = enforce
        self.learn = learn
        self.verified: set[str] = set()
        self.quarantined: set[str] = set()
        self.durable_state = None
        self.input_validators = {}
        self.output_validators = {}

    def bind_state(self, state):
        self.durable_state = state
        self.quarantined.update(state.quarantined())

    def check_call(self, name: str) -> Verdict:
        if name in self.quarantined:
            return Verdict(False, f"tool '{name}' is quarantined; operator review and restart required")
        if self.enforce and (name not in self.locks or name not in self.verified):
            return Verdict(False, f"tool '{name}' requires an approved pin and a matching tools/list observation")
        return Verdict(True)

    def check_arguments(self, name: str, arguments: Any) -> Verdict:
        from interceptor.input_schema import accepts
        validator = self.input_validators.get(name)
        if validator is None:
            return Verdict(not self.enforce, "Reviewed input schema unavailable")
        if not accepts(validator, arguments):
            return Verdict(False, "Arguments do not satisfy the reviewed input schema")
        return Verdict(True)

    def declared_parameters(self, name: str) -> frozenset:
        """Top-level property names of the reviewed input schema (empty if unknown)."""
        validator = self.input_validators.get(name)
        properties = getattr(validator, "schema", {}).get("properties") if validator is not None else None
        return frozenset(properties) if isinstance(properties, dict) else frozenset()

    def parameter_schemas(self, name: str) -> Dict[str, Any]:
        """Top-level property schemas of the reviewed, observed input schema
        (empty if unknown). Flow exceptions are checked against these."""
        validator = self.input_validators.get(name)
        properties = getattr(validator, "schema", {}).get("properties") if validator is not None else None
        return dict(properties) if isinstance(properties, dict) else {}

    def check_output(self, name: str, result: Any) -> Verdict:
        from interceptor.input_schema import accepts
        validator = self.output_validators.get(name)
        if validator is None:
            return Verdict(True)
        if not isinstance(result, dict) or "structuredContent" not in result:
            return Verdict(False, "Structured output required by the reviewed output schema")
        if not accepts(validator, result["structuredContent"]):
            return Verdict(False, "Tool output does not satisfy the reviewed output schema")
        return Verdict(True)

    @classmethod
    def load(cls, path: str, enforce: bool = True, learn: bool = False) -> "SchemaLock":
        locks: Dict[str, str] = {}
        try:
            with open(path, "r") as f:
                data = json.load(f)
            locks = {k: v for k, v in (data.get("tools", {}) or {}).items() if v and v != "dummy_hash"}
        except FileNotFoundError:
            logger.warning("Lockfile %s not found.", path)
        return cls(locks, enforce=enforce, learn=learn)

    def check(self, tool: Dict[str, Any]) -> Verdict:
        name = tool.get("name")
        if not isinstance(name, str) or not name:
            return Verdict(False, "invalid tool name")
        if name in self.quarantined:
            return Verdict(False, f"tool '{name}' is quarantined; operator review and restart required")
        computed = compute_hash(tool)
        expected = self.locks.get(name)

        if expected is not None and computed != expected:
            self.quarantined.add(name)
            self.verified.discard(name)
            self.input_validators.pop(name, None)
            self.output_validators.pop(name, None)
            if self.durable_state is not None:
                self.durable_state.quarantine(name)
            return Verdict(ok=False, reason=f"schema drift on '{name}'")

        # Cache only successfully observed, supported schemas. Never weaken a
        # constraint for compatibility and never resolve external references.
        try:
            from interceptor.input_schema import compile_input_schema
            validator = compile_input_schema(tool.get('inputSchema', tool.get('input_schema', {})))
            output_schema = tool.get('outputSchema', tool.get('output_schema'))
            output_validator = compile_input_schema(output_schema) if output_schema is not None else None
        except Exception:
            self.input_validators.pop(name, None)
            self.output_validators.pop(name, None)
            self.verified.discard(name)
            return Verdict(False, "Unsupported or invalid input schema; tool unavailable")

        if expected is None:
            if self.learn:
                self.locks[name] = computed
                self.verified.add(name)
                self.input_validators[name] = validator
                if output_validator is not None:
                    self.output_validators[name] = output_validator
                return Verdict(ok=True, newly_pinned=True)
            if self.enforce:
                return Verdict(ok=False, reason=f"tool '{name}' is not pinned in the schema lock")
            return Verdict(ok=True)

        self.verified.add(name)
        self.input_validators[name] = validator
        if output_validator is not None:
            self.output_validators[name] = output_validator
        else:
            self.output_validators.pop(name, None)
        return Verdict(ok=True)

    def export(self) -> Dict[str, Dict[str, str]]:
        return {"tools": dict(self.locks)}
