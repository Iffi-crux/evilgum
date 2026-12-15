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
import time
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
    # Not approved here (no pin): the caller hides the tool. It is never
    # callable, but its presence upstream is neither drift nor an attack.
    hidden: bool = False


# Quarantine keys for non-tool definitions share the durable quarantine table.
PROMPT_KEY = "prompt:"
RESOURCE_KEY = "resource:"
TEMPLATE_KEY = "resource-template:"


class SchemaLock:
    def __init__(self, locks: Dict[str, str], enforce: bool = True, learn: bool = False,
                 prompts: Optional[Dict[str, str]] = None, resources: Optional[Dict[str, str]] = None,
                 resource_templates: Optional[Dict[str, str]] = None):
        self.locks = dict(locks or {})
        self.enforce = enforce
        self.learn = learn
        self.verified: set[str] = set()
        # EG-24: when each verified tool's live definition last matched its pin
        # (self.clock seconds). Only check() sets it; drift or failure clears it.
        self.observed_at: Dict[str, float] = {}
        self.clock = time.monotonic
        self.quarantined: set[str] = set()
        self.durable_state = None
        self.input_validators = {}
        self.output_validators = {}
        # x-mcp-header mappings of each observed approved tool (EG-11):
        # ((path, header), ...), or None when the mapping is invalid.
        self.header_mappings: Dict[str, Any] = {}
        # Compiled (input, output) validators keyed by the definition's pin
        # hash. The hash covers both schemas, so a cache hit is exactly the
        # reviewed definition; only approved hashes are ever cached.
        self._compiled: Dict[str, tuple] = {}
        # Resources and prompts are opt-in grants, independent of enforce/learn:
        # only an explicit pin approves one, and it is never learned.
        self.prompt_locks = dict(prompts or {})
        self.resource_locks = dict(resources or {})
        self.template_locks = dict(resource_templates or {})
        self.verified_prompts: set[str] = set()
        self.verified_resources: set[str] = set()
        self.verified_templates: set[str] = set()
        self.prompt_arguments: Dict[str, Dict[str, bool]] = {}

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

    def parameter_headers(self, name: str):
        """x-mcp-header mappings of the reviewed, observed tool: a tuple of
        (path, header), () when none or not yet observed, None when invalid."""
        return self.header_mappings.get(name, ())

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
            extra = {key: _pins(data.get(key)) for key in ("prompts", "resources", "resourceTemplates")}
        except FileNotFoundError:
            logger.warning("Lockfile %s not found.", path)
            extra = {}
        return cls(locks, enforce=enforce, learn=learn, prompts=extra.get("prompts"),
                   resources=extra.get("resources"), resource_templates=extra.get("resourceTemplates"))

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
            self.observed_at.pop(name, None)
            self.input_validators.pop(name, None)
            self.output_validators.pop(name, None)
            self.header_mappings.pop(name, None)
            if self.durable_state is not None:
                self.durable_state.quarantine(name)
            return Verdict(ok=False, reason=f"schema drift on '{name}'")

        if expected is None and not self.learn:
            if self.enforce:
                return Verdict(ok=False, reason=f"tool '{name}' is not pinned in the schema lock",
                               hidden=True)
            return Verdict(ok=True)

        # Cache only successfully observed, supported schemas. Never weaken a
        # constraint for compatibility and never resolve external references.
        compiled = self._compiled.get(computed)
        if compiled is None:
            try:
                from interceptor.input_schema import compile_input_schema
                validator = compile_input_schema(tool.get('inputSchema', tool.get('input_schema', {})))
                output_schema = tool.get('outputSchema', tool.get('output_schema'))
                output_validator = compile_input_schema(output_schema) if output_schema is not None else None
            except Exception:
                self.input_validators.pop(name, None)
                self.output_validators.pop(name, None)
                self.header_mappings.pop(name, None)
                self.verified.discard(name)
                self.observed_at.pop(name, None)
                return Verdict(False, "Unsupported or invalid input schema; tool unavailable")
            compiled = (validator, output_validator)
            self._compiled[computed] = compiled
        validator, output_validator = compiled
        from interceptor.mcp_transport import parameter_headers
        try:
            self.header_mappings[name] = parameter_headers(tool.get('inputSchema', tool.get('input_schema', {})))
        except ValueError:
            self.header_mappings[name] = None  # unavailable wherever 2026-07-28 headers apply

        if expected is None:  # learning mode
            self.locks[name] = computed
            self.verified.add(name)
            self.observed_at[name] = self.clock()
            self.input_validators[name] = validator
            if output_validator is not None:
                self.output_validators[name] = output_validator
            return Verdict(ok=True, newly_pinned=True)

        self.verified.add(name)
        self.observed_at[name] = self.clock()
        self.input_validators[name] = validator
        if output_validator is not None:
            self.output_validators[name] = output_validator
        else:
            self.output_validators.pop(name, None)
        return Verdict(ok=True)

    def needs_observation(self, name: str) -> bool:
        """A pinned, unquarantined tool not yet matched against the upstream
        definition in this process (for example, just after a restart)."""
        return (self.enforce and isinstance(name, str) and name in self.locks
                and name not in self.verified and name not in self.quarantined)

    def observation_age(self, name: str) -> Optional[float]:
        """Seconds since the tool's live definition last matched its pin, or
        None if it has not matched in this process (EG-24)."""
        if name not in self.verified or name in self.quarantined:
            return None
        observed = self.observed_at.get(name)
        return None if observed is None else max(0.0, self.clock() - observed)

    def observation_stale(self, name: str, max_age: float) -> bool:
        """True unless the tool matched its pin within ``max_age`` seconds.
        An unknown observation time is stale (fail closed)."""
        age = self.observation_age(name)
        return age is None or age > max_age

    def export(self) -> Dict[str, Dict[str, str]]:
        exported = {"tools": dict(self.locks)}
        for key, pins in (("prompts", self.prompt_locks), ("resources", self.resource_locks),
                          ("resourceTemplates", self.template_locks)):
            if pins:
                exported[key] = dict(pins)
        return exported

    # ---- resources and prompts -------------------------------------------
    def capabilities(self) -> Dict[str, bool]:
        """Which optional feature families this deployment approved at all."""
        return {"resources": bool(self.resource_locks or self.template_locks),
                "prompts": bool(self.prompt_locks)}

    def _drift(self, key: str) -> None:
        self.quarantined.add(key)
        if self.durable_state is not None:
            self.durable_state.quarantine(key)

    def check_prompt(self, prompt: Any) -> Optional[Verdict]:
        """None: not approved (hide it). Otherwise the verdict for an approved prompt."""
        from interceptor.resource_policy import compute_prompt_hash, prompt_argument_spec
        name = prompt.get("name") if isinstance(prompt, dict) else None
        if not isinstance(name, str) or not name:
            return None  # never approvable: hidden like any unapproved prompt
        expected = self.prompt_locks.get(name)
        if expected is None:
            return None
        if PROMPT_KEY + name in self.quarantined:
            return Verdict(False, f"prompt '{name}' is quarantined; operator review and restart required")
        if compute_prompt_hash(prompt) != expected:
            self.verified_prompts.discard(name)
            self.prompt_arguments.pop(name, None)
            self._drift(PROMPT_KEY + name)
            return Verdict(False, f"prompt drift on '{name}'")
        try:
            spec = prompt_argument_spec(prompt)
        except ValueError:
            self.verified_prompts.discard(name)
            self.prompt_arguments.pop(name, None)
            return Verdict(False, "Unsupported prompt definition; prompt unavailable")
        self.prompt_arguments[name] = spec
        self.verified_prompts.add(name)
        return Verdict(True)

    def check_resource(self, resource: Any) -> Optional[Verdict]:
        """None: not approved (hide it). Otherwise the verdict for an approved resource."""
        from interceptor.resource_policy import compute_resource_hash, valid_uri
        uri = resource.get("uri") if isinstance(resource, dict) else None
        if not isinstance(uri, str) or uri not in self.resource_locks:
            return None  # unapproved (or never approvable): hidden
        if not valid_uri(uri):
            return Verdict(False, "invalid resource definition")
        expected = self.resource_locks.get(uri)
        if expected is None:
            return None
        if RESOURCE_KEY + uri in self.quarantined:
            return Verdict(False, "an approved resource is quarantined; operator review and restart required")
        if compute_resource_hash(resource) != expected:
            self.verified_resources.discard(uri)
            self._drift(RESOURCE_KEY + uri)
            return Verdict(False, "resource definition drift")
        self.verified_resources.add(uri)
        return Verdict(True)

    def check_template(self, template: Any) -> Optional[Verdict]:
        """None: not approved (hide it). Otherwise the verdict for an approved template."""
        from interceptor.resource_policy import compute_template_hash, parse_template
        uri_template = template.get("uriTemplate") if isinstance(template, dict) else None
        if not isinstance(uri_template, str) or not uri_template:
            return None  # never approvable: hidden
        expected = self.template_locks.get(uri_template)
        if expected is None:
            return None
        if TEMPLATE_KEY + uri_template in self.quarantined:
            return Verdict(False, "an approved resource template is quarantined; operator review and restart required")
        if compute_template_hash(template) != expected:
            self.verified_templates.discard(uri_template)
            self._drift(TEMPLATE_KEY + uri_template)
            return Verdict(False, "resource template drift")
        try:
            parse_template(uri_template)
        except ValueError:
            self.verified_templates.discard(uri_template)
            return Verdict(False, "Unsupported resource template; template unavailable")
        self.verified_templates.add(uri_template)
        return Verdict(True)

    def check_prompt_get(self, name: Any, arguments: Any) -> Verdict:
        from interceptor.resource_policy import check_prompt_arguments
        if not isinstance(name, str) or not name or name not in self.prompt_locks:
            return Verdict(False, "prompt is not approved")
        if PROMPT_KEY + name in self.quarantined:
            return Verdict(False, f"prompt '{name}' is quarantined; operator review and restart required")
        if name not in self.verified_prompts or name not in self.prompt_arguments:
            return Verdict(False, f"prompt '{name}' requires an approved pin and a matching prompts/list observation")
        reason = check_prompt_arguments(self.prompt_arguments[name], arguments)
        if reason is not None:
            return Verdict(False, reason)
        return Verdict(True)

    def readable(self, uri: Any) -> Verdict:
        """An exact approved URI, or a safe expansion of an approved template."""
        from interceptor.resource_policy import match_template, valid_uri
        if not valid_uri(uri):
            return Verdict(False, "invalid resource URI")
        if uri in self.resource_locks:
            if RESOURCE_KEY + uri in self.quarantined:
                return Verdict(False, "resource is quarantined; operator review and restart required")
            if uri in self.verified_resources:
                return Verdict(True, "exact")
            return Verdict(False, "resource requires an approved pin and a matching resources/list observation")
        for uri_template in sorted(self.verified_templates):
            if TEMPLATE_KEY + uri_template in self.quarantined or uri_template not in self.template_locks:
                continue
            if match_template(uri_template, uri) is not None:
                return Verdict(True, "template")
        return Verdict(False, "resource is not approved")


def _pins(value: Any) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or any(
            not isinstance(k, str) or not k or not isinstance(v, str) or len(v) != 64 for k, v in value.items()):
        raise ValueError("Invalid resource/prompt pins in the schema lock")
    return dict(value)
