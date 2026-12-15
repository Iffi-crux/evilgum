"""Exact action/resource authorization layered after tool-name RBAC.

The engine is deliberately provider-neutral. Each tool has a strict binding that
extracts an action and named resource coordinates from its arguments. Grants are
tenant and agent scoped; explicit denies win. Full arguments are never retained,
and bound values reach audit data only as opaque references (EG-05, audit_schema).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Mapping
from interceptor.sensitive_actions import validate_sensitive_policy
from interceptor.erp_workflow import validate_transaction_policy, validate_transaction
from interceptor.ci_adapter import validate_ci_scope, validate_ci_arguments, FIELDS as CI_FIELDS
from interceptor.engagement_scope import validate_scope, enforce_scope, FIELDS as ENGAGEMENT_FIELDS
from interceptor.containment import Containment, ContainmentError


# Ingress WAF rule categories a tool may be exempted from (mesh.semantic_waf.RULE_CATEGORIES).
WAF_CATEGORIES = frozenset({"shell", "traversal", "sql", "xss", "ssrf", "template"})
MAX_WAF_EXEMPT_TOOLS = 256


class ActionPolicyError(ValueError):
    pass


# Every top-level field a policy document may carry. Anything else is refused at
# load time and by the admin route (EG-01): a misspelled section such as
# "containmnet" must never be dropped silently and leave a protection off.
POLICY_FIELDS = frozenset({"enabled", "version", "bindings", "rules", "waf_exemptions", "containment",
                           "acceptance_tests"})
# What the live admin route may write: acceptance tests belong to signed policies only.
EDITABLE_POLICY_FIELDS = POLICY_FIELDS - {"acceptance_tests"}
# Advertised by GET /admin/security/action-policy so a portal of another version
# can refuse an edit this gateway cannot store instead of failing it (mixed versions).
POLICY_CAPABILITIES = ("containment", "waf_exemptions", "if_match", "strict_fields", "receipt_required")

# EG-17: receipt-required mode for high-impact tools. A binding with
# "require_receipt": true is dispatched only when provider receipt keys are
# pinned; without a verified receipt the intent stays ACCEPTED (never COMPLETED)
# until the deadline, after which the scheduled reconciliation marks it UNKNOWN
# and raises an alert. Bindings without the key behave as before (no migration).
DEFAULT_RECEIPT_DEADLINE = 900
RECEIPT_DEADLINE_RANGE = (60, 7 * 86400)


def receipt_requirement(binding: Mapping[str, Any]) -> int | None:
    """The receipt deadline in seconds for a receipt-required binding, else None. Pure."""
    if binding.get("require_receipt") is not True:
        return None
    return binding.get("receipt_deadline_seconds", DEFAULT_RECEIPT_DEADLINE)


def validate_document(document: Any, *, editable: bool = False) -> "ActionPolicyEngine":
    """The one strict validator for policy documents (file load, signed load, admin edits).

    Returns the engine built from the document; raises ActionPolicyError with a
    message naming the first problem. ``editable`` additionally refuses fields the
    live admin route must not write."""
    if not isinstance(document, Mapping):
        raise ActionPolicyError("action policy root must be an object")
    if editable:
        unknown = sorted(str(key) for key in document if key not in EDITABLE_POLICY_FIELDS)
        if unknown:
            raise ActionPolicyError("unknown field(s) %s; allowed fields: %s"
                                    % (", ".join(unknown), ", ".join(sorted(EDITABLE_POLICY_FIELDS))))
    return ActionPolicyEngine(document)


def referenced_tools(engine: "ActionPolicyEngine") -> set:
    """Every exact tool name a policy's bindings, WAF exemptions and containment refer to. Pure."""
    names = set(engine.bindings) | set(engine.waf_exemptions)
    section = engine.containment.document()
    names |= set(section.get("trusted_output_tools", ()))
    names |= set(section.get("destinations", {}))
    names |= set(section.get("private_sources", ()))
    return names


# Every key a tool binding may carry. Anything else is rejected at load time:
# a misspelled guard (for example "require_workflow_aproval") must never be
# silently ignored and leave a tool unprotected.
ALLOWED_BINDING_KEYS = frozenset({
    "action_path", "static_action", "resources",
    "require_approval", "require_delegation", "require_workflow_approval",
    "sensitive_data", "transaction_policy",
    "ci_scope", "ci_delegation_max_ttl", "engagement_scope",
    "require_receipt", "receipt_deadline_seconds",
})


@dataclass(frozen=True)
class ActionDecision:
    allowed: bool
    reason: str
    action: str = ""
    resources: tuple[tuple[str, str], ...] = ()
    policy_version: str = "disabled"

    def audit_detail(self, reference=None, known_actions: frozenset = frozenset()) -> str:
        """Reporting view of this decision (EG-05): field names, a typed reason and
        policy vocabulary only. Bound values never appear; with ``reference`` (a
        keyed, tenant-scoped value -> opaque reference function, see
        interceptor.audit_schema.decision_detail) they appear as references. The
        values themselves stay on this object for enforcement, in memory."""
        from interceptor.audit_schema import render_decision
        return render_decision(self, reference, known_actions)


def _path(value: Mapping[str, Any], dotted: str) -> Any:
    # "=literal" names a fixed coordinate instead of an argument field, so a tool
    # whose arguments carry no meaningful resource can still be bound exactly.
    if dotted.startswith("="):
        return dotted[1:]
    current: Any = value
    for segment in dotted.split("."):
        if not segment or not isinstance(current, Mapping) or segment not in current:
            raise ActionPolicyError(f"missing policy field '{dotted}'")
        current = current[segment]
    if isinstance(current, (Mapping, list, tuple, set)) or current is None:
        raise ActionPolicyError(f"policy field '{dotted}' must be a scalar")
    rendered = str(current)
    if not rendered or len(rendered) > 512:
        raise ActionPolicyError(f"policy field '{dotted}' is empty or too long")
    return rendered


IDENTITY_PLACEHOLDER = re.compile(r"\{(user|claim:[A-Za-z0-9_:.\-/]{1,64})\}")


def _glob_literal(value: str) -> str:
    return "".join("[" + ch + "]" if ch in "*?[" else ch for ch in value)


def bind_identity(pattern: str, identity: Mapping[str, str] | None) -> str | None:
    """The pattern with {user} / {claim:<name>} replaced by the caller's values, matched literally.

    None when the pattern names a value the caller does not carry (never a wildcard).
    """
    if "{" not in pattern:
        return pattern
    missing = []

    def value(match):
        found = (identity or {}).get(match.group(1))
        if not isinstance(found, str) or not found:
            missing.append(match.group(1))
            return ""
        return _glob_literal(found)
    bound = IDENTITY_PLACEHOLDER.sub(value, pattern)
    return None if missing else bound


class ActionPolicyEngine:
    def __init__(self, document: Mapping[str, Any] | None = None):
        document = document or {"enabled": False, "version": "disabled"}
        if not isinstance(document, Mapping):
            raise ActionPolicyError("action policy root must be an object")
        unknown = sorted(str(key) for key in document if key not in POLICY_FIELDS)
        if unknown:
            raise ActionPolicyError("unknown field(s) %s; allowed fields: %s"
                                    % (", ".join(unknown), ", ".join(sorted(POLICY_FIELDS))))
        if type(document.get("enabled", False)) is not bool:
            raise ActionPolicyError("enabled must be a boolean")
        self.enabled = document.get("enabled", False)
        self.version = str(document.get("version", "unversioned"))
        self.bindings = document.get("bindings", {}) or {}
        self.rules = document.get("rules", []) or []
        self.waf_exemptions = document.get("waf_exemptions", {}) or {}
        try:
            # Model-free containment (interceptor/containment.py); independent of "enabled".
            self.containment = Containment(document.get("containment") or {})
        except ContainmentError as error:
            raise ActionPolicyError(str(error)) from None
        self._validate()

    @classmethod
    def load(cls, path: str | Path) -> "ActionPolicyEngine":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, Mapping):
            raise ActionPolicyError("action policy root must be an object")
        return cls(data)

    @classmethod
    def disabled(cls) -> "ActionPolicyEngine":
        return cls()

    def _validate(self) -> None:
        if len(self.version) > 128 or not self.version:
            raise ActionPolicyError("policy version must be 1..128 characters")
        if not isinstance(self.bindings, Mapping) or not isinstance(self.rules, list):
            raise ActionPolicyError("bindings must be an object and rules must be an array")
        for tool, binding in self.bindings.items():
            if not isinstance(tool, str) or not tool or not isinstance(binding, Mapping):
                raise ActionPolicyError("invalid tool binding")
            unknown = sorted(str(key) for key in binding if key not in ALLOWED_BINDING_KEYS)
            if unknown:
                raise ActionPolicyError(
                    f"binding '{tool}' has unknown key(s) {', '.join(unknown)}; "
                    f"allowed keys: {', '.join(sorted(ALLOWED_BINDING_KEYS))}")
            if "sensitive_data" in binding:
                try:
                    validate_sensitive_policy(binding["sensitive_data"])
                except ValueError as exc:
                    raise ActionPolicyError(str(exc)) from exc
            if "transaction_policy" in binding:
                try:
                    validate_transaction_policy(binding["transaction_policy"])
                except ValueError as exc:
                    raise ActionPolicyError(str(exc)) from exc
            if "ci_scope" in binding:
                try:
                    validate_ci_scope(binding['ci_scope'])
                    if (binding.get('static_action')!=binding['ci_scope']['action']
                            or binding.get('resources')!={key:key for key in CI_FIELDS}):
                        raise ValueError('CI scope requires exact action and all target coordinates')
                except ValueError as exc:
                    raise ActionPolicyError(str(exc)) from exc
            if 'ci_delegation_max_ttl' in binding:
                ttl=binding['ci_delegation_max_ttl']
                if ('ci_scope' not in binding or binding.get('require_delegation') is not True
                        or type(ttl) is not int or not 1<=ttl<=300):
                    raise ActionPolicyError('CI delegation requires scope, delegation and TTL 1..300')
            if 'engagement_scope' in binding:
                try:
                    validate_scope(binding['engagement_scope'])
                    if binding.get('resources')!={key:key for key in ENGAGEMENT_FIELDS}:
                        raise ValueError('Engagement resources must bind every target coordinate')
                except ValueError as exc:raise ActionPolicyError(str(exc)) from exc
            for flag in ("require_approval", "require_delegation", "require_workflow_approval", "require_receipt"):
                if type(binding.get(flag, False)) is not bool:
                    raise ActionPolicyError(f"{flag} must be a boolean")
            if "receipt_deadline_seconds" in binding:
                deadline = binding["receipt_deadline_seconds"]
                low, high = RECEIPT_DEADLINE_RANGE
                if binding.get("require_receipt") is not True or type(deadline) is not int or not low <= deadline <= high:
                    raise ActionPolicyError(f"binding '{tool}': receipt_deadline_seconds needs require_receipt "
                                            f"and an integer {low}..{high}")
            has_action = isinstance(binding.get("action_path"), str) or isinstance(binding.get("static_action"), str)
            resources = binding.get("resources")
            if not has_action or not isinstance(resources, Mapping) or not resources:
                raise ActionPolicyError(f"binding '{tool}' requires an action and named resources")
            if not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in resources.items()):
                raise ActionPolicyError(f"binding '{tool}' has invalid resource paths")
            if any(v.startswith("=") and not 2 <= len(v) <= 129 for v in resources.values()):
                raise ActionPolicyError(f"binding '{tool}' has an empty or too long literal resource")
        if not isinstance(self.waf_exemptions, Mapping) or len(self.waf_exemptions) > MAX_WAF_EXEMPT_TOOLS:
            raise ActionPolicyError("waf_exemptions must be an object of at most 256 tools")
        for tool, categories in self.waf_exemptions.items():
            # Exact tool names only: no wildcard can switch a category off for every tool.
            if not isinstance(tool, str) or not tool or len(tool) > 256 or "*" in tool:
                raise ActionPolicyError("waf_exemptions keys must be exact tool names")
            if (not isinstance(categories, list) or not categories or len(set(categories)) != len(categories)
                    or not all(isinstance(c, str) and c in WAF_CATEGORIES for c in categories)):
                raise ActionPolicyError(f"waf_exemptions for '{tool}' must list categories from: "
                                        + ", ".join(sorted(WAF_CATEGORIES)))
        for rule in self.rules:
            if not isinstance(rule, Mapping) or rule.get("effect") not in {"allow", "deny"}:
                raise ActionPolicyError("each rule requires effect allow or deny")
            for key in ("tenant", "agent", "tool"):
                if not isinstance(rule.get(key), str) or not rule[key]:
                    raise ActionPolicyError(f"rule requires non-empty {key}")
            if not isinstance(rule.get("actions"), list) or not rule["actions"]:
                raise ActionPolicyError("rule requires actions")
            if not all(isinstance(pattern, str) and pattern for pattern in rule["actions"]):
                raise ActionPolicyError("action patterns must be non-empty strings")
            selectors = rule.get("resources")
            if not isinstance(selectors, list) or not selectors or not all(isinstance(x, Mapping) for x in selectors):
                raise ActionPolicyError("rule requires resource selector objects")
            if not all(selector and all(isinstance(name, str) and name and isinstance(pattern, str) and pattern
                                        for name, pattern in selector.items()) for selector in selectors):
                raise ActionPolicyError("resource selectors require non-empty string names and patterns")

    def document(self) -> dict[str, Any]:
        """The current policy as a plain document (what replace() accepts)."""
        document = {"enabled": self.enabled, "version": self.version, "bindings": self.bindings, "rules": self.rules}
        if self.waf_exemptions:
            document["waf_exemptions"] = self.waf_exemptions
        if self.containment.document():
            document["containment"] = self.containment.document()
        return json.loads(json.dumps(document))

    def waf_skip(self, tool: str) -> frozenset:
        """Ingress WAF categories this policy exempts for exactly this tool."""
        exemptions = self.waf_exemptions
        return frozenset(exemptions.get(tool, ())) if isinstance(tool, str) and exemptions else frozenset()

    def replace(self, document: Mapping[str, Any]) -> None:
        """Swap in a validated policy, in place.

        The proxy, runtime security and workflow gate share this object, so they
        all see the new policy at once. Validation happens on a fresh engine
        first; an invalid document raises and leaves the current policy intact.
        """
        fresh = ActionPolicyEngine(json.loads(json.dumps(document)))
        # One dict update: readers see the old or the new policy, never a mix.
        self.__dict__.update({"enabled": fresh.enabled, "version": fresh.version,
                              "bindings": fresh.bindings, "rules": fresh.rules,
                              "waf_exemptions": fresh.waf_exemptions, "containment": fresh.containment})

    def coordinates(self, tool: str, arguments: Any) -> tuple[str, dict[str, str]]:
        """The action and named resources a bound tool call addresses.

        Identical to what authorize() extracts, without evaluating any grant.
        Raises ActionPolicyError when the tool is unbound or a field is missing.
        """
        binding = self.bindings.get(tool)
        if not self.enabled or not isinstance(binding, Mapping) or not isinstance(arguments, Mapping):
            raise ActionPolicyError("tool has no action-policy binding")
        action = str(binding["static_action"]) if "static_action" in binding else _path(arguments, binding["action_path"])
        return action, dict(sorted((name, _path(arguments, path)) for name, path in binding["resources"].items()))

    def may_allow(self, tenant: str, agent: str, tool: str) -> bool:
        """EG-10: could any call of this tool be allowed for this caller?

        True when the policy is disabled, or the tool is bound and some allow rule
        names this tenant, agent and tool (its actions and resources depend on the
        arguments, so they are not judged here). Discovery uses it: a tool no rule
        could ever grant is not listed, matching what a call would get."""
        if not self.enabled:
            return True
        if not isinstance(self.bindings.get(tool), Mapping):
            return False
        return any(r["effect"] == "allow" and fnmatchcase(tenant, r["tenant"]) and fnmatchcase(agent, r["agent"])
                   and fnmatchcase(tool, r["tool"]) for r in self.rules)

    def authorize(self, tenant: str, agent: str, tool: str, arguments: Any,
                  identity: Mapping[str, str] | None = None) -> ActionDecision:
        """identity: the caller's signed identity values ({user}, {claim:<name>} in patterns)."""
        if not self.enabled:
            return ActionDecision(True, "action policy disabled", policy_version=self.version)
        if not isinstance(arguments, Mapping):
            return ActionDecision(False, "tool arguments must be an object", policy_version=self.version)
        binding = self.bindings.get(tool)
        if not isinstance(binding, Mapping):
            return ActionDecision(False, "tool has no action-policy binding", policy_version=self.version)
        try:
            action = str(binding["static_action"]) if "static_action" in binding else _path(arguments, binding["action_path"])
            resources = tuple(sorted((name, _path(arguments, path)) for name, path in binding["resources"].items()))
        except (ActionPolicyError, KeyError, TypeError) as exc:
            return ActionDecision(False, str(exc), policy_version=self.version)

        applicable = [r for r in self.rules if fnmatchcase(tenant, r["tenant"])
                      and fnmatchcase(agent, r["agent"]) and fnmatchcase(tool, r["tool"])
                      and any(fnmatchcase(action, pattern) for pattern in r["actions"])]
        denied = any(r["effect"] == "deny" and self._resource_match(resources, r["resources"], identity, True)
                     for r in applicable)
        allowed = any(r["effect"] == "allow" and self._resource_match(resources, r["resources"], identity, False)
                      for r in applicable)
        if denied:
            return ActionDecision(False, "explicit deny rule matched", action, resources, self.version)
        if allowed:
            if 'engagement_scope' in binding:
                try:enforce_scope(arguments,binding['engagement_scope'],tenant)
                except ValueError:return ActionDecision(False,'engagement scope denied',action,resources,self.version)
            if "ci_scope" in binding:
                try:
                    validate_ci_arguments(arguments,binding['ci_scope'])
                except ValueError:
                    return ActionDecision(False, "CI target denied", action, resources, self.version)
            if "transaction_policy" in binding:
                try:
                    validate_transaction(arguments, binding["transaction_policy"])
                except ValueError:
                    return ActionDecision(False, "transaction workflow denied", action, resources, self.version)
            return ActionDecision(True, "allow rule matched", action, resources, self.version)
        return ActionDecision(False, "no exact action/resource grant matched", action, resources, self.version)

    @staticmethod
    def _resource_match(resources: tuple[tuple[str, str], ...], selectors: list[Mapping[str, Any]],
                        identity: Mapping[str, str] | None = None, missing: bool = False) -> bool:
        """missing: the result when a pattern names identity the caller does not carry
        (False for allow rules, True for deny rules: both fail closed)."""
        actual = dict(resources)
        for selector in selectors:
            if set(selector) != set(actual):
                continue
            matched = True
            for name, pattern in selector.items():
                bound = bind_identity(pattern, identity) if isinstance(pattern, str) else None
                if bound is None:
                    if isinstance(pattern, str) and missing:
                        continue
                    matched = False
                    break
                if not fnmatchcase(actual[name], bound):
                    matched = False
                    break
            if matched:
                return True
        return False

