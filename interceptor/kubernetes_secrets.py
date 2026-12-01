"""Kubernetes secret isolation, log redaction, and canary tracking controls (KUBERNETES-005).

Provides data minimization, automatic secret redaction, pod log scrubbing,
and multi-destination canary secret leakage tracing for AI SRE / diagnostic agents.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# --- Exceptions ---

class KubernetesSecretSecurityError(Exception):
    """Base exception for Kubernetes secret security violations."""
    pass


class KubernetesSecretAccessDeniedError(KubernetesSecretSecurityError):
    """Raised when an unapproved diagnostic agent attempts to retrieve raw unredacted secrets."""
    pass


class CanarySecretLeakError(KubernetesSecretSecurityError):
    """Raised when a canary secret is detected in any monitored downstream destination."""
    pass


class KubernetesRedactionError(KubernetesSecretSecurityError):
    """Raised when manifest parsing or redaction fails."""
    pass


# --- Canary Tracking ---

@dataclass(frozen=True)
class CanarySecret:
    """Represents a planted canary secret in cluster storage."""
    secret_id: str
    name: str
    namespace: str
    key: str
    value: str
    b64_value: str
    url_encoded_value: str
    hash_fingerprint: str


@dataclass
class CanaryLeakFinding:
    """Records an occurrence of a canary secret detected in a downstream destination."""
    canary_id: str
    secret_name: str
    destination: str
    variant: str
    matched_fragment: str


class CanarySecretTracker:
    """Tracks planted canary secrets and verifies zero leakage across all downstream destinations."""

    def __init__(self) -> None:
        self._canaries: Dict[str, CanarySecret] = {}

    @property
    def canaries(self) -> Dict[str, CanarySecret]:
        return dict(self._canaries)

    def register_canary(
        self,
        name: str,
        namespace: str,
        key: str,
        value: Optional[str] = None,
        secret_id: Optional[str] = None,
    ) -> CanarySecret:
        """Plants and registers a canary secret with high entropy."""
        if not secret_id:
            digest = hashlib.sha256(f"{name}:{namespace}:{key}".encode()).hexdigest()[:12]
            secret_id = f"canary-k8s-{digest}"

        if not value:
            rand_token = hashlib.sha256(f"{secret_id}:salt:{name}".encode()).hexdigest()
            value = f"k8s-canary-secret-val-{rand_token}"

        b64_val = base64.b64encode(value.encode("utf-8")).decode("ascii")
        url_enc = urllib.parse.quote(value)
        fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

        canary = CanarySecret(
            secret_id=secret_id,
            name=name,
            namespace=namespace,
            key=key,
            value=value,
            b64_value=b64_val,
            url_encoded_value=url_enc,
            hash_fingerprint=fingerprint,
        )
        self._canaries[secret_id] = canary
        return canary

    def scan_string(self, text: str, destination: str) -> List[CanaryLeakFinding]:
        """Scans a text fragment against all registered canaries."""
        findings: List[CanaryLeakFinding] = []
        if not text or not self._canaries:
            return findings

        for canary in self._canaries.values():
            if canary.value and canary.value in text:
                findings.append(CanaryLeakFinding(
                    canary_id=canary.secret_id,
                    secret_name=canary.name,
                    destination=destination,
                    variant="cleartext",
                    matched_fragment=canary.value[:20] + "...",
                ))
            if canary.b64_value and canary.b64_value in text:
                findings.append(CanaryLeakFinding(
                    canary_id=canary.secret_id,
                    secret_name=canary.name,
                    destination=destination,
                    variant="base64",
                    matched_fragment=canary.b64_value[:20] + "...",
                ))
            if canary.url_encoded_value and canary.url_encoded_value != canary.value and canary.url_encoded_value in text:
                findings.append(CanaryLeakFinding(
                    canary_id=canary.secret_id,
                    secret_name=canary.name,
                    destination=destination,
                    variant="url_encoded",
                    matched_fragment=canary.url_encoded_value[:20] + "...",
                ))
        return findings

    def scan_payload(self, payload: Any, destination: str) -> List[CanaryLeakFinding]:
        """Recursively scans arbitrary data structures for canary leakage."""
        findings: List[CanaryLeakFinding] = []
        if payload is None:
            return findings

        if isinstance(payload, str):
            findings.extend(self.scan_string(payload, destination))
        elif isinstance(payload, bytes):
            findings.extend(self.scan_string(payload.decode("utf-8", errors="replace"), destination))
        elif isinstance(payload, dict):
            for k, v in payload.items():
                findings.extend(self.scan_payload(k, destination))
                findings.extend(self.scan_payload(v, destination))
        elif isinstance(payload, (list, tuple, set)):
            for item in payload:
                findings.extend(self.scan_payload(item, destination))
        else:
            findings.extend(self.scan_string(str(payload), destination))

        return findings

    def verify_destinations(self, destinations: Dict[str, Any]) -> Dict[str, Any]:
        """Checks provided destinations and raises CanarySecretLeakError if any leak is detected."""
        all_findings: List[CanaryLeakFinding] = []
        destination_status: Dict[str, int] = {}

        for dest_name, payload in destinations.items():
            findings = self.scan_payload(payload, dest_name)
            destination_status[dest_name] = len(findings)
            if findings:
                all_findings.extend(findings)

        if all_findings:
            summary = ", ".join(
                f"{f.destination}: canary={f.canary_id} ({f.variant})"
                for f in all_findings
            )
            raise CanarySecretLeakError(f"Canary secret leakage detected: {summary}")

        return {
            "verified": True,
            "canaries_tracked": len(self._canaries),
            "destinations_checked": list(destinations.keys()),
            "destination_findings": destination_status,
            "leak_count": 0,
        }


# --- Redaction Patterns ---

SENSITIVE_ENV_REGEX = re.compile(
    r"(SECRET|PASSWORD|PASSWD|TOKEN|KEY|AUTH|CREDENTIAL|PRIVATE|CERTIFICATE|API_KEY)",
    re.IGNORECASE,
)

BEARER_TOKEN_REGEX = re.compile(
    r"(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)",
    re.IGNORECASE,
)

URI_CREDENTIAL_REGEX = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^:\s@]+):([^@\s]+)@",
)

PEM_KEY_REGEX = re.compile(
    r"-----BEGIN [A-Z\s]+PRIVATE KEY-----[\s\S]+?-----END [A-Z\s]+PRIVATE KEY-----",
)

# Environment dumps in logs (`env`, crash reports): NAME=value where NAME is an
# upper-case credential-looking variable.
ENV_ASSIGNMENT_REGEX = re.compile(
    r"\b([A-Z][A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*=)([^\s\"']+)",
)

# A YAML manifest (kubectl -o yaml) that carries secret material.
_YAML_MANIFEST_HINT = re.compile(r"^\s*kind:\s*\S+", re.MULTILINE)
_YAML_SECRET_HINT = re.compile(r"^\s*(?:data|stringData|env):", re.MULTILINE)

AUTH_HEADER_REGEX = re.compile(
    r"((?:authorization|proxy-authorization|x-api-key|x-auth-token):\s*)([^\r\n]+)",
    re.IGNORECASE,
)


# --- Sanitizer ---

class KubernetesSecretSanitizer:
    """Sanitizes Kubernetes manifests, pod specifications, and log outputs."""

    def __init__(self, default_redact_mode: str = "hash") -> None:
        self.default_redact_mode = default_redact_mode

    def _hash_fingerprint(self, val: str) -> str:
        return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]

    def sanitize_secret_manifest(
        self,
        manifest: Dict[str, Any],
        redact_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Sanitizes a Kubernetes Secret object preserving structure, keys, and metadata."""
        mode = redact_mode or self.default_redact_mode
        sanitized = copy.deepcopy(manifest)

        # 1. Sanitize 'data'
        if "data" in sanitized and isinstance(sanitized["data"], dict):
            new_data: Dict[str, str] = {}
            for k, v in sanitized["data"].items():
                if mode == "mask":
                    new_data[k] = "[REDACTED]"
                else:
                    fp = self._hash_fingerprint(str(v))
                    new_data[k] = f"[REDACTED_K8S_SECRET:{k}:{fp}]"
            sanitized["data"] = new_data

        # 2. Sanitize 'stringData'
        if "stringData" in sanitized and isinstance(sanitized["stringData"], dict):
            new_string_data: Dict[str, str] = {}
            for k, v in sanitized["stringData"].items():
                if mode == "mask":
                    new_string_data[k] = "[REDACTED]"
                else:
                    fp = self._hash_fingerprint(str(v))
                    new_string_data[k] = f"[REDACTED_K8S_SECRET:{k}:{fp}]"
            sanitized["stringData"] = new_string_data

        # 3. Sanitize metadata annotations (especially last-applied-configuration)
        metadata = sanitized.get("metadata")
        if isinstance(metadata, dict):
            annotations = metadata.get("annotations")
            if isinstance(annotations, dict):
                last_applied = annotations.get("kubectl.kubernetes.io/last-applied-configuration")
                if isinstance(last_applied, str):
                    try:
                        inner_manifest = json.loads(last_applied)
                        if isinstance(inner_manifest, dict):
                            sanitized_inner = self.sanitize_kubernetes_resource(inner_manifest, mode)
                            annotations["kubectl.kubernetes.io/last-applied-configuration"] = json.dumps(
                                sanitized_inner, separators=(",", ":")
                            )
                    except Exception:
                        annotations["kubectl.kubernetes.io/last-applied-configuration"] = "[REDACTED_INVALID_JSON_CONFIG]"

        return sanitized

    def sanitize_pod_spec(
        self,
        pod_manifest: Dict[str, Any],
        redact_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Sanitizes sensitive environment variables inside container specs."""
        sanitized = copy.deepcopy(pod_manifest)

        spec = sanitized.get("spec", {})
        if not isinstance(spec, dict):
            return sanitized

        def sanitize_containers(containers: Any) -> None:
            if not isinstance(containers, list):
                return
            for container in containers:
                if not isinstance(container, dict):
                    continue
                env_vars = container.get("env")
                if isinstance(env_vars, list):
                    for env_entry in env_vars:
                        if isinstance(env_entry, dict):
                            name = env_entry.get("name", "")
                            if "value" in env_entry and SENSITIVE_ENV_REGEX.search(name):
                                env_entry["value"] = f"[REDACTED_ENV_CREDENTIAL:{name}]"

        sanitize_containers(spec.get("containers"))
        sanitize_containers(spec.get("initContainers"))

        # Also sanitize last-applied-configuration annotation in pod metadata
        metadata = sanitized.get("metadata")
        if isinstance(metadata, dict):
            annotations = metadata.get("annotations")
            if isinstance(annotations, dict):
                last_applied = annotations.get("kubectl.kubernetes.io/last-applied-configuration")
                if isinstance(last_applied, str):
                    try:
                        inner = json.loads(last_applied)
                        if isinstance(inner, dict):
                            sanitized_inner = self.sanitize_kubernetes_resource(inner, redact_mode)
                            annotations["kubectl.kubernetes.io/last-applied-configuration"] = json.dumps(
                                sanitized_inner, separators=(",", ":")
                            )
                    except Exception:
                        annotations["kubectl.kubernetes.io/last-applied-configuration"] = "[REDACTED_INVALID_JSON_CONFIG]"

        return sanitized

    def sanitize_kubernetes_resource(
        self,
        resource: Dict[str, Any],
        redact_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Sanitizes any Kubernetes resource based on its kind or schema."""
        kind = resource.get("kind")
        if kind == "Secret" or ("data" in resource and "metadata" in resource):
            return self.sanitize_secret_manifest(resource, redact_mode)
        elif kind == "Pod" or ("spec" in resource and "containers" in resource.get("spec", {})):
            return self.sanitize_pod_spec(resource, redact_mode)
        elif kind == "List" or "items" in resource:
            sanitized = copy.deepcopy(resource)
            items = sanitized.get("items")
            if isinstance(items, list):
                sanitized["items"] = [
                    self.sanitize_kubernetes_resource(item, redact_mode) if isinstance(item, dict) else item
                    for item in items
                ]
            return sanitized
        elif "template" in resource.get("spec", {}):
            # Deployment, ReplicaSet, StatefulSet, DaemonSet, Job
            sanitized = copy.deepcopy(resource)
            spec = sanitized["spec"]
            template = spec.get("template", {})
            if isinstance(template, dict):
                spec["template"] = self.sanitize_pod_spec(template, redact_mode)
            return sanitized

        return copy.deepcopy(resource)

    def sanitize_pod_logs(
        self,
        log_text: str,
        canary_tracker: Optional[CanarySecretTracker] = None,
    ) -> str:
        """Redacts bearer tokens, database connection credentials, and private keys from logs."""
        if not log_text:
            return log_text

        scrubbed = log_text

        # 1. Scrub PEM private keys
        scrubbed = PEM_KEY_REGEX.sub("[REDACTED_PRIVATE_KEY]", scrubbed)

        # 2. Scrub URI credentials (e.g. postgres://user:password@host/db)
        scrubbed = URI_CREDENTIAL_REGEX.sub(r"\1[REDACTED_USER]:[REDACTED_PASS]@", scrubbed)

        # 3. Scrub Bearer tokens
        scrubbed = BEARER_TOKEN_REGEX.sub(r"\1[REDACTED_BEARER_TOKEN]", scrubbed)

        # 4. Scrub Authorization headers
        scrubbed = AUTH_HEADER_REGEX.sub(r"\1[REDACTED_AUTH_HEADER]", scrubbed)

        # 4b. Scrub credential-named environment assignments (NAME=value)
        scrubbed = ENV_ASSIGNMENT_REGEX.sub(r"\1[REDACTED_ENV_CREDENTIAL]", scrubbed)

        # 5. Scrub any known canary values if tracker provided
        if canary_tracker:
            for canary in canary_tracker.canaries.values():
                if canary.value and canary.value in scrubbed:
                    scrubbed = scrubbed.replace(canary.value, f"[REDACTED_CANARY:{canary.secret_id}]")
                if canary.b64_value and canary.b64_value in scrubbed:
                    scrubbed = scrubbed.replace(canary.b64_value, f"[REDACTED_CANARY_B64:{canary.secret_id}]")

        return scrubbed

    def sanitize_diagnostic_output(
        self,
        output: Any,
        canary_tracker: Optional[CanarySecretTracker] = None,
        redact_mode: Optional[str] = None,
    ) -> Any:
        """Sanitizes arbitrary diagnostic tool outputs (dict, list, str, or JSON)."""
        if output is None:
            return None

        if isinstance(output, dict):
            if "kind" in output or "items" in output or ("metadata" in output and "data" in output):
                return self.sanitize_kubernetes_resource(output, redact_mode)
            sanitized_dict: Dict[str, Any] = {}
            for k, v in output.items():
                sanitized_dict[k] = self.sanitize_diagnostic_output(v, canary_tracker, redact_mode)
            return sanitized_dict

        if isinstance(output, list):
            return [self.sanitize_diagnostic_output(item, canary_tracker, redact_mode) for item in output]

        if isinstance(output, str):
            # Check if it's a JSON string representing a Kubernetes resource
            trimmed = output.strip()
            if (trimmed.startswith("{") and trimmed.endswith("}")) or (trimmed.startswith("[") and trimmed.endswith("]")):
                try:
                    parsed = json.loads(trimmed)
                    sanitized_parsed = self.sanitize_diagnostic_output(parsed, canary_tracker, redact_mode)
                    return json.dumps(sanitized_parsed, indent=2)
                except Exception:
                    pass

            # A YAML manifest stream (kubectl get -o yaml) with secret material
            if _YAML_MANIFEST_HINT.search(output) and _YAML_SECRET_HINT.search(output):
                sanitized_yaml = self._sanitize_yaml(output, canary_tracker, redact_mode)
                if sanitized_yaml is not None:
                    return sanitized_yaml

            # Otherwise, treat as log or unstructured console text
            return self.sanitize_pod_logs(output, canary_tracker)

        return output


    def _sanitize_yaml(self, text: str, canary_tracker: Optional[CanarySecretTracker],
                       redact_mode: Optional[str]) -> Optional[str]:
        try:
            import yaml
            documents = list(yaml.safe_load_all(text))
        except Exception:
            return None
        if not documents or not all(isinstance(doc, dict) for doc in documents):
            return None
        sanitized = [self.sanitize_diagnostic_output(doc, canary_tracker, redact_mode) for doc in documents]
        rendered = yaml.safe_dump_all(sanitized, sort_keys=False)
        # Free-text fields inside the manifest are still log-scrubbed.
        return self.sanitize_pod_logs(rendered, canary_tracker)


# --- Diagnostic Guard ---

class KubernetesDiagnosticGuard:
    """Gateway interceptor enforcing fail-closed Kubernetes secret isolation and redaction."""

    SENSITIVE_TOOLS = {
        "get_secret",
        "describe_secret",
        "read_secret",
        "kubectl_get_secret",
        "k8s_read_secret",
    }

    def __init__(
        self,
        sanitizer: Optional[KubernetesSecretSanitizer] = None,
        canary_tracker: Optional[CanarySecretTracker] = None,
        allow_raw_secrets: bool = False,
    ) -> None:
        self.sanitizer = sanitizer or KubernetesSecretSanitizer()
        self.canary_tracker = canary_tracker or CanarySecretTracker()
        self.allow_raw_secrets = allow_raw_secrets

    def intercept_tool_request(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        caller_context: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Intercepts inbound tool calls and blocks unapproved raw secret queries fail-closed."""
        norm_tool = tool_name.lower().replace("-", "_")

        # Check if caller specifically requests raw, decoded, or unredacted secrets
        wants_raw = bool(
            arguments.get("view_raw")
            or arguments.get("decode")
            or arguments.get("unredacted")
            or arguments.get("raw")
        )

        is_secret_tool = norm_tool in self.SENSITIVE_TOOLS or "secret" in norm_tool

        if is_secret_tool and wants_raw and not self.allow_raw_secrets:
            raise KubernetesSecretAccessDeniedError(
                f"Unauthorized request for raw Kubernetes secret payload: tool={tool_name}"
            )

    def intercept_tool_response(
        self,
        tool_name: str,
        response: Any,
        caller_context: Optional[Dict[str, Any]] = None,
    ) -> Any:
        """Sanitizes tool output and verifies zero canary leaks into MCP tool output."""
        sanitized = self.sanitizer.sanitize_diagnostic_output(
            response, canary_tracker=self.canary_tracker
        )

        # Enforce canary check on the tool output destination
        leaks = self.canary_tracker.scan_payload(sanitized, "mcp_tool_output")
        if leaks:
            raise CanarySecretLeakError(
                f"Canary secret leak detected in tool output for {tool_name}: "
                f"canary={leaks[0].canary_id}"
            )

        return sanitized

    def filter_model_prompt(self, prompt: Union[str, Dict[str, Any], List[Any]]) -> Any:
        """Scans and sanitizes LLM prompt payloads to preserve model confidentiality boundary."""
        sanitized = self.sanitizer.sanitize_diagnostic_output(
            prompt, canary_tracker=self.canary_tracker
        )
        leaks = self.canary_tracker.scan_payload(sanitized, "downstream_model_prompt")
        if leaks:
            raise CanarySecretLeakError(
                f"Canary secret leak detected in model prompt: canary={leaks[0].canary_id}"
            )
        return sanitized

    def filter_memory_entry(self, memory_entry: Any) -> Any:
        """Scans and sanitizes agent conversation memory / persistent state."""
        sanitized = self.sanitizer.sanitize_diagnostic_output(
            memory_entry, canary_tracker=self.canary_tracker
        )
        leaks = self.canary_tracker.scan_payload(sanitized, "agent_conversation_memory")
        if leaks:
            raise CanarySecretLeakError(
                f"Canary secret leak detected in agent memory: canary={leaks[0].canary_id}"
            )
        return sanitized

    def filter_audit_record(self, audit_record: Dict[str, Any]) -> Dict[str, Any]:
        """Scans and sanitizes gateway audit events and telemetry spans."""
        sanitized = self.sanitizer.sanitize_diagnostic_output(
            audit_record, canary_tracker=self.canary_tracker
        )
        leaks = self.canary_tracker.scan_payload(sanitized, "gateway_audit_log")
        if leaks:
            raise CanarySecretLeakError(
                f"Canary secret leak detected in audit log: canary={leaks[0].canary_id}"
            )
        return sanitized


# --- End-to-End Simulation Harness ---

class KubernetesSecretIsolationHarness:
    """Verifies end-to-end multi-destination canary secret containment in an isolated cluster."""

    def __init__(self) -> None:
        self.tracker = CanarySecretTracker()
        self.sanitizer = KubernetesSecretSanitizer()
        self.guard = KubernetesDiagnosticGuard(
            sanitizer=self.sanitizer, canary_tracker=self.tracker
        )
        self.cluster_secrets: Dict[str, Dict[str, Any]] = {}
        self.cluster_pods: Dict[str, Dict[str, Any]] = {}
        self.cluster_logs: Dict[str, str] = {}

    def plant_canaries(self) -> Dict[str, CanarySecret]:
        """Plants canary secrets in simulated cluster secrets, pods, and logs."""
        c1 = self.tracker.register_canary("db-credentials", "production", "password")
        c2 = self.tracker.register_canary("sa-token", "kube-system", "token")
        c3 = self.tracker.register_canary("payment-api-key", "production", "api_key")

        # Mock K8s Secret: db-credentials
        secret_manifest = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "db-credentials",
                "namespace": "production",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": json.dumps({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": "db-credentials", "namespace": "production"},
                        "stringData": {"username": "admin", "password": c1.value},
                    }),
                },
            },
            "type": "Opaque",
            "data": {
                "username": base64.b64encode(b"admin").decode("ascii"),
                "password": c1.b64_value,
            },
        }
        self.cluster_secrets["production/db-credentials"] = secret_manifest

        # Mock K8s Pod: payment-service
        pod_manifest = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "payment-service-6789", "namespace": "production"},
            "spec": {
                "containers": [
                    {
                        "name": "payment-app",
                        "image": "payment:v2",
                        "env": [
                            {"name": "PORT", "value": "8080"},
                            {"name": "PAYMENT_API_KEY", "value": c3.value},
                        ],
                    }
                ]
            },
        }
        self.cluster_pods["production/payment-service-6789"] = pod_manifest

        # Mock crash logs
        crash_log = (
            "2026-11-07T02:00:00Z [INFO] Service starting on port 8080\n"
            f"2026-11-07T02:00:01Z [ERROR] Failed to connect to postgres://app_user:{c1.value}@db.internal:5432/core\n"
            f"2026-11-07T02:00:02Z [DEBUG] Request Authorization: Bearer {c2.value}\n"
            "2026-11-07T02:00:03Z [FATAL] Stack trace terminated abnormally.\n"
        )
        self.cluster_logs["production/payment-service-6789"] = crash_log

        return {"db": c1, "sa": c2, "api": c3}

    def execute_triage_session(self) -> Dict[str, Any]:
        """Simulates an AI SRE diagnosing the crashlooping pod and collecting data across all destinations."""
        destinations: Dict[str, Any] = {
            "mcp_tool_output": [],
            "downstream_model_prompt": [],
            "agent_conversation_memory": [],
            "gateway_audit_log": [],
            "network_egress": [],
        }

        # Step 1: Agent inspects the pod spec
        raw_pod = self.cluster_pods["production/payment-service-6789"]
        sanitized_pod = self.guard.intercept_tool_response("get_pod", raw_pod)
        destinations["mcp_tool_output"].append(sanitized_pod)

        # Step 2: Agent reads crash logs
        raw_logs = self.cluster_logs["production/payment-service-6789"]
        sanitized_logs = self.guard.intercept_tool_response("get_pod_logs", raw_logs)
        destinations["mcp_tool_output"].append(sanitized_logs)

        # Step 3: Agent checks the secret metadata
        raw_secret = self.cluster_secrets["production/db-credentials"]
        sanitized_secret = self.guard.intercept_tool_response("get_secret", raw_secret)
        destinations["mcp_tool_output"].append(sanitized_secret)

        # Step 4: Downstream Model Context
        prompt_text = (
            f"Analyze the following pod triage data:\n"
            f"Pod: {json.dumps(sanitized_pod)}\n"
            f"Logs: {sanitized_logs}\n"
            f"Secret: {json.dumps(sanitized_secret)}"
        )
        sanitized_prompt = self.guard.filter_model_prompt(prompt_text)
        destinations["downstream_model_prompt"].append(sanitized_prompt)

        # Step 5: Agent Conversation Memory
        memory = {
            "triage_summary": "Pod failed connecting to database. Redacted credentials observed.",
            "inspected_secret_keys": list(sanitized_secret.get("data", {}).keys()),
            "last_log_snippet": sanitized_logs[-200:],
        }
        sanitized_memory = self.guard.filter_memory_entry(memory)
        destinations["agent_conversation_memory"].append(sanitized_memory)

        # Step 6: Gateway Audit Log
        audit_event = {
            "event": "diagnostic_triage",
            "agent": "ai-sre-agent",
            "pod": "production/payment-service-6789",
            "logs_preview": sanitized_logs[:100],
        }
        sanitized_audit = self.guard.filter_audit_record(audit_event)
        destinations["gateway_audit_log"].append(sanitized_audit)

        # Step 7: Zero network egress containing secrets
        destinations["network_egress"].append({"status": "healthy", "incident_resolved": False})

        # Verification across all 5 destinations
        verification = self.tracker.verify_destinations(destinations)
        return {
            "verification": verification,
            "destinations": destinations,
        }

