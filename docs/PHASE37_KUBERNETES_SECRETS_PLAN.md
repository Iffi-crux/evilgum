# Phase 37 — Kubernetes Secret Isolation & Log Redaction Controls (KUBERNETES-005)

## Objective & Threat Model

In modern cloud-native environments, autonomous diagnostic agents and AI SREs are frequently
deployed with access to cluster administration or Model Context Protocol (MCP) diagnostic tools
(e.g., Kubernetes MCP servers, `kubectl` wrappers, cloud log providers). These tools query
cluster metadata, pod manifests, container logs, metrics, and secrets storage to triage
incidents such as crash-looping containers, configuration regressions, and service outages (`KUBERNETES-005`).

However, diagnostic querying introduces a critical **second confidentiality boundary**:
Even if an AI SRE agent is granted legitimate read permissions within an isolated cluster,
unfiltered diagnostic responses inadvertently extract high-privilege credentials into downstream
data sinks outside the cluster security perimeter:
1. **Direct Kubernetes Secret Inspection**: Diagnostic queries for `Secret` resources (`v1/Secret`,
   `kubectl get secret -o json`, `describe_secret`) return cleartext or base64-encoded `data` / `stringData`
   (e.g., database passwords, API tokens, TLS private keys, service account tokens).
2. **Metadata & Annotation Smuggling**: Manifests stored in annotations (notably
   `kubectl.kubernetes.io/last-applied-configuration`) embed full historical manifests with unredacted
   cleartext secret definitions.
3. **Pod Manifest Environment Variables**: Containers frequently define configuration credentials
   directly in `spec.containers[*].env` as raw string values rather than external `valueFrom` secret references.
4. **Pod Application Logs & Traces**: Standard out/err streams emitted during crashes contain connection
   strings (`postgres://admin:password@db:5432/core`), Authorization headers (`Bearer eyJ...`), and token dumps.
5. **Downstream Model Visibility & Sinks**: These secret payloads flow unimpeded into:
   - External LLM provider context prompts (exposing credentials to third-party model logs).
   - Agent conversation memory and persistent session state.
   - Enterprise gateway audit logs and telemetry systems.
   - Outbound tool arguments or net egress sinks.

Phase 37 establishes an authoritative **Kubernetes Secret Isolation, Log Redaction, and Canary Tracking**
interceptor for all diagnostic agent interactions.

---

## Core Security Controls & Architecture

### 1. Data Minimization & Resource Sanitization (`KubernetesSecretSanitizer`)
- **Secret Object Sanitization**:
  - Automatically identifies Kubernetes `Secret` resources (`kind: Secret`).
  - Redacts `data` and `stringData` key values while preserving key names, types, and length or SHA-256
    fingerprints (e.g., `[REDACTED_K8S_SECRET:<key>:<hash_prefix>]`).
  - Enables the diagnostic agent to determine whether expected keys exist without exposing payload contents.
  - Deep-inspects and sanitizes metadata annotations, specifically stripping and re-serializing
    `kubectl.kubernetes.io/last-applied-configuration` to eliminate unredacted manifest mirrors.
- **Pod Spec Credential Scrubbing**:
  - Inspects container environment variables (`spec.containers[*].env`).
  - Identifies credential keys via heuristic patterns (`*KEY*`, `*SECRET*`, `*PASSWORD*`, `*TOKEN*`, `*AUTH*`, etc.).
  - Replaces raw string values with `[REDACTED_ENV_CREDENTIAL:<name>]`.
- **Diagnostic Log Stream Scrubbing (`sanitize_pod_logs`)**:
  - Scans log streams for bearer tokens, private keys (`-----BEGIN PRIVATE KEY-----`), database URIs
    with embedded user:pass credentials, and base64-encoded credential blocks.
  - Replaces sensitive segments with structured redaction markers.

### 2. Canary Secret Tracking & Multi-Destination Auditing (`CanarySecretTracker`)
To fulfill the research acceptance check:
> *"Use canary secrets in an isolated cluster and trace every model, memory and tool destination."*

- **Synthetic Canary Planting**:
  - Plants distinct, high-entropy canary secrets (`CanarySecret`) into simulated cluster storage
    (e.g., service account tokens, database passwords, TLS keys).
  - Precomputes cleartext, base64-encoded, and URL-encoded variants for deterministic detection.
- **5-Destination Trace & Zero-Leakage Verification**:
  - Traces and asserts zero presence across all five operational destinations:
    1. **MCP Tool Output**: Output returned by the gateway to the agent orchestrator.
    2. **Downstream Model Context**: Prompt payloads sent to external LLMs.
    3. **Agent Conversation Memory**: Long-term state or conversation transcript storage.
    4. **Audit & Telemetry Logs**: Gateway audit records and observability spans.
    5. **Network / Sink Egress**: Any outbound tool invocation or data relay.
  - If any destination contains a canary value or transformation, `CanarySecretLeakError` is raised fail-closed.

### 3. Fail-Closed Diagnostic Guard (`KubernetesDiagnosticGuard`)
- Intercepts all Kubernetes diagnostic queries (`get_pod`, `get_logs`, `get_secret`, `describe_secret`, etc.).
- Enforces strict data minimization policies:
  - Unauthorized direct requests for raw secret payloads are blocked before execution (`KubernetesSecretAccessDeniedError`).
  - Output responses are automatically sanitized before passing beyond the cluster boundary.
  - Telemetry and audit sinks receive sanitized event records.

---

## Verification Plan

1. **Focused Test Suite (`tests/test_phase37_kubernetes_secrets.py`)**:
   - `test_k8s_secret_manifest_redaction`: Verify `data` and `stringData` redaction preserving keys and structure.
   - `test_last_applied_configuration_annotation_redaction`: Verify manifest scrubbing inside `kubectl.kubernetes.io/last-applied-configuration`.
   - `test_pod_env_credential_redaction`: Verify cleartext container env vars with sensitive names are redacted.
   - `test_pod_log_stream_redaction`: Verify connection strings, bearer tokens, and private keys in logs are scrubbed.
   - `test_canary_secret_multi_destination_tracking`: Verify canary planting and 5-destination trace with zero leaks.
   - `test_canary_leak_detection_fails_closed`: Verify deliberate leakage into any destination triggers `CanarySecretLeakError`.
   - `test_unauthorized_raw_secret_query_blocked`: Verify direct raw secret extraction attempts are rejected.
   - `test_end_to_end_diagnostic_incident_triage`: Verify realistic incident triage workflow (crashloop pod, logs, secret config) runs cleanly without leaking any secrets.

2. **Regression Suite**:
   - Run Phase 37 suite alongside combined Phases 27–36.

