# MCP compatibility matrix

EvilGum implements a deliberately bounded HTTP profile: tools, plus read-only
resources and prompts that were explicitly approved. It does not advertise
protocol features it cannot inspect and enforce.

## Client and upstream matrix

| Boundary | 2025-11-25 | 2026-07-28 |
|---|---|---|
| Client to EvilGum | Supported | Supported |
| EvilGum to upstream | Supported | Supported with `MCP_UPSTREAM_PROTOCOL_VERSION=2026-07-28` |
| Same-version traffic | Validated and forwarded | Validated and forwarded |
| Cross-version traffic | Legacy handshake is terminated locally when needed; tools traffic is translated | Per-request metadata and result metadata are added or removed only at the gateway boundary |

The default upstream version remains `2025-11-25` for compatibility. Startup
fails if `MCP_UPSTREAM_PROTOCOL_VERSION` contains any other version. Unsupported
client versions return HTTP 400 with JSON-RPC error `-32022` and the explicit
supported-version list.

## Supported surface

| Protocol | Methods |
|---|---|
| 2025-11-25 | `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get` |
| 2026-07-28 | `server/discover`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list`, `prompts/get` |

Modern requests must carry matching `MCP-Protocol-Version` and
`params._meta[io.modelcontextprotocol/protocolVersion]` values, a per-request
client-capabilities object, and a string or integer request ID. Discovery is
answered by EvilGum and advertises the tools capability, plus `resources`
(`subscribe` and `listChanged` false) or `prompts` (`listChanged` false) only
when at least one resource or prompt is approved (and, for a legacy upstream,
also offered by it). Modern
`tools/list` results use private, zero-duration caching when adapted from a
legacy upstream. Authorization headers, origins, session IDs and client
credentials are never forwarded.

For a stateless upstream, a finite SSE response containing one completed JSON-RPC
message is buffered within the configured response-size and deadline limits,
decoded and passed through the same policy and output checks as a JSON response.
The client-facing response remains JSON; upstream notifications, server-initiated
requests, multi-message streams and resumption are not supported. This bounded
SSE subset was deployed on 10 November 2026 and tested with the official Python
SDK against a stateless SSE upstream. A specific customer's server still requires
its own acceptance test.

Batches, stateful sessions, replay cursors, tasks, resource subscriptions,
completions, sampling, elicitation, roots, input-required continuations, server-initiated
requests, cancellation and arbitrary methods are outside this security profile
and fail closed. `/rpc` is a development compatibility endpoint and is disabled
in production.

## Resources and prompts

Nothing is readable or retrievable by default. The schema lock
(`mcp-lock.json`) approves prompts (`"prompts": {name: sha256}`), exact resource
URIs (`"resources"`) and resource templates (`"resourceTemplates"`), each pinned
by the hash of its listed definition (`interceptor/resource_policy.py`). Listings
are merged across upstream pages with the tools bounds and filtered to approved,
pin-matching items; a drifted approved item is quarantined (durably) and the
listing is refused, as for tools. `prompts/get` requires an observed approved
prompt and string arguments limited to the declared names (required ones
present, 4 KiB each, 16 KiB total). `resources/read` requires an observed exact
URI, or an expansion of an observed approved template: RFC 6570 level-1 `{var}`
only, each value one path-safe segment (no `/`, `\`, `?`, `#`, `..`, control
characters or percent-encoded separators); `file:`, `data:` and similar local or
inline schemes are reachable only by exact approval. Contents for any other URI
are withheld. Results are taint sources (coarse: the session is tainted; value:
contents and prompt messages are fingerprinted) and pass egress inspection.
Every read/get decision is audited with the URI or prompt name, never content.
Resource and prompt access is refused when workload policy or output provenance
is enabled, since those bind every data-bearing call to a tool action.

## Tool-schema profile

Input and optional output schemas are evaluated as JSON Schema draft 2020-12.
EvilGum supports a bounded offline subset: type/enum/const, object properties
and required/additionalProperties, numeric and string bounds, array bounds and
items/prefixItems, property bounds, `allOf`/`anyOf`/`oneOf`/`not`, and
`if`/`then`/`else`. External references, regex patterns, formats and unknown
keywords are rejected rather than silently weakened.

The schema pin covers tool name, description, input schema, output schema and
annotations. Any change quarantines the tool. Calls must match the reviewed
input schema. When a reviewed output schema exists, the upstream must return
matching `structuredContent`; missing or invalid structured output is blocked
before it reaches the client.

## Verification status

- The official MCP Python SDK 1.26.0 exercises the complete 2025-11-25
  initialize/list/call flow over actual loopback TCP.
- Phase 5 wire-level tests exercise 2026-07-28 discovery, required metadata,
  version errors, both bridge directions, malformed results and output schemas.
- The complete local and isolated Linux staging suites are recorded in
  `docs/PHASE05_COMPATIBILITY_VERIFICATION.md`.

This is compatibility evidence for the matrix above, not general MCP
certification. Named desktop hosts, stdio transports and real third-party
2026-07-28 clients require separate acceptance tests when those clients expose
the released protocol.

Official references: [MCP versioning](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/versioning.mdx), [2026-07-28 schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/schema/2026-07-28/schema.json), and [MCP conformance](https://github.com/modelcontextprotocol/conformance/blob/main/README.md).
