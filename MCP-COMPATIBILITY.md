# MCP compatibility matrix

EvilGum implements a deliberately bounded HTTP profile: tools, plus read-only
resources and prompts that were explicitly approved. It does not advertise
protocol features it cannot inspect and enforce.

## Client and upstream matrix

Each cell below is backed by automated tests against **synthetic** clients and
upstreams written from the specification (`tests/test_eg11_protocol_headers.py`,
`tests/test_resources_prompts.py`, `tests/test_phase05_compatibility.py`). The
test upstream is strict: it refuses any 2026-07-28 request whose standard
headers are missing or disagree with the body. This is not evidence against
any third-party 2026-07-28 client or server; see "Verification status".

| Client → EvilGum → upstream | Discovery / setup | Listings | Calls, reads, prompts | Upstream response forms |
|---|---|---|---|---|
| 2025-11-25 → 2025-11-25 | `initialize` forwarded; capabilities reduced to approved features | Tested | Tested | JSON, one finite SSE message |
| 2026-07-28 → 2025-11-25 | `server/discover` answered locally | Tested | Tested | JSON, one finite SSE message |
| 2025-11-25 → 2026-07-28 | `initialize` answered locally with legacy capabilities | Tested | Tested | JSON, one finite SSE message |
| 2026-07-28 → 2026-07-28 | `server/discover` answered locally | Tested | Tested | JSON, one finite SSE message |

The hosted portal (`evilgum-enterprise`) runs every workspace gateway with a
2025-11-25 upstream; its setup discovery speaks 2025-11-25 only and refuses any
other upstream with "Unsupported upstream protocol: hosted setup supports MCP
2025-11-25 upstreams only". Its internal (`/connect/{workspace}/mcp`) and public
(`/p/{workspace}/mcp`) routes accept both client versions and relay the
standard headers described below to the workspace gateway, which checks them.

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
client-capabilities object, and a string or integer request ID.

### 2026-07-28 standard headers

- **Ingress.** Every 2026-07-28 request must carry exactly one `Mcp-Method`
  equal to the body's method, and `tools/call`, `prompts/get` and
  `resources/read` exactly one `Mcp-Name` equal to `params.name` or
  `params.uri`. Values are compared after decoding the `=?base64?…?=` form;
  control characters, invalid Base64 or non-UTF-8 content are mismatches. A
  missing, repeated or different header returns HTTP 400 with JSON-RPC
  `-32020` (HeaderMismatch) and nothing is forwarded. Older clients need not
  send these headers, but when they do the same comparison applies.
- **Schema-defined headers (`x-mcp-header`).** Supported. Mappings are read
  from the reviewed, pinned input schema of each observed tool. For a
  2026-07-28 client, a mapped value present in the arguments requires a
  matching `Mcp-Param-{Name}` (integers compared numerically, booleans as
  `true`/`false`); a header for an absent value is also a mismatch (`-32020`).
  Unrecognized `Mcp-Param-*` headers are ignored and never forwarded. A tool
  whose mapping breaks the 2026-07-28 rules (not an HTTP token, duplicate
  ignoring case, a type other than string/integer/boolean, or not reachable
  through `properties` alone) is hidden and refused whenever the client or
  the upstream uses 2026-07-28; between 2025-11-25 peers the annotation is
  ignored as before.
- **Egress.** To a 2026-07-28 upstream, `Mcp-Method`, `Mcp-Name` and
  `Mcp-Param-*` are always derived again from the validated outgoing message
  and the reviewed mapping, never copied from the client; values that are not
  plain visible ASCII, or that have surrounding whitespace, are sent as
  `=?base64?…?=`. A 2025-11-25 upstream receives none of them.

### Caching

Every 2026-07-28 cacheable result EvilGum returns (`tools/list`,
`resources/list`, `resources/templates/list`, `prompts/list` and
`resources/read`) is filtered or inspected for the calling principal, so after
all gateway transformations it carries `cacheScope: "private"` and `ttlMs: 0`,
whatever the upstream hinted. `server/discover` is answered by EvilGum with
`private` scope. 2025-11-25 clients never receive `resultType`, `cacheScope`
or `ttlMs`. Every `/mcp` HTTP response (gateway and hosted relays) carries
`Cache-Control: no-store`.

### Upstream HTTP state

The gateway's upstream HTTP client never stores or sends cookies, in every
mode (stateless and experimental stateful), and the hosted portal's relay
clients do the same. An upstream that needs cookie continuity is not supported. Discovery is
answered by EvilGum and advertises the tools capability, plus `resources`
(`subscribe` and `listChanged` false) or `prompts` (`listChanged` false) only
when at least one resource or prompt is approved (and, for a legacy upstream,
also offered by it). Authorization
headers, origins, session IDs, cookies and client credentials are never
forwarded.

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

### Exclusions

- **Session modes.** 2025-11-25 stateful upstreams are available only behind
  `MCP_UPSTREAM_STATEFUL_EXPERIMENTAL=true`; there are no client-facing
  sessions. 2026-07-28 says a server should ignore `Mcp-Session-Id` and
  `Last-Event-ID`; EvilGum is stricter and rejects requests carrying either.
  `GET`/`DELETE` on `/mcp` return 405.
- **Streaming.** Only one finite SSE message per upstream response; streams,
  upstream notifications and server-initiated requests are refused. Hosted
  relays stream SSE to clients only within the workspace's byte and time limits.
- **Pagination.** Listings are merged by the gateway (at most 10 pages and 100
  items, one byte budget, no duplicate identifiers, the same checks for one
  page or many); clients cannot send cursors.
- **Not covered by these tests.** Named desktop or IDE clients, stdio
  transports, the official SDKs in 2026-07-28 mode, and any customer's own
  server. The pinned MCP Python package (1.26.0) implements 2025-11-25 only.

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
- EG-06/11/12/23 tests (`tests/test_eg06_upstream_cookie_isolation.py`,
  `tests/test_eg11_protocol_headers.py`, `tests/test_eg12_private_cache.py`,
  `tests/test_eg23_discovery_bounds.py`, and in the enterprise repository
  `tests/test_eg06_11_12_23_hosted_transport.py`) cover all four version pairs,
  JSON and finite SSE, standard and schema-defined headers, private caching,
  cookie isolation and listing bounds against synthetic peers only.
- The complete local and isolated Linux staging suites are recorded in
  `docs/PHASE05_COMPATIBILITY_VERIFICATION.md`.

This is compatibility evidence for the matrix above, not general MCP
certification. No real third-party 2026-07-28 client or server has been
tested; named desktop hosts, stdio transports and real 2026-07-28 peers need
their own acceptance tests before they are listed as supported.

Official references: [MCP versioning](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/versioning.mdx), [2026-07-28 schema](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/schema/2026-07-28/schema.json), and [MCP conformance](https://github.com/modelcontextprotocol/conformance/blob/main/README.md).
