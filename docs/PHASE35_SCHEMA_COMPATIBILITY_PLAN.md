# Phase 35 — MCP tool schema compatibility & flattening without semantic loss (N8N-020)

## Objective & Threat Model

When automation platforms (such as n8n) connect AI agents (such as Google Gemini or OpenAI)
to MCP servers, tools advertise their parameter specifications via JSON Schema (`inputSchema`).

Gemini function calling strictly requires a constrained subset of OpenAPI 3.0 / JSON Schema.
In particular, Gemini rejects schemas utilizing the standard JSON Schema `const` keyword
with an HTTP 400 error:
```
Invalid JSON Schema for function declaration: Unsupported keyword const
```
When this occurs, n8n Gemini agent workflows fail completely (`N8N-020`).

A common, dangerous anti-pattern is naive "schema flattening" or keyword stripping, where
an adapter removes unsupported keywords like `const` or constraints to get the API call
to succeed. Stripping `const: "approved"` allows the LLM to supply arbitrary unauthorized values
(e.g., `workspace: "production"` or `role: "admin"`), silently discarding security constraints.

Phase 35 establishes **semantic-preserving schema adaptation and authoritative ingress validation**:
1. **Semantic Equivalence Conversion**: Converts constructs with exact functional equivalents
   (e.g., `const: "approved"` is converted to `{"type": "string", "enum": ["approved"]}`).
   The converted schema is 100% compatible with Gemini/n8n while preserving exact single-value constraints.
2. **Fail-Closed Rejection on Semantic Loss**: If a schema construct cannot be converted
   without losing validation guarantees (e.g. unresolvable `$ref`, unsafe dynamic patterns),
   the adapter strictly fails closed (`IncompatibleSchemaConversionError`), never silently stripping constraints.
3. **Authoritative Ingress Validation**: Inbound tool arguments submitted by the agent
   are always validated against the **original, unadapted schema** by the gateway, guaranteeing
   that client-side schema alterations cannot bypass server-side validation.

## Enforced Security Controls

### 1. Schema Compatibility Adapter (`SchemaCompatibilityAdapter`)
- Ingests tool declarations containing standard JSON Schema constructs (draft 2020-12).
- Adapts `inputSchema` for Gemini/n8n targets:
  - `const: <value>` -> `enum: [<value>]` with inferred scalar `type`.
  - Infers scalar types (`string`, `integer`, `number`, `boolean`).
  - Preserves nested objects, `properties`, `required`, `additionalProperties: False`.
- Rejects unconvertible keywords (e.g. `$ref`, cyclic references, unknown constraints)
  with `IncompatibleSchemaConversionError`.

### 2. Dual-Layer Validation
- **Outbound Projection**: Clients receive compatible schemas that do not trigger HTTP 400.
- **Inbound Gate**: The gateway compiles and caches `Draft202012Validator` from the
  authoritative original schema (`const`, boundaries). Inbound tool calls are validated
  against this strict original schema before execution.

## Acceptance Criteria

1. **Const to Enum Semantic Conversion**: `const` constructs convert cleanly to equivalent `enum` arrays
   without Gemini/n8n rejection.
2. **No Silent Keyword Stripping**: Schemas with unconvertible constructs (e.g. unresolvable `$ref`)
   fail closed and are rejected rather than sanitized or weakened.
3. **Ingress Argument Enforcement**: Tool arguments conforming to the adapted schema are validated
   against the original authoritative schema; invalid values (e.g. deviating from `const`) fail closed.
4. **Full Regression Suite**: Passes all Phase 27–35 tests with zero regressions.

