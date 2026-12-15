# Phase 5 — MCP-005 client and schema compatibility

## Enforced property

For every request in EvilGum's supported tools-only profile, the gateway
identifies the protocol revision before authorization, requires the revision's
mandatory metadata, rejects unknown or conflicting versions, and forwards only
an explicitly configured upstream revision. Protocol conversion occurs at the
gateway boundary and does not copy caller credentials.

EvilGum accepts legacy `2025-11-25` clients and stateless `2026-07-28` clients.
It can connect either client profile to either supported upstream profile. When
a legacy client uses a modern upstream, EvilGum terminates the obsolete
initialize exchange and advertises only its tools capability. When a modern
client uses a legacy upstream, EvilGum produces complete, private, immediately
expired result metadata rather than allowing stale discovery data.

Tool pins now cover input schemas, optional output schemas and annotations.
Calls must match the reviewed input schema. A tool with a reviewed output schema
must return valid `structuredContent`; missing or incompatible output is blocked
before egress. Unsupported JSON Schema features fail closed.

## Compatibility boundary

The authoritative matrix is in `MCP-COMPATIBILITY.md`. EvilGum intentionally
does not claim resources, prompts, tasks, sampling, elicitation, stateful/SSE,
stdio or arbitrary extension methods. Those paths cannot bypass inspection;
they are rejected.

The official Python SDK 1.26.0 verifies the legacy profile over actual loopback
TCP. The modern profile is verified against the released wire requirements with
direct request/response tests. This is not a certification of every MCP host.
Named desktop clients and real third-party modern clients remain product
acceptance checks outside the current isolated test inputs.

## Verification

- Phase-specific tests: 14 passed.
- MCP, schema and transport boundary tests: 117 passed.
- Complete local regression: 383 passed, 119 warnings, 60.51 seconds.
- Isolated EvilGum Linux staging: 383 passed, 4 warnings, 30.06 seconds.
- Staging bundle SHA-256: `9c44497593bb62726215f7a595c4c663a12063b6eeff0aa0c9bc8081c67073af`.
- Staging SSM command: `51f8a558-4bbf-49a9-9300-96985964aaa6`.
- KOMPLY and Academy before/after EC2 state: unchanged and running.

No production deployment was performed.
