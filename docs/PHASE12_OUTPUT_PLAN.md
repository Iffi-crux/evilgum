# Phase 12 — MCP-014 tool-output injection

Implement a durable, gateway-owned provenance and coarse output-taint boundary.
Before forwarding one tool call, reserve an untrusted observation in the scoped
session. Any existing observation, including an incomplete response, prevents
a later sink call. This removes dependence on attacker wording, encoding or
tool-supplied trust labels. Record only digests and trusted call coordinates;
never store output text in the provenance table.

Verify legitimate reads and initial clean-session writes, hostile output from a
nominal transform, error output, forged trust labels, cross-tenant isolation,
restart, concurrent source/sink, unknown tools, response correlation and storage
failure through the real gateway dispatch code. Run the entire local suite.

The production factory enables this profile explicitly through
OUTPUT_PROVENANCE_REQUIRED=true (and remembers activation in security.db).
Existing deployments are not changed. All outputs are untrusted; once observed,
this conservative profile disallows sinks for that identity/session, including
legitimate ones. A new trusted session is necessary for an independent task;
it must not import old output. It is not arbitrary semantic taint tracking or
host egress enforcement. Staging is skipped at the user's request; local
verification alone does not satisfy the original staging completion gate.
