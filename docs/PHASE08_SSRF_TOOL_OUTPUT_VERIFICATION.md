# Phase 8 — MCP-009 SSRF and hostile tool output

## Enforced property

For an explicitly configured URL-reading tool, EvilGum owns the network request
instead of trusting the upstream MCP server to fetch safely. The tool is mapped
to one reviewed URL argument path and an explicit hostname allowlist. It may run
only as one stateless `/mcp` tool call and never falls back to an upstream fetch.

The transport accepts credential-free HTTPS on port 443, canonicalizes the
hostname, resolves every address, rejects private, loopback, link-local,
multicast, reserved and unspecified IPv4/IPv6, connects to the approved numeric
address, then verifies both current DNS and the actual peer before TLS. TLS still
validates the configured hostname. Environment proxies, caller-supplied headers,
redirects, compression and automatic retries are absent. Time, byte, declared
length and content-type bounds fail closed.

Supported returned documents are UTF-8 text, HTML, JSON and PDF. PDF text is
extracted in a separate process with a hard deadline and Linux CPU, memory, file,
descriptor and process limits. Encrypted, malformed, over-page and over-text
documents are rejected. Every successful result carries gateway-owned,
namespaced provenance with `untrusted-external`, an open-world marker, the
approved hostname and URL/content digests; the raw URL, query and document are
not written to audit evidence.

The result then follows the normal gateway output path. Reviewed output schemas
still apply, high-confidence instruction markers and configured PII are
redacted, and source taint is retained. In coarse mode, a later sink in the same
tenant-scoped session is blocked. In value mode, fingerprints are captured
before redaction, so returned secrets remain blocked if copied into a later
sink. Other tools still use the existing upstream path.

Enable the boundary only after reviewing and pinning the tool schema:

```env
SAFE_FETCH_TOOLS_JSON={"fetch_url":"url"}
SAFE_FETCH_ALLOWED_HOSTS=docs.example.com
SAFE_FETCH_TIMEOUT_SECONDS=10
SAFE_FETCH_MAX_BYTES=1048576
SAFE_FETCH_MAX_PDF_PAGES=32
SAFE_FETCH_MAX_TEXT_CHARS=100000
```

The host allowlist is deployment policy, not user input. A configured safe-fetch
tool remains subject to JWT identity, OAuth scope, RBAC, schema lock, action
policy, rate limit, taint and audit controls.

## Verification

- Phase-specific tests: 26 passed.
- Combined Phase 8 adapter/transport boundary: 49 passed.
- Complete local regression: 449 passed, 119 warnings, 66.79 seconds.
- Isolated EvilGum staging: 449 passed, 4 warnings, 34.11 seconds.
  SSM command `2e1c6dd5-919e-48e1-8e19-fbb8f8835d70` verified the 92-file
  archive with SHA-256
  `724daa2c7c8b0b4c3ce83f1385dd7bbe244a2f309986e81d451773c3906dab1d`
  before executing it on `i-0cd9d294751160b6d`.
- Network-none real TLS boundary: 6 passed in 6.08 seconds under SSM command
  `7a39ddd9-462c-4250-9aa9-dd556aad8c5b`. The test assigned a synthetic public
  address only inside the isolated container and exercised the real socket,
  system resolver and TLS stack without an external route.
- KOMPLY `i-01bcf0ae42c1dad85` and Academy `i-030849a9d486619a0` had identical
  read-only before/after state, image, type, network, security-group, IAM,
  volume and tag views. Both remained running.

No production deployment was performed. Enabling a real hostname requires a
reviewed customer/provider allowlist and a real workflow acceptance run. Phase 9
adds the deeper DNS-rebinding and address-encoding adversarial matrix through
dispatch.

References: [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html),
[AWS EC2 instance metadata endpoints](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html),
[MCP security and trust principles](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-03-26/index.mdx),
[MCP authorization security considerations](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx),
and [pypdf text extraction](https://pypdf.readthedocs.io/en/5.4.0/user/extract-text.html).
