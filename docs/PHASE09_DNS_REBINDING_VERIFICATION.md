# Phase 9 — MCP-010 DNS rebinding and SSRF

## Property and implementation

An approved gateway-owned HTTPS fetch must not connect to a forbidden address,
even when its hostname resolves differently between approval and dispatch.
The same shared transport protects configured provider JSON requests.

The implementation now checks every resolver answer before TCP connection,
normalizes IPv4/IPv6 representations, rejects a mixed answer set if any address
is unsafe, and compares the complete normalized set with the approved lease.
The lease expires after 30 seconds, including time spent resolving. No hostname
is supplied to the TCP connector: it receives one validated numeric address.
The connected peer is checked before TLS, which still verifies the original
hostname and certificate chain. A later DNS change cannot redirect that socket.

The public-web policy rejects non-global, private, loopback, link-local,
multicast, reserved and unspecified addresses, including carrier-grade NAT.
It explicitly excludes IPv6 mapped, translation, tunnelling, site-local and
protocol/documentation ranges whose classifications can differ between Python
versions. These are conservative exclusions, including some globally reachable
special-purpose addresses. They are not a general-purpose network client policy.
Ambiguous authorities, empty userinfo and port zero are rejected before lookup.

There is no Happy Eyeballs race, address fallback, redirect following, environment
proxy or automatic retry. If the selected address is unavailable, the request
fails closed. The existing output, identity, schema, audit and taint boundaries
continue to apply on `/mcp`; failure never falls back to the upstream MCP fetch.

## Verification matrix

- Local deterministic cases: special-use and translated IPv4/IPv6, mixed answers,
  normalized/reordered answers, altered/expired leases, DNS changes before TCP,
  mismatched peer closure before TLS, numeric connection failure and actual
  gateway denial before upstream execution.
- Staging real-network cases: actual system resolver, TCP and hostname-verified
  TLS over IPv4 and native IPv6 through `/mcp`; a legitimate dual-stack hostname;
  failed selected address without fallback; mixed public/private answers;
  decimal/hex/octal/short loopback names; rebinding before dispatch and after the
  final DNS check. A real loopback TCP listener detects forbidden connections.
- Regression boundary: TLS trust/hostname failures, redirects, content bounds,
  real Redis concurrency, persistence and outage behavior.

Staging uses a disposable Docker network namespace with `--network none`.
Synthetic public addresses exist only on that namespace's loopback. There is
no Internet route, host networking, customer data or production execution.
The runner verifies the image's source-bundle digest before network tests.

Results are recorded in `PHASE09_DNS_REBINDING_EVIDENCE.json`:

- 48 Phase 9 cases; 97 combined fetch/adapter/transport cases passed locally.
- Full local regression: 497 passed, 119 warnings, 37.35 seconds.
- Full isolated staging regression: 497 passed, 4 warnings, 35.60 seconds.
  SSM command: `a59bffcd-1306-4170-8d2b-9eae7026536e`.
- Real network/storage boundary: 19 passed, 1 warning, 12.26 seconds.
  SSM command: `d7f7d711-69e4-4ccc-af7a-ac544fb75d84`.
- Both staging runs used the same 94-file bundle with SHA-256
  `3991a8e0c94c86bb86626df89b56bed5f3f363dc77cb7eedc58006b150e4878e`.

Warnings are dependency deprecations/settings and intentional short-key negative
test fixtures; neither full regression run had failures or skipped tests.
The local run required no SQLAlchemy accelerator workaround.

## Scope and acceptance limits

This closes the tested EvilGum Python fetch/dispatch boundary. It does not patch
Node.js fetch implementations, external MCP servers that perform their own
requests, direct tools bypassing EvilGum, or a compromised host/router. Private
enterprise endpoints require a separate reviewed adapter, not a relaxed public
fetch policy. A real customer hostname/workflow and its deployment egress rules
remain deployment acceptance checks. Hosts-file changes exercise the real
system resolver; they are not an authoritative DNS-server, cache or DNSSEC test.

Synchronous system DNS resolution is not forcibly interruptible by the transport
timer. An over-age lease is denied when resolution returns; these tests do not
establish a hard wall-clock DNS availability guarantee. Bounded asynchronous DNS
would be a separate availability improvement.

No production deployment is part of this phase. KOMPLY and Academy receive only
the explicitly allowed before/after read-only EC2 metadata checks.

References: [Python address classification](https://docs.python.org/3/library/ipaddress.html),
[IANA IPv6 special-purpose ranges](https://www.iana.org/assignments/iana-ipv6-special-registry),
[OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
