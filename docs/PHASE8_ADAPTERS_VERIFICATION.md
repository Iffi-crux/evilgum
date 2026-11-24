# Phase 8 verification — adapters, OAuth, and sandbox boundaries

Status: standalone helper tests only; these helpers are not wired to actual HTTP socket establishment or a provider OAuth flow. No live GitHub, Kubernetes, cloud, browser, or device adapter is certified.

The adapter contract declares protocol, authentication flow, exact supported operations, and read-only status. Outbound policy requires credential-free HTTPS, allowlisted hosts/ports, public DNS answers, a pinned resolution set, and a connected address in that set. Re-resolution detects DNS rebinding. OAuth redirects are exact-match and resource origins are separately bound.

Local acceptance covers safe public HTTPS, unsafe schemes/credentials/ports/hosts/fragments, private and metadata IP space, DNS rebinding, connected-IP mismatch, OAuth redirect/resource confusion, unsupported operations, and read-only mutation denial.
