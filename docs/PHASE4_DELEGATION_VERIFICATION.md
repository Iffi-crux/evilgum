# Phase 4 verification — delegation and workload identity

Status: implemented and verified locally; not connected to a live identity provider.

Delegation tokens are signed, tenant-bound, expiring, depth-bounded, and capability-attenuating. A child can only receive an exact subset of its parent's capabilities and cannot outlive the parent. Verification walks the full chain. Revoking an ancestor invalidates every descendant.

Local acceptance covers valid multi-hop attenuation, privilege expansion, forgery, expiry, missing parents, and ancestor emergency revocation.
