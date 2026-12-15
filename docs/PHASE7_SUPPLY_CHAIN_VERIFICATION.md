# Phase 7 verification — tool supply-chain integrity

Status: standalone module, not integrated with gateway deployment or artifact loading. Durable version floors now survive restarts and use a transaction for concurrent updates when a database path is supplied. Release signing infrastructure is not configured.

EvilGum can verify Ed25519-signed tool-server manifests, trusted signer identity, exact artifact SHA-256, monotonic manifest version, and rollback refusal. A project-configuration scanner flags executable lifecycle/shell patterns before project trust is granted.

Local acceptance covers a valid artifact, artifact replacement under an unchanged declaration, forged/untrusted signing, rollback, malicious project configuration, and benign remote-server configuration.
