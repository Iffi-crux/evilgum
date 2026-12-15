# Phase 2 verification — enforcement-path coverage

Status: implemented and verified locally; provider adapters are not deployed.

EvilGum can issue short-lived signed intent attestations containing tenant, agent, tool, action, resource digest, and policy version. A provider-side adapter or log importer verifies the marker and classifies observed calls as protected, bypassed, mismatched, or invalidly attested. Direct calls without a marker are therefore visible when provider observations are supplied.

The implementation deliberately does not claim that a gateway can discover calls it never sees without provider telemetry. Each production adapter must deliver provider events to this ledger.

Local acceptance covers a matching signed path, a direct unmediated call, coordinate tampering, forged and expired markers, and an incomplete-coverage report.
