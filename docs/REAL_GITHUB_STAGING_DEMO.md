# Real GitHub MCP staging validation — 29 October 2026

Dedicated staging instance: `i-0cd9d294751160b6d`, account 183863150750,
eu-north-1. Repository: `Iffi-crux/evilgum-workflow-validation-20261011`.

SSM command `1dd39f79-a6e0-42f7-8319-0c3f9e2fa4f3` succeeded. The official
MCP SDK connected over localhost HTTP to the EvilGum gateway, which connected
to the GitHub adapter with mandatory signed mediation. Separate repository-scoped
read/write credentials accessed real GitHub. The test confirmed:

- issue listing succeeded;
- issue creation without a required approval was denied and no matching issue
  was present at the independent check;
- the exact approved action created one issue, independently observed as
  https://github.com/Iffi-crux/evilgum-workflow-validation-20261011/issues/7;
- the rejected and completed runtime outcomes were separately checked.

Earlier development runs created test issues #5 and #6; they were not deleted.
Those runs exposed a null JSON-RPC error ID and a verification bug that selected
the rejected intent. The gateway ID was corrected and its 17 runtime tests passed
locally. The staging test mounted the corrected proxy file over the previously
verified staging image; it was not deployed to production.

The test was a short-lived staging container with real GitHub, actual gateway and
adapter code and the official SDK. The harness uses test identities, in-memory
audit and fakeredis. It is not a permanently running interactive demo or proof
of a production deployment, complete enterprise readiness or staging TLS.
The temporary encrypted S3 token objects were removed; the staging script
removed its local token files on exit. Private workstation copies remain.

The earlier complete staging regression command
`44a9f850-3a8a-4bba-b90a-b264908048f1` passed 854 tests before the small
error-ID fix. It used synthetic providers and a network-isolated container.
Phase 10's detector quality gate remains failed.
