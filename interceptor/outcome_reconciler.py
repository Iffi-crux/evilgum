"""Scheduled reconciliation of overdue provider outcomes (EG-17).

The gateway runs ``run_forever`` from its lifespan whenever runtime security is
on. Each run looks at the intents ``OutcomeLedger.due`` returns:

* receipt-required intents past their deadline without a final state;
* any intent still INTENDED (no provider answer recorded, for example after a
  crash mid-dispatch) for ``OUTCOME_STALE_AFTER_SECONDS``.

For each one it first asks the optional evidence source for a provider-signed
receipt and verifies it against the exact intent. Verified evidence settles the
intent (COMPLETED, REJECTED or ROLLED_BACK). Otherwise the intent is recorded as
UNKNOWN, flagged once, audited (``outcome_overdue``) and alerted through the
gateway's existing alert hook and metrics.

The reconciler holds no provider client and has no dispatch path: an uncertain
side effect is never replayed, before or after a restart. Every audit record is
written before the state it describes changes, so an audit outage leaves the
intent due and the next run reports it again.
"""
from __future__ import annotations

import asyncio
import logging
import time

from interceptor.audit_schema import PROVIDER_OUTCOME_REASON_CODES
from interceptor.outcomes import TERMINAL, intent_tool

logger = logging.getLogger("gateway.outcomes")

INTERVAL_ENV = "OUTCOME_RECONCILE_INTERVAL_SECONDS"
STALE_ENV = "OUTCOME_STALE_AFTER_SECONDS"


def settings(environ) -> dict:
    """Validated schedule settings; a bad value refuses start-up (RuntimeError)."""
    def number(name, default, low, high):
        raw = environ.get(name, str(default))
        try:
            value = int(raw)
        except (TypeError, ValueError):
            raise RuntimeError("%s must be an integer %d..%d" % (name, low, high)) from None
        if not low <= value <= high:
            raise RuntimeError("%s must be an integer %d..%d" % (name, low, high))
        return value
    return {"interval": number(INTERVAL_ENV, 60, 10, 3600), "stale_after": number(STALE_ENV, 3600, 300, 7 * 86400)}


class OutcomeReconciler:
    def __init__(self, runtime, *, audit, evidence=None, stale_after=3600, clock=time.time, batch=500):
        # runtime: RuntimeSecurity (ledger, receipt verifier, signed call graph).
        # evidence: optional callable(intent) -> provider-signed receipt or None.
        self.runtime, self.audit, self.evidence = runtime, audit, evidence
        self.stale_after, self.clock, self.batch = stale_after, clock, batch

    def _record(self, outcome, intent, reason, **extra):
        if reason not in PROVIDER_OUTCOME_REASON_CODES:
            raise ValueError("untyped outcome reason")
        self.audit.append({"outcome": outcome, "tenant": intent["tenant"], "intent_id": intent["id"],
                           "tool": intent_tool(intent), "reason_code": reason, **extra})

    def _settle_with_evidence(self, intent) -> str:
        """'resolved', 'rejected' (evidence refused) or 'none'."""
        if self.evidence is None:
            return "none"
        try:
            receipt = self.evidence(intent)
        except Exception:
            logger.exception("Outcome evidence source failed")
            return "none"
        if receipt is None:
            return "none"
        verifier = self.runtime.receipt_verifier
        try:
            if verifier is None:
                raise ValueError("provider receipt trust is not configured")
            verified = verifier.verify(receipt, intent)
        except ValueError:
            self._record("outcome_evidence_rejected", intent, "evidence_rejected", prior_state=intent["state"])
            return "rejected"
        self._record("outcome_reconciled", intent, "signed_evidence", prior_state=intent["state"],
                     state=verified["state"])
        try:
            self.runtime.reconcile_receipt(intent["id"], receipt)
        except ValueError:
            self._record("outcome_evidence_rejected", intent, "evidence_rejected", prior_state=intent["state"])
            return "rejected"
        current = self.runtime.outcomes.get(intent["id"])
        return "resolved" if current is not None and current["state"] in TERMINAL else "none"

    def run_once(self) -> dict:
        ledger = self.runtime.outcomes
        result = {"overdue": [], "resolved": [], "evidence_rejected": []}
        for intent in ledger.due(self.stale_after, limit=self.batch):
            settled = self._settle_with_evidence(intent)
            if settled == "resolved":
                result["resolved"].append(intent["id"])
                continue
            if settled == "rejected":
                result["evidence_rejected"].append(intent["id"])
            reason = "receipt_overdue" if intent["receipt_required"] else "intent_stale"
            self._record("outcome_overdue", intent, reason, prior_state=intent["state"],
                         receipt_required=intent["receipt_required"])
            prior = ledger.mark_overdue(intent["id"], reason)
            if prior is None:
                continue                                  # resolved meanwhile by a receipt
            if prior != "UNKNOWN" and getattr(self.runtime, "call_graph", None) is not None:
                try:
                    self.runtime._record_outcome(intent["id"], "UNKNOWN")
                except Exception:
                    logger.exception("Call graph outcome for an overdue intent was not recorded")
            result["overdue"].append(intent["id"])
        return result


async def tick(reconciler, alert=None, metrics=None):
    """One scheduled run. Failures are logged and alerted, never raised into the loop."""
    try:
        result = await asyncio.to_thread(reconciler.run_once)
    except Exception as error:
        logger.exception("Outcome reconciliation failed")
        if alert is not None:
            await alert("OutcomeReconciliationFailed", type(error).__name__)
        return None
    overdue = result["overdue"]
    if overdue:
        logger.error("%d provider outcome(s) overdue; recorded as unknown", len(overdue))
        if metrics is not None:
            for _ in overdue:
                try:
                    metrics.decision("outcome_overdue")
                except Exception:
                    pass
        if alert is not None:
            await alert("ProviderOutcomeOverdue",
                        "%d intent(s) have no provider receipt by their deadline and are recorded as unknown. "
                        "Reconcile them with the provider; do not retry the actions automatically. Intents: %s"
                        % (len(overdue), ", ".join(overdue[:20])))
    return result


async def run_forever(reconciler, interval, alert=None, metrics=None):
    while True:
        await tick(reconciler, alert, metrics)
        await asyncio.sleep(interval)
