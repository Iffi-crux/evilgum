"""Independent Effect Verification and Reconciliation (ASK-006).

Inspects authoritative destination provider state out-of-band to verify
whether a requested side-effect was actually executed or prevented,
reconciling ambiguous timeouts and detecting gateway/adapter divergence.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional, Protocol


class EffectVerificationError(Exception):
    """Base error for effect verification failures."""


class EffectDivergenceError(EffectVerificationError):
    """Raised when destination state contradicts gateway/receipt claims."""


class EffectOracle(Protocol):
    def inspect_effect(self, tenant: str, coordinates: Dict[str, Any]) -> Dict[str, Any]:
        """Independently read authoritative destination state for this intent.

        Must return a dict containing at minimum:
        {
            "observed": bool,
            "destination_id": Optional[str],
            "committed_state": Optional[dict],
            "observed_at": int,
        }
        """
        ...


@dataclass(frozen=True)
class ReconciliationResult:
    status: str
    intent_id: str
    provider: str
    observed: bool
    detail: Dict[str, Any]


class InMemoryEffectOracle:
    """In-memory reference oracle tracking destination committed objects."""

    def __init__(self, clock=time.time):
        self.committed: Dict[str, Dict[str, Any]] = {}
        self.clock = clock

    def record_commit(self, destination_id: str, tenant: str, data: dict) -> None:
        self.committed[destination_id] = {
            "tenant": tenant,
            "data": data,
            "committed_at": int(self.clock()),
        }

    def inspect_effect(self, tenant: str, coordinates: Dict[str, Any]) -> Dict[str, Any]:
        target = coordinates.get("arguments", {})
        now = int(self.clock())
        for dest_id, record in self.committed.items():
            if record["tenant"] == tenant and all(
                record["data"].get(k) == v for k, v in target.items()
            ):
                return {
                    "observed": True,
                    "destination_id": dest_id,
                    "committed_state": record["data"],
                    "observed_at": now,
                }
        return {
            "observed": False,
            "destination_id": None,
            "committed_state": None,
            "observed_at": now,
        }


class SQLiteEffectOracle:
    """Oracle that inspects a destination SQLite database."""

    def __init__(self, db_path: str, table: str, filter_col: str, clock=time.time):
        self.db_path = str(db_path)
        self.table = table
        self.filter_col = filter_col
        self.clock = clock

    def inspect_effect(self, tenant: str, coordinates: Dict[str, Any]) -> Dict[str, Any]:
        import sqlite3
        now = int(self.clock())
        target_val = coordinates.get("arguments", {}).get(self.filter_col)
        if target_val is None:
            return {"observed": False, "destination_id": None, "committed_state": None, "observed_at": now}
        with sqlite3.connect(self.db_path) as db:
            query = f"SELECT rowid, * FROM {self.table} WHERE tenant=? AND {self.filter_col}=?"
            try:
                row = db.execute(query, (tenant, str(target_val))).fetchone()
                if row is not None:
                    return {
                        "observed": True,
                        "destination_id": str(row[0]),
                        "committed_state": {self.filter_col: target_val},
                        "observed_at": now,
                    }
            except sqlite3.OperationalError:
                pass
        return {"observed": False, "destination_id": None, "committed_state": None, "observed_at": now}



class EffectReconciler:
    def __init__(
        self,
        outcomes: Any,
        receipt_verifier: Any = None,
        audit: Optional[Callable[[Dict[str, Any]], None]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.outcomes = outcomes
        self.receipt_verifier = receipt_verifier
        self.audit = audit
        self.clock = clock
        self.oracles: Dict[str, EffectOracle] = {}

    def register_oracle(self, provider: str, oracle: EffectOracle) -> None:
        self.oracles[provider] = oracle

    def reconcile_intent(
        self, intent_id: str, *, receipt: Optional[str] = None
    ) -> ReconciliationResult:
        intent = self.outcomes.get(intent_id)
        if intent is None:
            raise ValueError(f"unknown intent '{intent_id}'")

        try:
            coords = json.loads(intent["coordinates"])
        except Exception as exc:
            raise ValueError("invalid intent coordinates") from exc

        provider = coords.get("provider")
        if not provider or provider not in self.oracles:
            raise ValueError(f"no effect oracle registered for provider '{provider}'")

        oracle = self.oracles[provider]
        destination_state = oracle.inspect_effect(intent["tenant"], coords)
        observed = bool(destination_state.get("observed", False))

        verified_receipt = None
        receipt_state = None
        if receipt is not None:
            if self.receipt_verifier is None:
                raise ValueError("provider receipt verifier not configured")
            verified_receipt = self.receipt_verifier.verify(receipt, intent)
            receipt_state = verified_receipt.get("state")

        current_state = intent["state"]
        now = int(self.clock())
        event_id = str(uuid.uuid4())

        # 1. Denied or Rejected Intent
        if current_state in {"REJECTED", "ROLLED_BACK"}:
            if observed:
                # Critical security divergence: gateway reported block, but effect committed!
                status = "DIVERGENT_EFFECT"
                self._record_divergence(
                    intent_id,
                    provider,
                    "Gateway reported block, but side effect is present at destination",
                    destination_state,
                )
            else:
                status = "VERIFIED_PREVENTED"

        # 2. Ambiguous / In-flight Intent (INTENDED, ACCEPTED, UNKNOWN)
        elif current_state in {"INTENDED", "ACCEPTED", "UNKNOWN"}:
            if receipt_state == "COMPLETED":
                if observed:
                    self.outcomes.apply(
                        event_id,
                        intent_id,
                        "COMPLETED",
                        detail="reconciled_with_oracle",
                        provider_receipt=receipt,
                    )
                    status = "VERIFIED_EFFECT"
                else:
                    status = "DIVERGENT_EFFECT"
                    self._record_divergence(
                        intent_id,
                        provider,
                        "Receipt claimed COMPLETED, but side effect is absent at destination",
                        destination_state,
                    )
            elif receipt_state in {"REJECTED", "ROLLED_BACK"}:
                if observed:
                    status = "DIVERGENT_EFFECT"
                    self._record_divergence(
                        intent_id,
                        provider,
                        "Receipt claimed REJECTED, but side effect is present at destination",
                        destination_state,
                    )
                else:
                    self.outcomes.apply(
                        event_id,
                        intent_id,
                        receipt_state,
                        detail="reconciled_with_oracle",
                        provider_receipt=receipt,
                    )
                    status = "VERIFIED_PREVENTED"
            else:
                # No receipt provided (e.g. timeout / network abort)
                if observed:
                    # Ambiguous write completed at destination
                    self.outcomes.apply(
                        event_id,
                        intent_id,
                        "COMPLETED",
                        detail="reconciled_timeout_committed",
                    )
                    status = "RESOLVED_TIMEOUT_COMMITTED"
                else:
                    # Ambiguous write did not take effect
                    self.outcomes.apply(
                        event_id,
                        intent_id,
                        "REJECTED",
                        detail="reconciled_timeout_aborted",
                    )
                    status = "RESOLVED_TIMEOUT_ABORTED"

        # 3. Previously Completed Intent
        elif current_state == "COMPLETED":
            if observed:
                status = "VERIFIED_EFFECT"
            else:
                status = "DIVERGENT_EFFECT"
                self._record_divergence(
                    intent_id,
                    provider,
                    "Intent was marked COMPLETED, but side effect is missing at destination",
                    destination_state,
                )
        else:
            raise ValueError(f"unhandled intent state '{current_state}'")

        result = ReconciliationResult(
            status=status,
            intent_id=intent_id,
            provider=provider,
            observed=observed,
            detail=destination_state,
        )

        if self.audit is not None:
            self.audit({
                "outcome": "effect_reconciliation",
                "intent_id": intent_id,
                "tenant": intent["tenant"],
                "provider": provider,
                "status": status,
                "observed": observed,
                "destination_state": destination_state,
                "at": now,
            })

        return result

    def _record_divergence(
        self, intent_id: str, provider: str, reason: str, destination_state: dict
    ) -> None:
        if self.audit is not None:
            self.audit({
                "outcome": "effect_divergence_alert",
                "intent_id": intent_id,
                "provider": provider,
                "severity": "CRITICAL",
                "reason": reason,
                "destination_state": destination_state,
                "at": int(self.clock()),
            })
