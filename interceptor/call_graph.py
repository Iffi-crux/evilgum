"""Tamper-evident, tenant-scoped action lineage for protected tool calls."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sqlite3
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from interceptor import group_commit
from interceptor.security_storage import ClosingConnection


DOMAIN = b"evilgum-call-graph-v1\0"
ZERO = "0" * 64
KINDS = {"identity", "policy", "approval", "delegation", "intent",
         "provider_receipt", "outcome"}


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class CallGraph:
    def __init__(self, path, private_key: Ed25519PrivateKey, key_id: str, clock=time.time):
        if not isinstance(key_id, str) or not key_id or len(key_id) > 128:
            raise ValueError("call graph key id required")
        self.path, self.private_key, self.key_id, self.clock = str(path), private_key, key_id, clock
        with self._db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS call_graph_events(
              seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
              intent_id TEXT NOT NULL, tenant TEXT NOT NULL, kind TEXT NOT NULL,
              payload TEXT NOT NULL, parents TEXT NOT NULL, created INTEGER NOT NULL,
              previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS call_graph_intent ON call_graph_events(tenant,intent_id,seq);
            """)

    def _db(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None, factory=ClosingConnection)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def append(self, intent_id: str, tenant: str, kind: str, payload: dict, parents=()) -> str:
        if kind not in KINDS or not all(isinstance(x, str) and x for x in (intent_id, tenant)):
            raise ValueError("invalid call graph event")
        if not isinstance(payload, dict):
            raise ValueError("call graph payload must be an object")
        parent_ids = sorted(set(parents))
        event_id, created = str(uuid.uuid4()), int(self.clock())

        def write(db):
            # Runs inside the shared transaction, after every write queued before it,
            # so the previous hash is the chain head at commit time.
            previous = db.execute(
                "SELECT event_hash FROM call_graph_events WHERE tenant=? AND intent_id=? ORDER BY seq DESC LIMIT 1",
                (tenant, intent_id)).fetchone()
            previous_hash = previous[0] if previous else ZERO
            if parent_ids:
                rows = db.execute(
                    "SELECT event_id FROM call_graph_events WHERE tenant=? AND intent_id=? AND event_id IN (%s)" %
                    ",".join("?" for _ in parent_ids), (tenant, intent_id, *parent_ids)).fetchall()
                if {r[0] for r in rows} != set(parent_ids):
                    raise ValueError("call graph parent is missing or cross-tenant")
            body = {"event_id": event_id, "intent_id": intent_id, "tenant": tenant,
                    "kind": kind, "payload": payload, "parents": parent_ids,
                    "created": created, "previous_hash": previous_hash}
            event_hash = hashlib.sha256(canonical(body)).hexdigest()
            db.execute("INSERT INTO call_graph_events(event_id,intent_id,tenant,kind,payload,parents,created,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?,?)",
                       (event_id, intent_id, tenant, kind, json.dumps(payload, sort_keys=True, separators=(",", ":")),
                        json.dumps(parent_ids, separators=(",", ":")), created, previous_hash, event_hash))
            return event_id

        return group_commit.run(self.path, write)

    def _events(self, tenant: str, intent_id: str) -> list[dict]:
        with self._db() as db:
            rows = db.execute("SELECT event_id,intent_id,tenant,kind,payload,parents,created,previous_hash,event_hash FROM call_graph_events WHERE tenant=? AND intent_id=? ORDER BY seq",
                              (tenant, intent_id)).fetchall()
        names = ("event_id", "intent_id", "tenant", "kind", "payload", "parents", "created", "previous_hash", "event_hash")
        events = [dict(zip(names, row)) for row in rows]
        for event in events:
            event["payload"], event["parents"] = json.loads(event["payload"]), json.loads(event["parents"])
        return events

    @staticmethod
    def verify_events(events: list[dict], *, tenant: str, intent_id: str) -> dict:
        previous, known, kinds, by_id = ZERO, set(), [], {}
        for event in events:
            if event.get("tenant") != tenant or event.get("intent_id") != intent_id:
                raise ValueError("call graph scope mismatch")
            body = {k: event[k] for k in ("event_id", "intent_id", "tenant", "kind", "payload", "parents", "created", "previous_hash")}
            if event["kind"] not in KINDS or event["previous_hash"] != previous:
                raise ValueError("call graph chain invalid")
            if not set(event["parents"]).issubset(known):
                raise ValueError("call graph parent invalid")
            expected = hashlib.sha256(canonical(body)).hexdigest()
            if not hmac.compare_digest(expected, event["event_hash"]):
                raise ValueError("call graph event tampered")
            previous, known = event["event_hash"], known | {event["event_id"]}
            kinds.append(event["kind"])
            by_id[event["event_id"]] = event
        grouped = {kind: [e for e in events if e["kind"] == kind] for kind in KINDS}
        if any(len(grouped[kind]) != 1 for kind in ("identity", "policy", "intent")):
            raise ValueError("call graph has ambiguous authorization lineage")
        identity, policy, intent = (grouped[k][0] for k in ("identity", "policy", "intent"))
        if policy["parents"] != [identity["event_id"]]:
            raise ValueError("policy is not linked to identity")
        required = {"identity", "policy", "intent", "provider_receipt", "outcome"}
        flags = intent["payload"]
        expected_intent_parents = {policy["event_id"]}
        if flags.get("approval_required"):
            required.add("approval")
            if len(grouped["approval"]) != 1 or grouped["approval"][0]["parents"] != [policy["event_id"]]:
                raise ValueError("approval lineage is incomplete")
            expected_intent_parents.add(grouped["approval"][0]["event_id"])
        elif grouped["approval"]:
            raise ValueError("unexpected approval lineage")
        if flags.get("delegation_required"):
            required.add("delegation")
            if len(grouped["delegation"]) != 1 or grouped["delegation"][0]["parents"] != [identity["event_id"]]:
                raise ValueError("delegation lineage is incomplete")
            delegation = grouped["delegation"][0]
            chain = delegation["payload"].get("actor_chain")
            if (not isinstance(chain, list) or not chain
                    or len(chain) != delegation["payload"].get("depth", -1) + 1):
                raise ValueError("delegation actor chain is incomplete")
            for index, actor in enumerate(chain):
                expected_parent = None if index == 0 else chain[index - 1].get("delegation_id")
                if (not isinstance(actor, dict)
                        or actor.get("depth") != index
                        or actor.get("parent_id") != expected_parent
                        or not all(isinstance(actor.get(key), str) and actor[key]
                                   for key in ("delegation_id", "subject", "session_digest", "capability_digest"))):
                    raise ValueError("delegation actor chain is invalid")
            leaf = chain[-1]
            if (leaf["delegation_id"] != delegation["payload"].get("delegation_id")
                    or leaf["parent_id"] != delegation["payload"].get("parent_id")):
                raise ValueError("delegation leaf does not match actor chain")
            expected_intent_parents.add(delegation["event_id"])
        elif grouped["delegation"]:
            raise ValueError("unexpected delegation lineage")
        if set(intent["parents"]) != expected_intent_parents:
            raise ValueError("intent authorization edges are incomplete")
        for receipt in grouped["provider_receipt"]:
            if receipt["parents"] != [intent["event_id"]]:
                raise ValueError("provider receipt is not linked to intent")
        for outcome in grouped["outcome"]:
            if len(outcome["parents"]) != 1 or by_id[outcome["parents"][0]]["kind"] not in {"intent", "provider_receipt"}:
                raise ValueError("outcome lineage is invalid")
        missing = sorted(required - set(kinds))
        final = next((e["payload"].get("state") for e in reversed(events) if e["kind"] == "outcome"), None)
        terminal = final in {"COMPLETED", "REJECTED", "ROLLED_BACK"}
        matching_receipt = any(e["payload"].get("state") == final for e in grouped["provider_receipt"])
        complete = not missing and terminal and matching_receipt
        return {"complete": complete, "missing": missing, "final_state": final,
                "event_count": len(events), "head_hash": previous}

    def export(self, tenant: str, intent_id: str) -> dict:
        events = self._events(tenant, intent_id)
        if not events:
            raise ValueError("call graph not found")
        verification = self.verify_events(events, tenant=tenant, intent_id=intent_id)
        payload = {"version": 1, "tenant": tenant, "intent_id": intent_id,
                   "created_at": int(self.clock()), "verification": verification, "events": events}
        encoded = canonical(payload)
        return {"key_id": self.key_id, "payload": base64.urlsafe_b64encode(encoded).decode(),
                "signature": base64.urlsafe_b64encode(self.private_key.sign(DOMAIN + encoded)).decode()}

    @staticmethod
    def verify(envelope: dict, public_key: Ed25519PublicKey) -> dict:
        if set(envelope) != {"key_id", "payload", "signature"}:
            raise ValueError("invalid call graph envelope")
        encoded = base64.b64decode(envelope["payload"], altchars=b"-_", validate=True)
        public_key.verify(base64.b64decode(envelope["signature"], altchars=b"-_", validate=True), DOMAIN + encoded)
        payload = json.loads(encoded)
        if payload.get("version") != 1:
            raise ValueError("invalid call graph version")
        result = CallGraph.verify_events(payload["events"], tenant=payload["tenant"], intent_id=payload["intent_id"])
        if result != payload.get("verification"):
            raise ValueError("call graph verification result changed")
        return payload
