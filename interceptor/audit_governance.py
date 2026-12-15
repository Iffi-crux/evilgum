"""Tenant-scoped, signed audit evidence exports with retention semantics."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


DOMAIN = b"evilgum-audit-evidence-v1\0"


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


class ImmutableEvidenceStore:
    """Local contract test for a write-once evidence destination.

    Production should map the same put contract to independently administered
    object-lock storage. Existing objects are never replaced and unexpired
    evidence cannot be removed through this interface.
    """
    def __init__(self, directory: str | Path, clock=time.time):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.clock = clock

    def put(self, key: str, content: bytes, retain_until: int) -> None:
        if not isinstance(key, str) or not key or "/" in key or "\\" in key:
            raise ValueError("invalid evidence key")
        if type(retain_until) is not int or retain_until <= int(self.clock()):
            raise ValueError("evidence retention must be in the future")
        target = self.directory / key
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            metadata = self.directory / (key + ".retention")
            meta_fd = os.open(metadata, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(meta_fd, "w", encoding="ascii") as stream:
                stream.write(str(retain_until))
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            try: target.unlink()
            except FileNotFoundError: pass
            raise


class S3ObjectLockEvidenceStore:
    """External evidence sink requiring verified S3 Object Lock compliance mode."""
    def __init__(self, bucket: str, *, prefix="audit/", client=None):
        if not isinstance(bucket, str) or not bucket or len(bucket) > 255:
            raise ValueError("audit evidence bucket required")
        if not isinstance(prefix, str) or prefix.startswith("/") or ".." in prefix:
            raise ValueError("invalid audit evidence prefix")
        if prefix and not prefix.endswith("/"):
            prefix += "/"
        if client is None:
            import boto3
            client = boto3.client("s3")
        self.bucket, self.prefix, self.client = bucket, prefix, client

    def put(self, key: str, content: bytes, retain_until: int) -> None:
        if not isinstance(key, str) or not key or "/" in key or "\\" in key:
            raise ValueError("invalid evidence key")
        object_key = self.prefix + key
        until = datetime.fromtimestamp(retain_until, timezone.utc)
        self.client.put_object(
            Bucket=self.bucket, Key=object_key, Body=content,
            ContentType="application/json", ServerSideEncryption="AES256",
            ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until,
        )
        head = self.client.head_object(Bucket=self.bucket, Key=object_key)
        actual_until = head.get("ObjectLockRetainUntilDate")
        if (head.get("ServerSideEncryption") != "AES256"
                or head.get("ObjectLockMode") != "COMPLIANCE"
                or actual_until is None
                or int(actual_until.timestamp()) < retain_until):
            raise RuntimeError("S3 evidence retention verification failed")


class AuditGovernance:
    def __init__(self, audit, private_key: Ed25519PrivateKey, key_id: str,
                 retention_days: int, sink=None, clock=time.time):
        if not isinstance(key_id, str) or not key_id or len(key_id) > 128:
            raise ValueError("audit evidence key id required")
        if type(retention_days) is not int or not 1 <= retention_days <= 3650:
            raise ValueError("audit retention must be 1..3650 days")
        self.audit, self.private_key, self.key_id = audit, private_key, key_id
        self.retention_days, self.sink, self.clock = retention_days, sink, clock

    def export(self, tenant: str, *, after_seq: int = -1, limit: int = 500,
               outcomes: list[str] | None = None) -> dict:
        if not isinstance(tenant, str) or not tenant or len(tenant) > 512:
            raise ValueError("invalid tenant")
        if type(after_seq) is not int or after_seq < -1:
            raise ValueError("after_seq must be an integer >= -1")
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("limit must be 1..1000")
        if outcomes is not None and (not isinstance(outcomes, list) or len(outcomes) > 32
                or not all(isinstance(x, str) and 0 < len(x) <= 128 for x in outcomes)):
            raise ValueError("invalid outcome filter")
        snapshot = self.audit.snapshot()
        allowed_outcomes = set(outcomes or [])
        matching = []
        for record in snapshot["records"]:
            event = record.get("event", {})
            if event.get("tenant") != tenant or record["seq"] <= after_seq:
                continue
            if allowed_outcomes and event.get("outcome") not in allowed_outcomes:
                continue
            matching.append(record)
            if len(matching) == limit:
                break
        now = int(self.clock())
        payload = {
            "version": 1,
            "tenant": tenant,
            "created_at": now,
            "retain_until": now + self.retention_days * 86400,
            "query": {"after_seq": after_seq, "limit": limit,
                      "outcomes": sorted(allowed_outcomes)},
            "source": snapshot["verification"],
            "records": matching,
            "next_after_seq": matching[-1]["seq"] if matching else after_seq,
        }
        encoded = canonical(payload)
        envelope = {
            "key_id": self.key_id,
            "payload": base64.urlsafe_b64encode(encoded).decode(),
            "signature": base64.urlsafe_b64encode(
                self.private_key.sign(DOMAIN + encoded)).decode(),
        }
        digest = hashlib.sha256(canonical(envelope)).hexdigest()
        envelope["evidence_id"] = digest
        if self.sink is not None:
            self.sink.put(digest + ".json", canonical(envelope), payload["retain_until"])
        return envelope

    @staticmethod
    def verify(envelope: dict, public_key: Ed25519PublicKey) -> dict:
        encoded = base64.urlsafe_b64decode(envelope["payload"])
        public_key.verify(base64.urlsafe_b64decode(envelope["signature"]), DOMAIN + encoded)
        unsigned = {k: envelope[k] for k in ("key_id", "payload", "signature")}
        expected = hashlib.sha256(canonical(unsigned)).hexdigest()
        if envelope.get("evidence_id") != expected:
            raise ValueError("audit evidence id mismatch")
        payload = json.loads(encoded)
        if payload.get("version") != 1 or payload.get("retain_until", 0) <= payload.get("created_at", 0):
            raise ValueError("invalid audit evidence payload")
        return payload
