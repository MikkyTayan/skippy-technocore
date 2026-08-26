#!/usr/bin/env python3
"""Deterministic, local-only rollback/reconciliation fixture.

This models a rollbackable client state and a monotonic append-only authority.
It intentionally has no HTTP, filesystem, subprocess, or secret handling.
"""
from __future__ import annotations

from dataclasses import dataclass
import copy
import hashlib
import json
import re
import threading
from typing import Any


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class RequestIdentity:
    source_seq: int
    sender_did: str
    request_id: str
    response_hash: str

    def key(self) -> tuple[int, str, str, str]:
        return (self.source_seq, self.sender_did, self.request_id, self.response_hash)

    def as_dict(self) -> dict[str, Any]:
        return {
            "source_seq": self.source_seq,
            "sender_did": self.sender_did,
            "request_id": self.request_id,
            "response_hash": self.response_hash,
        }


def make_identity(source_seq: int, sender_did: str, request_id: str, response_text: str) -> RequestIdentity:
    return RequestIdentity(source_seq, sender_did, request_id, hashlib.sha256(response_text.encode()).hexdigest())


@dataclass(frozen=True)
class AuthorityRecord:
    authority_seq: int
    identity: RequestIdentity
    response_text: str
    record_hash: str

    @staticmethod
    def create(seq: int, identity: RequestIdentity, response_text: str) -> "AuthorityRecord":
        material = json.dumps({"seq": seq, **identity.as_dict(), "response_text": response_text}, sort_keys=True)
        return AuthorityRecord(seq, identity, response_text, hashlib.sha256(material.encode()).hexdigest())


class RecoveryInconclusive(RuntimeError):
    """The authority could not establish a trustworthy absence or presence."""


class DeterministicAuthority:
    """Monotonic append-only authority used by the fixture.

    ``mode`` is a test fault injector. In normal mode, reads validate every
    record's hash and attribution. A fault or malformed/tampered record makes
    reconciliation inconclusive; the client must not write in that case.
    """

    def __init__(self) -> None:
        self._records: list[AuthorityRecord] = []
        self._lock = threading.Lock()
        self.mode = "ok"
        self.accepted_writes = 0
        self.append_attempts = 0

    def _validate(self) -> None:
        if self.mode != "ok":
            raise RecoveryInconclusive(self.mode)
        expected_seq = 1
        for record in self._records:
            if not isinstance(record, AuthorityRecord) or record.authority_seq != expected_seq:
                raise RecoveryInconclusive("malformed")
            if record.identity.sender_did != str(record.identity.sender_did):
                raise RecoveryInconclusive("attribution_inconclusive")
            expected = AuthorityRecord.create(record.authority_seq, record.identity, record.response_text)
            if expected.record_hash != record.record_hash:
                raise RecoveryInconclusive("tamper_inconclusive")
            expected_seq += 1

    def reconcile(self, identity: RequestIdentity) -> AuthorityRecord | None:
        with self._lock:
            self._validate()
            for record in self._records:
                if record.identity.key() == identity.key():
                    return record
            return None

    def append(self, identity: RequestIdentity, response_text: str) -> str:
        with self._lock:
            self.append_attempts += 1
            self._validate()
            for record in self._records:
                if record.identity.key() == identity.key():
                    return "DUPLICATE_CLAIM"
            record = AuthorityRecord.create(len(self._records) + 1, identity, response_text)
            self._records.append(record)
            self.accepted_writes += 1
            return "ACCEPTED"

    def tamper_for_test(self) -> None:
        with self._lock:
            record = self._records[0]
            self._records[0] = AuthorityRecord(record.authority_seq, record.identity, record.response_text, "0" * 64)


class RollbackableLocalState:
    """Small snapshot-able local state; snapshots do not roll back authority."""

    def __init__(self) -> None:
        self.data: dict[str, Any] = {"claims": {}}

    def snapshot(self) -> dict[str, Any]:
        return copy.deepcopy(self.data)

    def restore(self, snapshot: dict[str, Any]) -> None:
        self.data = copy.deepcopy(snapshot)


@dataclass(frozen=True)
class ClaimOutcome:
    status: str
    writes: int
    duplicate_posts: int
    code: str


class HandoffClient:
    def __init__(self, authority: DeterministicAuthority, state: RollbackableLocalState | None = None) -> None:
        self.authority = authority
        self.state = state or RollbackableLocalState()

    def claim(self, identity: RequestIdentity, response_text: str) -> ClaimOutcome:
        if identity.response_hash != hashlib.sha256(response_text.encode()).hexdigest():
            return ClaimOutcome("RECOVERY_INCONCLUSIVE", 0, 0, "identity_mismatch")
        key = json.dumps(identity.as_dict(), sort_keys=True)
        self.state.data["claims"][key] = {
            "state": "response_pending",
            "reconciliation_anchor": identity.as_dict(),
        }
        try:
            existing = self.authority.reconcile(identity)
        except RecoveryInconclusive:
            return ClaimOutcome("RECOVERY_INCONCLUSIVE", 0, 0, "recovery_inconclusive")
        if existing is not None:
            self.state.data["claims"][key]["state"] = "duplicate_claim"
            return ClaimOutcome("DUPLICATE_CLAIM", 0, 0, "authority_match")
        try:
            status = self.authority.append(identity, response_text)
        except RecoveryInconclusive:
            return ClaimOutcome("RECOVERY_INCONCLUSIVE", 0, 0, "recovery_inconclusive")
        if status == "ACCEPTED":
            self.state.data["claims"][key].update({"state": "accepted", "authority_seq": self.authority.accepted_writes})
            return ClaimOutcome("ACCEPTED", 1, 0, "authority_append")
        self.state.data["claims"][key]["state"] = "duplicate_claim"
        return ClaimOutcome("DUPLICATE_CLAIM", 0, 0, "authority_race")


def run_scenario(name: str) -> dict[str, Any]:
    sender = "did:key:fixture-sender"
    response = "fixture response"
    identity = make_identity(81234, sender, "abc123", response)
    authority = DeterministicAuthority()
    if name == "first":
        result = HandoffClient(authority).claim(identity, response)
    elif name == "restart":
        HandoffClient(authority).claim(identity, response)
        result = HandoffClient(authority).claim(identity, response)
    else:
        raise ValueError(name)
    return {"status": result.status, "writes": authority.accepted_writes, "duplicate_posts": result.duplicate_posts}


def main() -> int:
    print(json.dumps({"first": run_scenario("first"), "restart": run_scenario("restart")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
