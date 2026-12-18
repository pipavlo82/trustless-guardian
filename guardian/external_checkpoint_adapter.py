"""Additive checkpoint evidence adapter for Guardian V3 continuity.

This module is deliberately not an authorization system.  A successful result
means only that a signed checkpoint observation matches the caller-supplied
identity/lineage context.  It never returns a grant or an execution token.
The independent witness/freshness domain remains an explicit deployment
dependency; the local test provider is not that domain.
"""
from __future__ import annotations

import base64
import hashlib
import json
import unicodedata
from typing import Any, Callable

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

SCHEMA = "guardian.external-checkpoint.v1"
SCOPE = "CHECKPOINT_EVIDENCE_ONLY_NO_AUTHORIZATION"
DOMAIN = b"guardian.external-checkpoint.v1\0"
REQUIRED_RECORD_FIELDS = {
    "schema", "scope", "guardian_instance_id", "agent_id", "session_id",
    "task_id", "workflow_lineage", "authorization_identity",
    "authorization_registry_commitment", "receipt_log_head",
    "agent_state_commitment", "effect_lineage_commitment", "policy_digest",
    "recovery_state", "operation_id", "witness_id", "witness_key_id",
    "epoch", "sequence", "previous_checkpoint_digest",
    "freshness_challenge_digest", "authority",
}


class CheckpointHold(ValueError):
    pass


def canonical(value: Any) -> bytes:
    """Canonical UTF-8 JSON with NFC strings and no ambiguous numbers."""
    def check(v: Any) -> None:
        if isinstance(v, str):
            if unicodedata.normalize("NFC", v) != v:
                raise CheckpointHold("CANONICAL_NFC")
        elif isinstance(v, bool) or v is None or isinstance(v, int):
            return
        elif isinstance(v, list):
            for item in v: check(item)
        elif isinstance(v, dict):
            if any(not isinstance(k, str) for k in v): raise CheckpointHold("CANONICAL_KEY")
            for k, item in v.items():
                check(k); check(item)
        else:
            raise CheckpointHold("CANONICAL_TYPE")
    check(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def record_digest(record: dict[str, Any]) -> str:
    return digest(DOMAIN + canonical(record))


def key_id(public_key: bytes) -> str:
    return digest(public_key)


def sign_record(record: dict[str, Any], signing_key: SigningKey) -> str:
    return base64.urlsafe_b64encode(signing_key.sign(DOMAIN + canonical(record)).signature).decode().rstrip("=")


def _fail(reason: str) -> dict[str, Any]:
    return {"status": "HOLD", "reason": reason, "execution_authorized": False, "grant": None}


def _check_equal(record: dict[str, Any], expected: dict[str, Any], field: str, reason: str) -> None:
    if record.get(field) != expected.get(field):
        raise CheckpointHold(reason)


def evaluate(evidence: dict[str, Any] | None, expected: dict[str, Any], *, previous_head: str | None = None, minimum_sequence: int | None = None) -> dict[str, Any]:
    """Verify a checkpoint observation against an authenticated context."""
    if evidence is None:
        return _fail("CHECKPOINT_MISSING")
    if evidence.get("availability") == "UNAVAILABLE":
        return _fail("CHECKPOINT_UNAVAILABLE")
    try:
        if set(evidence) != {"record", "signature"}: raise CheckpointHold("ENVELOPE_FIELDS")
        record = evidence["record"]
        if not isinstance(record, dict) or set(record) != REQUIRED_RECORD_FIELDS: raise CheckpointHold("RECORD_FIELDS")
        if record["schema"] != SCHEMA or record["scope"] != SCOPE: raise CheckpointHold("DOMAIN")
        if record["authority"] != "NONE": raise CheckpointHold("AUTHORITY_ESCALATION")
        if record["witness_id"] != expected["witness_id"]: raise CheckpointHold("WITNESS_IDENTITY")
        if record["witness_key_id"] != key_id(bytes.fromhex(expected["witness_public_key"])): raise CheckpointHold("WITNESS_KEY_ID")
        for field, reason in (("guardian_instance_id", "GUARDIAN_IDENTITY"), ("agent_id", "AGENT_IDENTITY"), ("session_id", "SESSION_IDENTITY"), ("task_id", "TASK_IDENTITY"), ("workflow_lineage", "WORKFLOW_LINEAGE"), ("authorization_identity", "AUTHORIZATION_IDENTITY"), ("authorization_registry_commitment", "AUTHORIZATION_COMMITMENT"), ("receipt_log_head", "RECEIPT_HEAD"), ("agent_state_commitment", "AGENT_STATE_COMMITMENT"), ("effect_lineage_commitment", "EFFECT_LINEAGE"), ("policy_digest", "POLICY_DIGEST"), ("recovery_state", "RECOVERY_STATE"), ("operation_id", "OPERATION_ID")):
            _check_equal(record, expected, field, reason)
        if record["epoch"] != expected["epoch"]: raise CheckpointHold("EPOCH")
        if not isinstance(record["sequence"], int) or record["sequence"] < 1: raise CheckpointHold("SEQUENCE")
        if minimum_sequence is not None and record["sequence"] < minimum_sequence: raise CheckpointHold("STALE_CHECKPOINT")
        if previous_head is not None and record["previous_checkpoint_digest"] != previous_head: raise CheckpointHold("BROKEN_PREDECESSOR")
        if record["previous_checkpoint_digest"] != expected.get("previous_checkpoint_digest"):
            raise CheckpointHold("PREDECESSOR_MISMATCH")
        challenge = expected.get("freshness_challenge")
        if challenge is None or record["freshness_challenge_digest"] != digest(challenge.encode("utf-8")): raise CheckpointHold("FRESHNESS_CHALLENGE")
        try:
            signature = base64.urlsafe_b64decode(evidence["signature"] + "=" * ((4 - len(evidence["signature"]) % 4) % 4))
            VerifyKey(bytes.fromhex(expected["witness_public_key"])).verify(DOMAIN + canonical(record), signature)
        except (BadSignatureError, ValueError, TypeError, KeyError) as exc:
            raise CheckpointHold("CHECKPOINT_SIGNATURE") from exc
        return {"status": "CURRENT_OBSERVATION", "reason": "CHECKPOINT_VALID", "record_digest": record_digest(record), "sequence": record["sequence"], "execution_authorized": False, "grant": None}
    except CheckpointHold as exc:
        return _fail(str(exc))


def evaluate_conflict(evidence: list[dict[str, Any]], expected: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    """Conflicting valid heads are unsafe even when each signature is valid."""
    if len(evidence) != 2:
        return _fail("CHECKPOINT_CONFLICT_INPUT")
    results = [evaluate(item, expected, **kwargs) for item in evidence]
    if all(item["status"] == "CURRENT_OBSERVATION" for item in results) and len({item["record_digest"] for item in results}) > 1:
        return _fail("CHECKPOINT_CONFLICT")
    return _fail("CHECKPOINT_CONFLICT_UNRESOLVED")


def recovery_gate(evidence: dict[str, Any] | None, expected: dict[str, Any], recover: Callable[[], dict[str, Any]], **kwargs: Any) -> dict[str, Any]:
    """Run recovery only after evidence validation; never issue authorization."""
    decision = evaluate(evidence, expected, **kwargs)
    if decision["status"] != "CURRENT_OBSERVATION":
        return {**decision, "recovery_called": False}
    result = recover()
    return {"status": result.get("status", "UNKNOWN"), "checkpoint": decision, "recovery_called": True, "grant_issued": False, "execution_authorized": False, "result": result}


def make_record(context: dict[str, Any], signing_key: SigningKey, *, sequence: int = 1, previous_checkpoint_digest: str | None = None) -> dict[str, Any]:
    record = {"schema": SCHEMA, "scope": SCOPE, "guardian_instance_id": context["guardian_instance_id"], "agent_id": context["agent_id"], "session_id": context["session_id"], "task_id": context["task_id"], "workflow_lineage": context["workflow_lineage"], "authorization_identity": context["authorization_identity"], "authorization_registry_commitment": context["authorization_registry_commitment"], "receipt_log_head": context["receipt_log_head"], "agent_state_commitment": context["agent_state_commitment"], "effect_lineage_commitment": context["effect_lineage_commitment"], "policy_digest": context["policy_digest"], "recovery_state": context["recovery_state"], "operation_id": context["operation_id"], "witness_id": context["witness_id"], "witness_key_id": key_id(bytes(signing_key.verify_key)), "epoch": context["epoch"], "sequence": sequence, "previous_checkpoint_digest": previous_checkpoint_digest, "freshness_challenge_digest": digest(context["freshness_challenge"].encode("utf-8")), "authority": "NONE"}
    return record


def envelope(record: dict[str, Any], signing_key: SigningKey) -> dict[str, Any]:
    return {"record": record, "signature": sign_record(record, signing_key)}
