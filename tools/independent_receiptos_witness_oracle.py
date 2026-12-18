"""Independent oracle for the additive ReceiptOS/Witness v2 boundary.

It intentionally does not import guardian.receiptos_witness_v2 or Guardian
implementation helpers.  It verifies the sealed JSON graph with only the
canonical JSON, SHA-256 and Ed25519 primitives required by the protocol.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey


CHECKPOINT_DOMAIN = b"guardian.external-checkpoint.v2\0"
COMMIT_DOMAIN = b"guardian.external-witness.commit.role-separated.v2\0"
RECEIPT_DOMAIN = b"guardian.receipt-lineage.v2\0"
PACKET_SCHEMA = "receiptos.guardian-evidence.packet.v1"


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def digest(domain: bytes, value) -> str:
    return sha(domain + canonical(value))


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def effect_digest(resource: str, effect: bytes) -> str:
    raw = resource.encode("utf-8")
    return sha(b"guardian.v3.effect.v1\0" + len(raw).to_bytes(4, "big") + raw + len(effect).to_bytes(4, "big") + effect)


def result_digest(value: dict) -> str:
    return sha(b"guardian.v3.result.v1\0" + canonical(value))


def fail(reason: str):
    print(json.dumps({"status": "REFUTED", "reason": reason}, sort_keys=True))
    return 1


def check(path: str) -> int:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    packet = doc["packet"]
    witness = packet["witness"]
    checkpoint = witness["checkpoint"]
    record = checkpoint["record"]
    commit = witness["commit"]
    if packet.get("schema") != PACKET_SCHEMA:
        return fail("PACKET_SCHEMA")
    if packet.get("execution_authorized") is not False or packet.get("grant_issued") is not False or packet.get("grant") is not None:
        return fail("PACKET_AUTHORITY")
    if witness.get("execution_authorized") is not False or witness.get("grant_issued") is not False or witness.get("grant") is not None:
        return fail("WITNESS_AUTHORITY")
    if record.get("authority") != "NONE" or commit.get("authority") != "NONE":
        return fail("AUTHORITY_FIELD")
    if record.get("guardian_instance_id") != doc["guardian_instance_id"] or record.get("witness_id") != doc["witness_id"]:
        return fail("IDENTITY")
    if record.get("epoch") != doc["epoch"] or record.get("sequence") != 1:
        return fail("EPOCH_SEQUENCE")
    if record.get("previous_checkpoint_digest") != "0" * 64:
        return fail("PREDECESSOR")
    if record.get("freshness_challenge_digest") != sha(doc["challenge"].encode("utf-8")):
        return fail("CHALLENGE")
    guardian_key = VerifyKey(bytes.fromhex(doc["guardian_signer_public_key"]))
    witness_key = VerifyKey(bytes.fromhex(doc["witness_public_key"]))
    receipt_key = VerifyKey(bytes.fromhex(doc["receipt_public_key"]))
    try:
        guardian_key.verify(CHECKPOINT_DOMAIN + canonical(record), unb64(checkpoint["signature"]))
        expected_checkpoint = digest(CHECKPOINT_DOMAIN, record)
        if witness["checkpoint_digest"] != expected_checkpoint:
            return fail("CHECKPOINT_DIGEST")
        commit_body = {k: commit[k] for k in ("epoch", "sequence", "previous_commitment", "checkpoint_digest", "guardian_signer_key_id", "witness_key_id", "authority")}
        if commit["commit_digest"] != digest(COMMIT_DOMAIN, commit_body):
            return fail("COMMIT_DIGEST")
        witness_key.verify(COMMIT_DOMAIN + canonical(commit), unb64(witness["commit_signature"]))
        receipt_body = {k: v for k, v in doc["guardian_receipt"].items() if k != "signature"}
        receipt_key.verify(RECEIPT_DOMAIN + canonical(receipt_body), unb64(doc["guardian_receipt"]["signature"]))
    except (BadSignatureError, ValueError, TypeError, KeyError):
        return fail("SIGNATURE")
    effect = packet["effect"]
    effect_bytes = unb64(effect["bytes_b64"])
    expected_effect = effect_digest(packet["guardian"]["resource"], effect_bytes)
    expected_result = result_digest({"status": effect["status"], "operation_id": packet["guardian"]["operation_id"], "effect_digest": expected_effect})
    if expected_effect != effect["effect_digest"] or expected_result != effect["result_digest"]:
        return fail("EFFECT_OR_RESULT")
    g = packet["guardian"]
    if g["instance_id"] != record["guardian_instance_id"] or g["operation_id"] != record["operation_id"] or g["authorization_identity"] != record["authorization_identity"]:
        return fail("LINEAGE")
    receipt = doc["guardian_receipt"]
    if (g["receipt_signature"] != receipt["signature"]
            or g["request_digest"] != receipt["authorization_request_digest"]
            or g["authorization_identity"] != receipt["authorization_identity_digest"]
            or any(g[k] != receipt[k] for k in ("issuer_namespace", "issuer_key_id",
                                               "operation_id", "grant_id", "action_digest", "resource"))
            or any(effect[k] != receipt[k] for k in ("effect_digest", "result_digest"))
            or any(packet["authorization"][k] != receipt[k]
                   for k in ("consumption_commitment", "recovery_state"))
            or record["receipt_log_head"] != receipt["witness_head"]
            or record["authorization_registry_commitment"] != receipt["consumption_commitment"]):
        return fail("RECEIPT_BINDING")
    effect_fields = {k: effect[k] for k in ("effect_digest", "result_digest")}
    if record["effect_lineage_commitment"] != digest(
            b"guardian.receiptos.effect-lineage.v1\0", effect_fields):
        return fail("EFFECT_LINEAGE")
    if (packet["authority"] != "NONE" or witness["trust_class"] != "LOCAL_MODEL"
            or record["schema"] != "guardian.external-checkpoint.v2"
            or record["scope"] != "CHECKPOINT_EVIDENCE_ONLY_NO_AUTHORIZATION"
            or commit["schema"] != "guardian.external-witness.role-separated.v2"
            or witness["schema"] != "guardian.external-witness-receipt.v2"
            or packet["profile"] != "guardian-v3-role-separated-witness-v2"):
        return fail("PROFILE")
    if (guardian_key == witness_key or any(
            obj[field] != sha(bytes(key)) for obj in (witness, record, commit)
            for field, key in (("guardian_signer_key_id", guardian_key),
                               ("witness_key_id", witness_key)))):
        return fail("KEY_BINDING")
    if (commit["checkpoint_digest"] != expected_checkpoint
            or commit["previous_commitment"] != record["previous_checkpoint_digest"]
            or commit["epoch"] != record["epoch"] or commit["sequence"] != record["sequence"]
            or canonical(packet["lineage"]) != canonical({k: commit[k] for k in
                ("checkpoint_digest", "commit_digest", "epoch", "sequence")})):
        return fail("LINEAGE_COMMITMENT")
    print(json.dumps({"status": "VERIFIED_SCOPED", "execution_authority": "NONE"}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(check(sys.argv[1]))
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError):
        raise SystemExit(fail("MALFORMED_CAPSULE"))
