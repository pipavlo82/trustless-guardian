"""Independent scoped receipt verifier. Inputs are trusted keys and retained evidence."""
import base64
import hashlib
import json

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey


def encode(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(value).hexdigest()


def prefix(value):
    return len(value).to_bytes(4, "big") + value


def verify_signature(key, prefix_bytes, value, sig):
    VerifyKey(key).verify(prefix_bytes + encode(value), base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))


def derive(material, issuer_key, effect_bytes, effect_row, registry, witness, witness_key, *, file_effect):
    grant = material["authorization"]
    request = material["request"]
    candidate = material["candidate_request"]
    verify_signature(issuer_key, b"guardian.auth-adapter.v1\0",
                     {k: v for k, v in grant.items() if k != "signature"}, grant["signature"])
    if grant["issuer_key_id"] != digest(issuer_key):
        raise ValueError("ISSUER")
    for key in ("actor", "action", "resource", "scope", "policy_version", "expires_at"):
        if encode(request[key]) != encode(grant[key]):
            raise ValueError("GRANT_FIELDS")
    if candidate != {"action": request["action"], "resource": request["resource"], "content": request["content"],
                     "instance_id": grant["target_instance"], "policy_digest": grant["policy_digest"]}:
        raise ValueError("CANDIDATE")
    if grant["candidate_request_digest"] != digest(encode(candidate)) or request["evidence"]["before_sha256"] != grant["before_sha256"]:
        raise ValueError("REQUEST_EVIDENCE")
    namespace = grant["issuer_namespace"]
    grant_id = grant["grant_id"]
    identity_bytes = prefix(namespace.encode("utf-8")) + prefix(grant_id.encode("utf-8"))
    auth_id = digest(b"guardian.v3.authorization-identity.v1\0" + identity_bytes)
    request_digest = digest(b"guardian.auth-adapter.v1/authorization-request\0" +
                            encode({k: v for k, v in request.items() if k != "nonce"}))
    full_digest = digest(b"guardian.auth-adapter.v1/full-core-request\0" + encode(request))
    action = {k: grant[k] for k in ("action", "resource", "scope", "policy_digest", "policy_version")}
    action_digest = digest(b"guardian.auth-adapter.v1/action\0" + encode({**action, "authorization_request_digest": request_digest}))
    operation = digest(b"guardian.v3.operation-id.v1\0" + identity_bytes + prefix(bytes.fromhex(action_digest)))
    nonce = digest(b"guardian.v3.core-replay-nonce.v1\0" + prefix(bytes.fromhex(operation)))
    if any(grant[k] != v for k, v in {"operation_id": operation, "action_digest": action_digest,
                "core_replay_nonce": nonce, "authorization_request_digest": request_digest}.items()) or request["nonce"] != nonce:
        raise ValueError("OPERATION_BINDING")
    payload = request["content"].encode("utf-8")
    if not file_effect:
        payload = b"guardian-v3-effect\0" + payload
    if payload != effect_bytes:
        raise ValueError("EFFECT_BYTES")
    effect_digest = digest(b"guardian.v3.effect.v1\0" + prefix(request["resource"].encode("utf-8")) + prefix(effect_bytes))
    result = {"status": "COMMITTED", "operation_id": operation, "effect_digest": effect_digest}
    result_digest = digest(b"guardian.v3.result.v1\0" + encode(result))
    if (effect_row["operation_id"] != operation or effect_row["auth_id"] != auth_id
        or effect_row["action_digest"] != action_digest or effect_row["status"] != "COMMITTED"
        or effect_row["effect_digest"] != effect_digest or effect_row["result_digest"] != result_digest
        or json.loads(effect_row["result_json"]) != result):
        raise ValueError("EFFECT_RESULT")
    grant_digest = digest(encode(grant))
    registry_values = {
        "issuer_namespace": namespace, "grant_id": grant_id, "auth_id": auth_id, "grant_digest": grant_digest,
        "request_digest": request_digest, "full_digest": full_digest, "action_digest": action_digest,
        "operation_id": operation, "effect_digest": effect_digest, "result_digest": result_digest, "state": "RECEIPT_ISSUED",
    }
    if any(registry[k] != v for k, v in registry_values.items()):
        raise ValueError("CONSUMPTION")
    # This independently certified profile covers a single retained witness entry.
    preimage = {"seq": 1, "previous_commitment": "0" * 64, "operation_id": operation, "auth_id": auth_id,
                "action_digest": action_digest, "effect_digest": effect_digest, "result_digest": result_digest}
    witness_domain = b"guardian.witness.commit.v1\0"
    commitment = digest(witness_domain + encode(preimage))
    if any(witness[k] != v for k, v in preimage.items()) or witness["commit_digest"] != commitment:
        raise ValueError("WITNESS")
    verify_signature(witness_key, witness_domain, {**preimage, "commit_digest": commitment}, witness["signature"])
    witness_key_id = digest(witness_key)
    if json.loads(registry["witness_json"]) != {**witness, "witness_key_id": witness_key_id}:
        raise ValueError("WITNESS_REGISTRY")
    consumption = {"issuer_namespace": namespace, "issuer_key_id": digest(issuer_key), "grant_id": grant_id,
                   "authorization_identity_digest": auth_id, "signed_grant_digest": grant_digest, "operation_id": operation,
                   "authorization_request_digest": request_digest, "full_core_request_digest": full_digest,
                   "action_digest": action_digest, "resource": request["resource"]}
    return {
        "schema": "guardian.receipt-lineage.v2", **consumption,
        "consumption_commitment": digest(b"guardian.v3.consumption.v1\0" + encode(consumption)),
        "recovery_state": "RECEIPT_ISSUED", "effect_service_id": "local-effect-service-v1",
        "effect_digest": effect_digest, "authenticated_effect_outcome": "COMMITTED", "result_digest": result_digest,
        "witness_id": "local-witness-v1", "commit_sequence": 1, "previous_commitment": "0" * 64,
        "commit_digest": commitment, "witness_signature": witness["signature"], "inclusion_proof": commitment,
        "consistency_proof": "0" * 64, "freshness_challenge": "LOCAL_NOT_INDEPENDENT",
        "witness_head": commitment, "witness_key_id": witness_key_id,
    }


def verify(receipt, material, issuer_key, effect_bytes, effect_row, registry, witness, witness_key, receipt_key,
           *, file_effect=False):
    try:
        expected = derive(material, issuer_key, effect_bytes, effect_row, registry, witness, witness_key,
                          file_effect=file_effect)
        body = {k: v for k, v in receipt.items() if k != "signature"}
        if encode(body) != encode(expected) or json.loads(registry["receipt_json"]) != receipt:
            return False
        verify_signature(receipt_key, b"guardian.receipt-lineage.v2\0", body, receipt["signature"])
        return True
    except (BadSignatureError, AttributeError, KeyError, TypeError, ValueError):
        return False
