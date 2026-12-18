"""Additive ReceiptOS/Witness v2 integration boundary.

This module consumes an already-committed Guardian v03 receipt and effect
observation.  It does not authorize execution and it does not modify the
approved Guardian implementation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


CHECKPOINT_SCHEMA = "guardian.external-checkpoint.v2"
WITNESS_SCHEMA = "guardian.external-witness.role-separated.v2"
RECEIPT_SCHEMA = "guardian.external-witness-receipt.v2"
HEAD_SCHEMA = "guardian.external-witness-head.role-separated.v2"
CHECKPOINT_SCOPE = "CHECKPOINT_EVIDENCE_ONLY_NO_AUTHORIZATION"
CHECKPOINT_DOMAIN = b"guardian.external-checkpoint.v2\0"
COMMIT_DOMAIN = b"guardian.external-witness.commit.role-separated.v2\0"
HEAD_DOMAIN = b"guardian.external-witness.head.role-separated.v2\0"
PACKET_SCHEMA = "receiptos.guardian-evidence.packet.v1"
RVR_PROFILE = "guardian-v3-effect-recompute.v1"
VECA_PROFILE = "guardian-v3-scoped-evidence.v1"


def canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def domain_digest(domain: bytes, value: Any) -> str:
    return sha256_hex(domain + canonical(value))


def text_digest(value: str) -> str:
    return sha256_hex(value.encode("utf-8"))


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def key_id(public_key: bytes) -> str:
    return sha256_hex(public_key)


def effect_digest(resource: str, effect: bytes) -> str:
    raw_resource = resource.encode("utf-8")
    return sha256_hex(b"guardian.v3.effect.v1\0" + len(raw_resource).to_bytes(4, "big") + raw_resource + len(effect).to_bytes(4, "big") + effect)


def result_digest(value: dict[str, Any]) -> str:
    return sha256_hex(b"guardian.v3.result.v1\0" + canonical(value))


class WitnessProtocolError(ValueError):
    pass


class RoleSeparatedWitnessV2:
    """Local SQLite model of a role-separated Witness v2."""

    def __init__(self, path: str | Path, guardian_signing_key: SigningKey, witness_signing_key: SigningKey,
                 guardian_instance_id: str, witness_id: str, epoch: str):
        if guardian_signing_key.verify_key == witness_signing_key.verify_key:
            raise WitnessProtocolError("DISTINCT_KEYS_REQUIRED")
        self.path = str(path)
        self.guardian_signing_key = guardian_signing_key
        self.guardian_verify_key = guardian_signing_key.verify_key
        self.witness_signing_key = witness_signing_key
        self.witness_verify_key = witness_signing_key.verify_key
        self.guardian_instance_id = guardian_instance_id
        self.witness_id = witness_id
        self.epoch = epoch
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS commits(epoch TEXT NOT NULL, sequence INTEGER NOT NULL, checkpoint_json TEXT NOT NULL, checkpoint_digest TEXT NOT NULL, commit_json TEXT NOT NULL, commit_digest TEXT NOT NULL, commit_signature TEXT NOT NULL, PRIMARY KEY(epoch,sequence), UNIQUE(checkpoint_digest))")
            db.execute("CREATE TABLE IF NOT EXISTS head(epoch TEXT PRIMARY KEY, sequence INTEGER NOT NULL, commit_digest TEXT NOT NULL)")

    @property
    def guardian_key_id(self) -> str:
        return key_id(bytes(self.guardian_verify_key))

    @property
    def witness_key_id(self) -> str:
        return key_id(bytes(self.witness_verify_key))

    def _head(self, db: sqlite3.Connection) -> dict[str, Any]:
        row = db.execute("SELECT epoch,sequence,commit_digest FROM head WHERE epoch=?", (self.epoch,)).fetchone()
        if row is None:
            return {"epoch": None, "sequence": 0, "commit_digest": "0" * 64}
        return {"epoch": row[0], "sequence": int(row[1]), "commit_digest": row[2]}

    def checkpoint_from_guardian(self, material: Any, effect: dict[str, Any], receipt: dict[str, Any], challenge: str,
                                 sequence: int, previous_checkpoint_digest: str) -> dict[str, Any]:
        record = {
            "schema": CHECKPOINT_SCHEMA,
            "scope": CHECKPOINT_SCOPE,
            "guardian_instance_id": material.auth["target_instance"],
            "guardian_signer_key_id": self.guardian_key_id,
            "agent_id": "resonance-agent-v5",
            "session_id": material.request["content"],
            "task_id": material.auth["grant_id"],
            "workflow_lineage": material.operation_id,
            "authorization_identity": material.auth_id,
            "authorization_registry_commitment": receipt["consumption_commitment"],
            "receipt_log_head": receipt["witness_head"],
            "agent_state_commitment": domain_digest(b"guardian.receiptos.agent-state.v1\0", {"operation_id": material.operation_id, "session_id": material.request["content"]}),
            "effect_lineage_commitment": domain_digest(b"guardian.receiptos.effect-lineage.v1\0", {"effect_digest": effect["effect_digest"], "result_digest": effect["result_digest"]}),
            "policy_digest": material.auth["policy_digest"],
            "recovery_state": "RECEIPT_ISSUED",
            "operation_id": material.operation_id,
            "witness_id": self.witness_id,
            "witness_key_id": self.witness_key_id,
            "epoch": self.epoch,
            "sequence": sequence,
            "previous_checkpoint_digest": previous_checkpoint_digest,
            "freshness_challenge_digest": text_digest(challenge),
            "authority": "NONE",
        }
        signature = b64(self.guardian_signing_key.sign(CHECKPOINT_DOMAIN + canonical(record)).signature)
        return {"record": record, "signature": signature}

    def _verify_checkpoint(self, checkpoint: dict[str, Any], expected_sequence: int, expected_previous: str, challenge: str) -> str:
        if set(checkpoint) != {"record", "signature"}:
            raise WitnessProtocolError("CHECKPOINT_ENVELOPE")
        record = checkpoint["record"]
        if record["schema"] != CHECKPOINT_SCHEMA or record["scope"] != CHECKPOINT_SCOPE:
            raise WitnessProtocolError("CHECKPOINT_DOMAIN")
        if record["authority"] != "NONE":
            raise WitnessProtocolError("AUTHORITY_ESCALATION")
        if record["guardian_instance_id"] != self.guardian_instance_id:
            raise WitnessProtocolError("GUARDIAN_IDENTITY")
        if record["witness_id"] != self.witness_id or record["witness_key_id"] != self.witness_key_id:
            raise WitnessProtocolError("WITNESS_IDENTITY")
        if record["epoch"] != self.epoch or record["sequence"] != expected_sequence:
            raise WitnessProtocolError("EPOCH_OR_SEQUENCE")
        if record["previous_checkpoint_digest"] != expected_previous:
            raise WitnessProtocolError("PREDECESSOR")
        if record["freshness_challenge_digest"] != text_digest(challenge):
            raise WitnessProtocolError("CHALLENGE")
        if record["guardian_signer_key_id"] != self.guardian_key_id:
            raise WitnessProtocolError("GUARDIAN_SIGNER_KEY_ID")
        try:
            self.guardian_verify_key.verify(CHECKPOINT_DOMAIN + canonical(record), unb64(checkpoint["signature"]))
        except (BadSignatureError, ValueError, TypeError) as exc:
            raise WitnessProtocolError("GUARDIAN_SIGNATURE") from exc
        return domain_digest(CHECKPOINT_DOMAIN, record)

    def append(self, checkpoint: dict[str, Any], challenge: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.path, timeout=10, isolation_level=None)) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                head = self._head(db)
                sequence = head["sequence"] + 1
                checkpoint_digest = self._verify_checkpoint(checkpoint, sequence, head["commit_digest"], challenge)
                body = {"epoch": self.epoch, "sequence": sequence, "previous_commitment": head["commit_digest"], "checkpoint_digest": checkpoint_digest, "guardian_signer_key_id": self.guardian_key_id, "witness_key_id": self.witness_key_id, "authority": "NONE"}
                commit = {"schema": WITNESS_SCHEMA, **body, "commit_digest": domain_digest(COMMIT_DOMAIN, body)}
                commit_signature = b64(self.witness_signing_key.sign(COMMIT_DOMAIN + canonical(commit)).signature)
                receipt = {
                    "schema": RECEIPT_SCHEMA, "checkpoint": checkpoint, "checkpoint_digest": checkpoint_digest,
                    "commit": commit, "commit_signature": commit_signature, "guardian_signer_key_id": self.guardian_key_id,
                    "witness_id": self.witness_id, "witness_key_id": self.witness_key_id,
                    "trust_class": "LOCAL_MODEL", "execution_authorized": False, "grant_issued": False, "grant": None,
                }
                db.execute("INSERT INTO commits(epoch,sequence,checkpoint_json,checkpoint_digest,commit_json,commit_digest,commit_signature) VALUES(?,?,?,?,?,?,?)", (self.epoch, sequence, json.dumps(checkpoint, sort_keys=True, separators=(",", ":")), checkpoint_digest, json.dumps(commit, sort_keys=True, separators=(",", ":")), commit["commit_digest"], commit_signature))
                db.execute("INSERT INTO head(epoch,sequence,commit_digest) VALUES(?,?,?) ON CONFLICT(epoch) DO UPDATE SET sequence=excluded.sequence,commit_digest=excluded.commit_digest", (self.epoch, sequence, commit["commit_digest"]))
                db.commit()
                return {**receipt, "head": {"epoch": self.epoch, "sequence": sequence, "commit_digest": commit["commit_digest"]}, "freshness_challenge_digest": text_digest(challenge)}
            except Exception:
                db.rollback()
                raise

    def head(self, challenge: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.path)) as db:
            head = self._head(db)
        body = {"head": head, "freshness_challenge_digest": text_digest(challenge), "authority": "NONE"}
        signed = {"schema": HEAD_SCHEMA, **body, "head_signature": b64(self.witness_signing_key.sign(HEAD_DOMAIN + canonical(body)).signature)}
        return {**signed, "witness_id": self.witness_id, "witness_key_id": self.witness_key_id, "guardian_signer_key_id": self.guardian_key_id, "execution_authorized": False, "grant_issued": False, "grant": None}

    def verify(self, receipt: dict[str, Any], challenge: str) -> bool:
        try:
            if receipt["schema"] != RECEIPT_SCHEMA or receipt["execution_authorized"] or receipt["grant_issued"] or receipt["grant"] is not None:
                return False
            checkpoint = receipt["checkpoint"]
            record = checkpoint["record"]
            self._verify_checkpoint(checkpoint, record["sequence"], record["previous_checkpoint_digest"], challenge)
            commit = receipt["commit"]
            if receipt["checkpoint_digest"] != domain_digest(CHECKPOINT_DOMAIN, record) or commit["commit_digest"] != domain_digest(COMMIT_DOMAIN, {k: commit[k] for k in ("epoch", "sequence", "previous_commitment", "checkpoint_digest", "guardian_signer_key_id", "witness_key_id", "authority")}):
                return False
            if commit["epoch"] != self.epoch or commit["sequence"] != record["sequence"] or commit["previous_commitment"] != record["previous_checkpoint_digest"]:
                return False
            if commit["guardian_signer_key_id"] != self.guardian_key_id or commit["witness_key_id"] != self.witness_key_id:
                return False
            self.witness_verify_key.verify(COMMIT_DOMAIN + canonical(commit), unb64(receipt["commit_signature"]))
            with closing(sqlite3.connect(self.path)) as db, db:
                row = db.execute("SELECT checkpoint_digest,commit_digest,commit_signature FROM commits WHERE epoch=? AND sequence=?", (self.epoch, record["sequence"])).fetchone()
            return row is not None and tuple(row) == (receipt["checkpoint_digest"], commit["commit_digest"], receipt["commit_signature"])
        except (KeyError, BadSignatureError, ValueError, TypeError, sqlite3.Error):
            return False

    def recovery_observation(self, sequence: int, checkpoint_digest: str, challenge: str) -> dict[str, Any]:
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("SELECT checkpoint_json,checkpoint_digest,commit_json,commit_signature FROM commits WHERE epoch=? AND sequence=?", (self.epoch, sequence)).fetchone()
        if row is None or row[1] != checkpoint_digest:
            return {"status": "HOLD", "reason": "RECOVERY_UNKNOWN", "execution_authorized": False}
        record = json.loads(row[0])["record"]
        if record["freshness_challenge_digest"] != text_digest(challenge):
            return {"status": "HOLD", "reason": "RECOVERY_BINDING", "execution_authorized": False}
        return {"status": "RECOVERY_OBSERVATION", "recovery_state": "COMMITTED_OBSERVATION", "receipt": {"checkpoint": json.loads(row[0]), "checkpoint_digest": row[1], "commit": json.loads(row[2]), "commit_signature": row[3]}, "execution_authorized": False, "grant_issued": False, "grant": None}


def receiptos_packet(material: Any, effect: dict[str, Any], guardian_receipt: dict[str, Any], witness_receipt: dict[str, Any]) -> dict[str, Any]:
    """Map actual Guardian output into a verification-only ReceiptOS packet."""
    return {
        "schema": PACKET_SCHEMA, "profile": "guardian-v3-role-separated-witness-v2", "authority": "NONE",
        "execution_authorized": False, "grant_issued": False, "grant": None,
        "guardian": {"instance_id": material.auth["target_instance"], "issuer_namespace": material.auth["issuer_namespace"], "issuer_key_id": material.auth["issuer_key_id"], "grant_id": material.auth["grant_id"], "authorization_identity": material.auth_id, "operation_id": material.operation_id, "request_digest": material.request_digest, "action_digest": material.action_digest, "resource": material.request["resource"], "receipt_signature": guardian_receipt["signature"]},
        "authorization": {"consumption_commitment": guardian_receipt["consumption_commitment"], "recovery_state": guardian_receipt["recovery_state"]},
        "effect": {"effect_digest": effect["effect_digest"], "result_digest": effect["result_digest"], "status": effect["status"], "bytes_b64": b64(effect["effect_bytes"])},
        "witness": witness_receipt,
        "lineage": {"checkpoint_digest": witness_receipt["checkpoint_digest"], "commit_digest": witness_receipt["commit"]["commit_digest"], "epoch": witness_receipt["commit"]["epoch"], "sequence": witness_receipt["commit"]["sequence"]},
    }


def rvr_recompute(packet: dict[str, Any]) -> dict[str, Any]:
    effect = packet["effect"]
    effect_bytes = unb64(effect["bytes_b64"])
    expected_effect = effect_digest(packet["guardian"]["resource"], effect_bytes)
    result = {"status": effect["status"], "operation_id": packet["guardian"]["operation_id"], "effect_digest": expected_effect}
    expected_result = result_digest(result)
    ok = expected_effect == effect["effect_digest"] and expected_result == effect["result_digest"]
    return {"schema": "rvr.recomputation-result.v1", "profile": RVR_PROFILE, "status": "VERIFIED" if ok else "REFUTED", "effect_digest": expected_effect, "result_digest": expected_result, "inputs_committed": True}


def veca_evaluate(packet: dict[str, Any], rvr: dict[str, Any]) -> dict[str, Any]:
    verified = rvr.get("status") == "VERIFIED" and packet.get("execution_authorized") is False and packet["witness"].get("execution_authorized") is False
    return {"schema": "veca.scoped-evaluation.v1", "profile": VECA_PROFILE, "status": "VERIFIED_SCOPED" if verified else "UNKNOWN", "execution_authority": "NONE", "inputs": {"receiptos": packet["schema"], "rvr": rvr["profile"], "witness": packet["witness"]["schema"]}}
