"""Guardian V3 authenticated admission/effect/witness integration candidate.

This is an additive integration branch implementation. The effect and witness
stores are separate local SQLite domains for testing; they are not evidence of
independent administration, hardware freshness, or coordinated rollback
resistance.
"""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .ipc_v03 import authenticate_peer, authenticate_recovery_peer, decode_envelope, decode_recovery
from .policy import canonical


INSTANCE_ID = "guardian-v3-integration-instance"
ISSUER_NAMESPACE = "guardian.integration.synthetic"
ACTOR = "sid:S-1-5-21-111-222-333-1001"
RESOURCE = "lab://guardian-v3/integration-protected-effect"
SCOPE = "protected:local-effect-v1"
POLICY_BYTES = b"guardian-v3-integration-policy-v1\n"
POLICY_DIGEST = hashlib.sha256(POLICY_BYTES).hexdigest()
EMPTY_BYTES = b"<empty>"
NOW = 1_700_000_000
AUTH_KEYS = [
    "schema", "sig_alg", "issuer_namespace", "issuer_key_id", "grant_id", "target_instance", "actor",
    "policy_digest", "policy_version", "action", "resource", "scope", "authorization_request_digest",
    "candidate_request_digest", "action_digest", "operation_id", "core_replay_nonce", "before_sha256",
    "not_before", "expires_at", "key_valid_until", "signature"
]
CAPABILITY_DOMAIN = b"guardian.v3.broker-capability.v1\0"
RECEIPT_DOMAIN = b"guardian.receipt-lineage.v2\0"
WITNESS_DOMAIN = b"guardian.witness.commit.v1\0"
BROKER_PRINCIPAL = "guardian-v3-broker"


class V3Error(Exception):
    pass


class SimulatedCrash(Exception):
    pass


def sha_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def lp_text(value: str) -> bytes:
    raw = value.encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


def lp_digest(value: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise V3Error("DIGEST_FORMAT")
    return (32).to_bytes(4, "big") + bytes.fromhex(value)


def domain_hex(domain: bytes, value: Any) -> str:
    return sha_hex(domain + canonical(value))


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def auth_identity(issuer: str, grant_id: str) -> str:
    return sha_hex(b"guardian.v3.authorization-identity.v1\0" + lp_text(issuer) + lp_text(grant_id))


def authorization_request_digest(request: dict[str, Any]) -> str:
    without_nonce = {key: request[key] for key in ("schema", "actor", "action", "resource", "scope", "policy_version", "expires_at", "content", "evidence")}
    return domain_hex(b"guardian.auth-adapter.v1/authorization-request\0", without_nonce)


def action_digest(action: str, resource: str, scope: str, policy_digest: str, policy_version: int, request_digest: str) -> str:
    return domain_hex(b"guardian.auth-adapter.v1/action\0", {"action": action, "resource": resource, "scope": scope, "policy_digest": policy_digest, "policy_version": policy_version, "authorization_request_digest": request_digest})


def operation_id(issuer: str, grant_id: str, action: str) -> str:
    return sha_hex(b"guardian.v3.operation-id.v1\0" + lp_text(issuer) + lp_text(grant_id) + lp_digest(action))


def replay_nonce(operation: str) -> str:
    return sha_hex(b"guardian.v3.core-replay-nonce.v1\0" + lp_digest(operation))


def full_request_digest(request: dict[str, Any]) -> str:
    return domain_hex(b"guardian.auth-adapter.v1/full-core-request\0", request)


def effect_digest(resource: str, effect: bytes) -> str:
    return sha_hex(b"guardian.v3.effect.v1\0" + lp_text(resource) + len(effect).to_bytes(4, "big") + effect)


def result_digest(value: dict[str, Any]) -> str:
    return sha_hex(b"guardian.v3.result.v1\0" + canonical(value))


def _require_hex(value: Any, label: str) -> None:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower() or any(ch not in "0123456789abcdef" for ch in value):
        raise V3Error(f"HEX:{label}")


def _require_text(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value or len(value) > 256 or any(ord(ch) < 32 for ch in value):
        raise V3Error(f"TEXT:{label}")


@dataclass(frozen=True)
class Material:
    envelope: dict[str, Any]
    auth: dict[str, Any]
    request: dict[str, Any]
    candidate: dict[str, Any]
    auth_id: str
    grant_digest: str
    request_digest: str
    full_digest: str
    action_digest: str
    operation_id: str
    nonce: str


class GrantVerifier:
    def __init__(self, issuer_verify_key: bytes, issuer_namespace: str = ISSUER_NAMESPACE, now: int = NOW, revoked_at: int | None = None,
                 instance_id: str = INSTANCE_ID, actor: str = ACTOR, policy_digest: str = POLICY_DIGEST,
                 resource: str = RESOURCE, scope: str = SCOPE, policy_version: int = 1,
                 before_sha256: str | None = None, action: str = "protect", clock=None):
        self.verify_key = VerifyKey(issuer_verify_key)
        self.key_id = sha_hex(bytes(self.verify_key))
        self.issuer_namespace = issuer_namespace
        self.now = now
        self.revoked_at = revoked_at
        self.instance_id = instance_id
        self.actor = actor
        self.policy_digest = policy_digest
        self.resource = resource
        self.scope = scope
        self.policy_version = policy_version
        self.before_sha256 = before_sha256 or sha_hex(EMPTY_BYTES)
        self.action = action
        self.clock = clock

    def verify(self, envelope: dict[str, Any]) -> Material:
        candidate = envelope["candidate_request"]
        request = envelope["request"]
        auth = envelope["authorization"]
        if set(auth.keys()) != set(AUTH_KEYS):
            raise V3Error("AUTH_SCHEMA")
        if auth["schema"] != "guardian.auth-adapter.v1" or auth["sig_alg"] != "Ed25519":
            raise V3Error("AUTH_SCHEMA")
        for key in ("issuer_namespace", "grant_id", "target_instance", "actor", "action", "resource", "scope"):
            _require_text(auth[key], f"auth.{key}")
        for key in ("issuer_key_id", "policy_digest", "authorization_request_digest", "candidate_request_digest", "action_digest", "operation_id", "core_replay_nonce", "before_sha256"):
            _require_hex(auth[key], f"auth.{key}")
        for key in ("not_before", "expires_at", "key_valid_until", "policy_version"):
            if type(auth[key]) is not int or auth[key] < 0:
                raise V3Error(f"AUTH_NUMBER:{key}")
        _require_hex(envelope["policy_sha256"], "policy_sha256") if "policy_sha256" in envelope else None
        if auth["issuer_namespace"] != self.issuer_namespace or auth["issuer_key_id"] != self.key_id:
            raise V3Error("ISSUER_TRUST")
        now = int(self.clock()) if self.clock is not None else self.now
        if self.revoked_at is not None and now >= self.revoked_at:
            raise V3Error("ISSUER_REVOKED")
        if not (auth["not_before"] <= now < auth["expires_at"] <= auth["key_valid_until"]):
            raise V3Error("AUTH_EXPIRY")
        try:
            self.verify_key.verify(b"guardian.auth-adapter.v1\0" + canonical({key: auth[key] for key in AUTH_KEYS if key != "signature"}), unb64(auth["signature"]))
        except (BadSignatureError, ValueError, TypeError) as exc:
            raise V3Error("AUTH_SIGNATURE") from exc
        if auth["target_instance"] != self.instance_id or auth["policy_digest"] != self.policy_digest:
            raise V3Error("AUTH_TARGET")
        expected_candidate = {"instance_id": self.instance_id, "policy_digest": self.policy_digest, "action": request["action"], "resource": request["resource"], "content": request["content"]}
        if candidate != expected_candidate:
            raise V3Error("CANDIDATE_BINDING")
        if request.get("schema") != "guardian.action.v0" or set(request) != {"schema", "actor", "action", "resource", "scope", "policy_version", "expires_at", "nonce", "content", "evidence"}:
            raise V3Error("REQUEST_SCHEMA")
        if request["actor"] != auth["actor"] or request["actor"] != self.actor:
            raise V3Error("ACTOR_BINDING")
        if request["action"] != auth["action"] or request["resource"] != auth["resource"] or request["scope"] != auth["scope"]:
            raise V3Error("REQUEST_BINDING")
        if request["resource"] != self.resource:
            raise V3Error("RESOURCE_BINDING")
        if request["action"] != self.action:
            raise V3Error("ACTION_BINDING")
        if request["scope"] != self.scope or request["policy_version"] != self.policy_version or request["expires_at"] != auth["expires_at"]:
            raise V3Error("POLICY_BINDING")
        if not isinstance(request["evidence"], dict) or request["evidence"].get("before_sha256") != auth["before_sha256"] or request["evidence"]["before_sha256"] != self.before_sha256:
            raise V3Error("PRECONDITION_BINDING")
        req_digest = authorization_request_digest(request)
        act_digest = action_digest(request["action"], request["resource"], request["scope"], self.policy_digest, request["policy_version"], req_digest)
        op = operation_id(auth["issuer_namespace"], auth["grant_id"], act_digest)
        nonce = replay_nonce(op)
        full = full_request_digest(request)
        if auth["authorization_request_digest"] != req_digest:
            raise V3Error("AUTH_REQUEST_DIGEST")
        if auth["candidate_request_digest"] != sha_hex(canonical(candidate)):
            raise V3Error("CANDIDATE_REQUEST_DIGEST")
        if auth["action_digest"] != act_digest or auth["operation_id"] != op or auth["core_replay_nonce"] != nonce or request["nonce"] != nonce:
            raise V3Error("OPERATION_BINDING")
        return Material(envelope, auth, request, candidate, auth_identity(auth["issuer_namespace"], auth["grant_id"]), sha_hex(canonical(auth)), req_digest, full, act_digest, op, nonce)


class AuthorizationRegistry:
    STATES = {"RESERVED", "EFFECT_PENDING", "EFFECT_UNKNOWN", "EFFECT_COMMITTED", "WITNESS_COMMITTED", "RECEIPT_ISSUED"}
    ALLOWED = {("RESERVED", "EFFECT_PENDING"), ("RESERVED", "EFFECT_UNKNOWN"), ("EFFECT_PENDING", "EFFECT_UNKNOWN"), ("EFFECT_PENDING", "EFFECT_COMMITTED"), ("EFFECT_UNKNOWN", "EFFECT_PENDING"), ("EFFECT_UNKNOWN", "EFFECT_COMMITTED"), ("EFFECT_COMMITTED", "WITNESS_COMMITTED"), ("WITNESS_COMMITTED", "RECEIPT_ISSUED")}

    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS authorizations(issuer_namespace TEXT NOT NULL, grant_id TEXT NOT NULL, auth_id TEXT NOT NULL, grant_digest TEXT NOT NULL, request_digest TEXT NOT NULL, full_digest TEXT NOT NULL, action_digest TEXT NOT NULL, operation_id TEXT NOT NULL UNIQUE, state TEXT NOT NULL, effect_digest TEXT, result_digest TEXT, witness_json TEXT, receipt_json TEXT, PRIMARY KEY(issuer_namespace,grant_id))")
            db.execute("CREATE TABLE IF NOT EXISTS attempts(attempt_id INTEGER PRIMARY KEY AUTOINCREMENT, execution_id TEXT, auth_id TEXT, status TEXT, reason TEXT, state TEXT)")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        return db

    def attempt(self, execution_id: str, auth_id: str | None, status: str, reason: str, state: str | None) -> None:
        with closing(self.connect()) as db, db:
            db.execute("INSERT INTO attempts(execution_id,auth_id,status,reason,state) VALUES(?,?,?,?,?)", (execution_id, auth_id, status, reason, state))

    def reserve(self, material: Material, execution_id: str) -> tuple[sqlite3.Row, bool]:
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM authorizations WHERE issuer_namespace=? AND grant_id=?", (material.auth["issuer_namespace"], material.auth["grant_id"])).fetchone()
            if row is not None:
                if not self.matches(row, material):
                    raise V3Error("AUTHORIZATION_ID_CONFLICT")
                db.commit()
                return row, False
            db.execute("INSERT INTO authorizations(issuer_namespace,grant_id,auth_id,grant_digest,request_digest,full_digest,action_digest,operation_id,state) VALUES(?,?,?,?,?,?,?,?,?)", (material.auth["issuer_namespace"], material.auth["grant_id"], material.auth_id, material.grant_digest, material.request_digest, material.full_digest, material.action_digest, material.operation_id, "RESERVED"))
            row = db.execute("SELECT * FROM authorizations WHERE issuer_namespace=? AND grant_id=?", (material.auth["issuer_namespace"], material.auth["grant_id"])).fetchone()
            db.commit()
            return row, True
        finally:
            db.close()

    def get(self, material: Material) -> sqlite3.Row | None:
        with closing(self.connect()) as db, db:
            return db.execute("SELECT * FROM authorizations WHERE issuer_namespace=? AND grant_id=?", (material.auth["issuer_namespace"], material.auth["grant_id"])).fetchone()

    @staticmethod
    def matches(row, material: Material) -> bool:
        expected = {"issuer_namespace": material.auth["issuer_namespace"], "grant_id": material.auth["grant_id"],
                    "auth_id": material.auth_id, "grant_digest": material.grant_digest,
                    "request_digest": material.request_digest, "full_digest": material.full_digest,
                    "action_digest": material.action_digest, "operation_id": material.operation_id}
        return all(row[key] == val for key, val in expected.items())

    def transition(self, material: Material, expected: str, target: str, **fields: Any) -> None:
        if (expected, target) not in self.ALLOWED:
            raise V3Error(f"FORBIDDEN_TRANSITION:{expected}->{target}")
        columns = ["state"] + list(fields)
        values = [target] + list(fields.values())
        assignments = ",".join(f"{column}=?" for column in columns)
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(f"UPDATE authorizations SET {assignments} WHERE issuer_namespace=? AND grant_id=? AND state=?", (*values, material.auth["issuer_namespace"], material.auth["grant_id"], expected))
            if cur.rowcount != 1:
                db.rollback()
                raise V3Error(f"STATE_RACE:{expected}->{target}")
            db.commit()

    def counts(self) -> dict[str, int]:
        with closing(self.connect()) as db, db:
            result = {"authorizations": db.execute("SELECT COUNT(*) FROM authorizations").fetchone()[0], "attempts": db.execute("SELECT COUNT(*) FROM attempts").fetchone()[0]}
            for state in self.STATES:
                result[state.lower()] = db.execute("SELECT COUNT(*) FROM authorizations WHERE state=?", (state,)).fetchone()[0]
            return result


class EffectService:
    def __init__(self, path: str | Path, broker_verify_key: bytes):
        self.path = str(path)
        self.broker_verify_key = VerifyKey(broker_verify_key)
        self.available = True
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS operations(operation_id TEXT PRIMARY KEY, auth_id TEXT NOT NULL, action_digest TEXT NOT NULL, status TEXT NOT NULL, effect_digest TEXT, result_digest TEXT, result_json TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS effects(effect_event_id INTEGER PRIMARY KEY AUTOINCREMENT, operation_id TEXT UNIQUE NOT NULL, resource TEXT NOT NULL, effect_bytes BLOB NOT NULL, effect_digest TEXT NOT NULL)")

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        return db

    def _check_capability(self, principal: str, capability: dict[str, Any], material: Material) -> None:
        if not self.available:
            raise V3Error("EFFECT_SERVICE_UNAVAILABLE")
        if principal != BROKER_PRINCIPAL or set(capability) != {"schema", "operation_id", "auth_id", "action_digest", "signature"}:
            raise PermissionError("EFFECT_SERVICE_PRINCIPAL_REQUIRED")
        if capability["schema"] != "guardian.v3.broker-capability.v1" or capability["operation_id"] != material.operation_id or capability["auth_id"] != material.auth_id or capability["action_digest"] != material.action_digest:
            raise PermissionError("EFFECT_CAPABILITY_BINDING")
        preimage = CAPABILITY_DOMAIN + canonical({key: capability[key] for key in ("schema", "operation_id", "auth_id", "action_digest")})
        try:
            self.broker_verify_key.verify(preimage, unb64(capability["signature"]))
        except BadSignatureError as exc:
            raise PermissionError("EFFECT_CAPABILITY_SIGNATURE") from exc

    def execute(self, principal: str, capability: dict[str, Any], material: Material) -> dict[str, Any]:
        self._check_capability(principal, capability, material)
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM operations WHERE operation_id=?", (material.operation_id,)).fetchone()
            if row is not None:
                if row["action_digest"] != material.action_digest or row["auth_id"] != material.auth_id:
                    db.rollback()
                    raise V3Error("EFFECT_IDENTITY_CONFLICT")
                db.commit()
                return dict(row)
            effect = ("guardian-v3-effect\0" + material.request["content"]).encode("utf-8")
            effect_hex = effect_digest(material.request["resource"], effect)
            result = {"status": "COMMITTED", "operation_id": material.operation_id, "effect_digest": effect_hex}
            result_hex = result_digest(result)
            db.execute("INSERT INTO effects(operation_id,resource,effect_bytes,effect_digest) VALUES(?,?,?,?)", (material.operation_id, material.request["resource"], effect, effect_hex))
            db.execute("INSERT INTO operations(operation_id,auth_id,action_digest,status,effect_digest,result_digest,result_json) VALUES(?,?,?,?,?,?,?)", (material.operation_id, material.auth_id, material.action_digest, "COMMITTED", effect_hex, result_hex, json.dumps(result, sort_keys=True, separators=(",", ":"))))
            db.commit()
            return {"operation_id": material.operation_id, "auth_id": material.auth_id, "action_digest": material.action_digest, "status": "COMMITTED", "effect_digest": effect_hex, "result_digest": result_hex, "result_json": json.dumps(result, sort_keys=True, separators=(",", ":"))}
        finally:
            db.close()

    def status(self, operation_id: str) -> dict[str, Any] | None:
        if not self.available:
            raise V3Error("EFFECT_STATUS_UNAVAILABLE")
        with closing(self.connect()) as db, db:
            row = db.execute("SELECT * FROM operations WHERE operation_id=?", (operation_id,)).fetchone()
            return dict(row) if row else {"operation_id": operation_id, "status": "NOT_STARTED"}

    def effect_count(self) -> int:
        with closing(self.connect()) as db, db:
            return db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]

    def observe(self, material: Material):
        if not self.available:
            raise V3Error("EFFECT_STATUS_UNAVAILABLE")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM operations WHERE operation_id=?", (material.operation_id,)).fetchone()
            event = db.execute("SELECT * FROM effects WHERE operation_id=?", (material.operation_id,)).fetchone()
            if row is None or event is None or event["resource"] != material.request["resource"]:
                raise V3Error("EFFECT_OUTCOME_UNKNOWN")
            expected = ("guardian-v3-effect\0" + material.request["content"]).encode("utf-8")
            return validate_observation(material, row, event["effect_bytes"], expected, event["effect_digest"])


def validate_observation(material, row, actual, expected, recorded_digest):
    """Validate a retained effect event against its durable operation and bytes."""
    digest = effect_digest(material.request["resource"], actual)
    if actual != expected or digest != recorded_digest or digest != row["effect_digest"]:
        raise V3Error("EFFECT_COMMITMENT")
    if (row["status"] != "COMMITTED" or row["operation_id"] != material.operation_id
        or row["auth_id"] != material.auth_id or row["action_digest"] != material.action_digest):
        raise V3Error("EFFECT_LINEAGE")
    body = {"status": "COMMITTED", "operation_id": material.operation_id, "effect_digest": digest}
    if json.loads(row["result_json"]) != body or row["result_digest"] != result_digest(body):
        raise V3Error("EFFECT_RESULT_DIGEST")
    return dict(row)


class FileEffectService(EffectService):
    """V3 effect service for the fixed protected file.

    The SQLite operation record is durable idempotency state owned by this
    service.  The file write is a separate OS transaction: a crash between the
    write and status commit is recovered by comparing the fixed file identity
    and before/after digests.  A mismatch is UNKNOWN/HOLD, never an automatic
    retry.  This does not claim distributed atomicity or coordinated rollback
    resistance.
    """

    def __init__(self, state_path: str | Path, resource_path: str | Path, resource_id: str, broker_verify_key: bytes):
        super().__init__(state_path, broker_verify_key)
        self.resource_path = Path(resource_path)
        self.resource_id = resource_id
        self._file_identity = None
        from .broker import LockedFile
        with LockedFile(self.resource_path) as resource:
            self._file_identity = list(resource.identity)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS file_operations(operation_id TEXT PRIMARY KEY, auth_id TEXT NOT NULL, action_digest TEXT NOT NULL, status TEXT NOT NULL, before_sha256 TEXT NOT NULL, after_sha256 TEXT NOT NULL, effect_digest TEXT NOT NULL, result_digest TEXT, result_json TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS file_effect_events(event_id INTEGER PRIMARY KEY AUTOINCREMENT, operation_id TEXT UNIQUE NOT NULL, effect_digest TEXT NOT NULL, observed_after_sha256 TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS file_identity(resource_id TEXT PRIMARY KEY, identity_json TEXT NOT NULL)")
            if db.execute("SELECT COUNT(*) FROM file_operations").fetchone()[0] == 0:
                db.execute("INSERT OR IGNORE INTO file_identity VALUES(?,?)", (resource_id, json.dumps(self._file_identity)))

    def _check_file_pin(self, db):
        row = db.execute("SELECT identity_json FROM file_identity WHERE resource_id=?", (self.resource_id,)).fetchone()
        if row is None or json.loads(row[0]) != self._file_identity:
            raise V3Error("RESOURCE_IDENTITY")

    def _read_file(self) -> tuple[bytes, list[int]]:
        from .broker import LockedFile
        with LockedFile(self.resource_path) as resource:
            if list(resource.identity) != self._file_identity:
                raise V3Error("RESOURCE_IDENTITY")
            return resource.read(), list(resource.identity)

    def _row_result(self, row: sqlite3.Row) -> dict[str, Any]:
        return {key: row[key] for key in row.keys()}

    def _finalize_observed(self, db: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any] | None:
        current, identity = self._read_file()
        current_hash = sha_hex(current)
        if current_hash != row["after_sha256"]:
            return None
        result = {"status": "COMMITTED", "operation_id": row["operation_id"], "effect_digest": row["effect_digest"]}
        result_hex = row["result_digest"] or result_digest(result)
        db.execute("UPDATE file_operations SET status='COMMITTED',result_digest=?,result_json=? WHERE operation_id=? AND status='PENDING'", (result_hex, json.dumps(result, sort_keys=True, separators=(",", ":")), row["operation_id"]))
        db.execute("INSERT OR IGNORE INTO file_effect_events(operation_id,effect_digest,observed_after_sha256) VALUES(?,?,?)", (row["operation_id"], row["effect_digest"], current_hash))
        return {"operation_id": row["operation_id"], "auth_id": row["auth_id"], "action_digest": row["action_digest"], "status": "COMMITTED", "effect_digest": row["effect_digest"], "result_digest": result_hex, "result_json": json.dumps(result, sort_keys=True, separators=(",", ":"))}

    def execute(self, principal: str, capability: dict[str, Any], material: Material) -> dict[str, Any]:
        self._check_capability(principal, capability, material)
        from .broker import LockedFile
        db = self.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            self._check_file_pin(db)
            row = db.execute("SELECT * FROM file_operations WHERE operation_id=?", (material.operation_id,)).fetchone()
            if row is not None:
                if row["action_digest"] != material.action_digest or row["auth_id"] != material.auth_id:
                    db.rollback()
                    raise V3Error("EFFECT_IDENTITY_CONFLICT")
                if row["status"] == "COMMITTED":
                    db.commit()
                    return self._row_result(row)
                recovered = self._finalize_observed(db, row)
                if recovered is not None:
                    db.commit()
                    return recovered
                db.rollback()
                raise V3Error("EFFECT_OUTCOME_UNKNOWN")

            before, identity = self._read_file()
            before_hash = sha_hex(before)
            if before_hash != material.auth["before_sha256"]:
                db.rollback()
                raise V3Error("FILE_PRECONDITION")
            effect = material.request["content"].encode("utf-8")
            effect_hex = effect_digest(self.resource_id, effect)
            after_hash = sha_hex(effect)
            result = {"status": "COMMITTED", "operation_id": material.operation_id, "effect_digest": effect_hex}
            result_hex = result_digest(result)
            db.execute("INSERT INTO file_operations(operation_id,auth_id,action_digest,status,before_sha256,after_sha256,effect_digest,result_digest,result_json) VALUES(?,?,?,?,?,?,?,?,?)", (material.operation_id, material.auth_id, material.action_digest, "PENDING", before_hash, after_hash, effect_hex, result_hex, json.dumps(result, sort_keys=True, separators=(",", ":"))))
            db.commit()
            with LockedFile(self.resource_path, write=True) as resource:
                if list(resource.identity) != self._file_identity:
                    raise V3Error("RESOURCE_IDENTITY")
                if sha_hex(resource.read()) != before_hash:
                    raise V3Error("FILE_PRECONDITION")
                resource.replace(effect)
                if resource.read() != effect:
                    raise V3Error("READBACK_MISMATCH")
            with closing(self.connect()) as commit_db, commit_db:
                commit_db.execute("BEGIN IMMEDIATE")
                row = commit_db.execute("SELECT * FROM file_operations WHERE operation_id=?", (material.operation_id,)).fetchone()
                if row is None:
                    raise V3Error("EFFECT_RECORD_LOST")
                result = self._finalize_observed(commit_db, row)
                if result is None:
                    raise V3Error("READBACK_MISMATCH")
                commit_db.commit()
                return result
        finally:
            db.close()

    def status(self, operation_id: str) -> dict[str, Any] | None:
        with closing(self.connect()) as db, db:
            row = db.execute("SELECT * FROM file_operations WHERE operation_id=?", (operation_id,)).fetchone()
            if row is None:
                return {"operation_id": operation_id, "status": "NOT_STARTED"}
            if row["status"] == "COMMITTED":
                return self._row_result(row)
            db.execute("BEGIN IMMEDIATE")
            recovered = self._finalize_observed(db, row)
            if recovered is not None:
                db.commit()
                return recovered
            db.rollback()
            return {"operation_id": operation_id, "status": "UNKNOWN", "effect_digest": row["effect_digest"], "result_digest": row["result_digest"]}

    def observe(self, material: Material):
        if not self.available:
            raise V3Error("EFFECT_STATUS_UNAVAILABLE")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN")
            self._check_file_pin(db)
            row = db.execute("SELECT * FROM file_operations WHERE operation_id=?", (material.operation_id,)).fetchone()
            event = db.execute("SELECT * FROM file_effect_events WHERE operation_id=?", (material.operation_id,)).fetchone()
            # A pending row and matching endpoint bytes alone cannot prove a commit.
            if row is None or event is None:
                raise V3Error("EFFECT_OUTCOME_UNKNOWN")
            actual, _identity = self._read_file()
            expected = material.request["content"].encode("utf-8")
            if (material.request["resource"] != self.resource_id or row["before_sha256"] != material.auth["before_sha256"]
                or sha_hex(actual) != row["after_sha256"] or event["observed_after_sha256"] != row["after_sha256"]):
                raise V3Error("EFFECT_FILE_BINDING")
            return validate_observation(material, row, actual, expected, event["effect_digest"])

    def effect_count(self) -> int:
        with closing(self.connect()) as db, db:
            return db.execute("SELECT COUNT(*) FROM file_effect_events").fetchone()[0]


class CoreExecutionV3:
    def __init__(self, effect_service: EffectService, broker_signing_key: SigningKey):
        self.effect_service = effect_service
        self.broker_signing_key = broker_signing_key

    def capability(self, material: Material) -> dict[str, Any]:
        body = {"schema": "guardian.v3.broker-capability.v1", "operation_id": material.operation_id, "auth_id": material.auth_id, "action_digest": material.action_digest}
        return {**body, "signature": b64(self.broker_signing_key.sign(CAPABILITY_DOMAIN + canonical(body)).signature)}

    def execute(self, source: str, material: Material) -> dict[str, Any]:
        if source != "guardian-v3-adapter":
            raise PermissionError("CORE_CAPABILITY_REQUIRED")
        return self.effect_service.execute(BROKER_PRINCIPAL, self.capability(material), material)


class Witness:
    def __init__(self, path: str | Path, signing_key: SigningKey | None = None):
        self.path = str(path)
        self.signing_key = signing_key or SigningKey.generate()
        self.verify_key = self.signing_key.verify_key
        self.available = True
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS commits(seq INTEGER PRIMARY KEY, operation_id TEXT UNIQUE, auth_id TEXT NOT NULL, action_digest TEXT NOT NULL, effect_digest TEXT NOT NULL, result_digest TEXT NOT NULL, previous_commitment TEXT NOT NULL, commit_digest TEXT NOT NULL, signature TEXT NOT NULL)")

    def _head(self, db: sqlite3.Connection) -> tuple[int, str]:
        row = db.execute("SELECT seq,commit_digest FROM commits ORDER BY seq DESC LIMIT 1").fetchone()
        return (int(row[0]), row[1]) if row else (0, "0" * 64)

    def append(self, material: Material, effect: dict[str, Any]) -> dict[str, Any]:
        if not self.available:
            raise V3Error("WITNESS_UNAVAILABLE")
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        try:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT * FROM commits WHERE operation_id=?", (material.operation_id,)).fetchone()
            if existing:
                db.commit()
                return {**dict(zip(["seq", "operation_id", "auth_id", "action_digest", "effect_digest", "result_digest", "previous_commitment", "commit_digest", "signature"], existing)), "witness_key_id": sha_hex(bytes(self.verify_key))}
            previous_seq, previous = self._head(db)
            body = {"seq": previous_seq + 1, "operation_id": material.operation_id, "auth_id": material.auth_id, "action_digest": material.action_digest, "effect_digest": effect["effect_digest"], "result_digest": effect["result_digest"], "previous_commitment": previous}
            commit_digest = sha_hex(WITNESS_DOMAIN + canonical(body))
            signature = b64(self.signing_key.sign(WITNESS_DOMAIN + canonical({**body, "commit_digest": commit_digest})).signature)
            db.execute("INSERT INTO commits(seq,operation_id,auth_id,action_digest,effect_digest,result_digest,previous_commitment,commit_digest,signature) VALUES(?,?,?,?,?,?,?,?,?)", (body["seq"], body["operation_id"], body["auth_id"], body["action_digest"], body["effect_digest"], body["result_digest"], body["previous_commitment"], commit_digest, signature))
            db.commit()
            return {**body, "commit_digest": commit_digest, "signature": signature, "witness_key_id": sha_hex(bytes(self.verify_key))}
        finally:
            db.close()

    def verify(self, record: dict[str, Any], material: Material, effect: dict[str, Any]) -> bool:
        required = {"seq", "operation_id", "auth_id", "action_digest", "effect_digest", "result_digest", "previous_commitment", "commit_digest", "signature"}
        if set(record) != required or record["operation_id"] != material.operation_id or record["auth_id"] != material.auth_id or record["action_digest"] != material.action_digest or record["effect_digest"] != effect["effect_digest"] or record["result_digest"] != effect["result_digest"]:
            return False
        body = {key: record[key] for key in ("seq", "operation_id", "auth_id", "action_digest", "effect_digest", "result_digest", "previous_commitment")}
        if sha_hex(WITNESS_DOMAIN + canonical(body)) != record["commit_digest"]:
            return False
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("SELECT seq,operation_id,auth_id,action_digest,effect_digest,result_digest,previous_commitment,commit_digest,signature FROM commits WHERE seq=?", (record["seq"],)).fetchone()
            expected = [record[key] for key in ("seq", "operation_id", "auth_id", "action_digest", "effect_digest", "result_digest", "previous_commitment", "commit_digest", "signature")]
            if row is None or list(row) != expected:
                return False
            predecessor = db.execute("SELECT commit_digest FROM commits WHERE seq=?", (record["seq"] - 1,)).fetchone()
            if record["seq"] == 1:
                if record["previous_commitment"] != "0" * 64:
                    return False
            elif predecessor is None or record["previous_commitment"] != predecessor[0]:
                return False
        try:
            self.verify_key.verify(WITNESS_DOMAIN + canonical({**body, "commit_digest": record["commit_digest"]}), unb64(record["signature"]))
            return True
        except (BadSignatureError, ValueError, TypeError):
            return False

    def head(self) -> tuple[int, str]:
        with closing(sqlite3.connect(self.path)) as db, db:
            return self._head(db)

    def operation(self, operation_id: str) -> dict[str, Any] | None:
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("SELECT seq,operation_id,auth_id,action_digest,effect_digest,result_digest,previous_commitment,commit_digest,signature FROM commits WHERE operation_id=?", (operation_id,)).fetchone()
            if row is None:
                return None
            return {**dict(zip(("seq", "operation_id", "auth_id", "action_digest", "effect_digest", "result_digest", "previous_commitment", "commit_digest", "signature"), row)), "witness_key_id": sha_hex(bytes(self.verify_key))}

    def fresh(self, record: dict[str, Any]) -> bool:
        """A local current-head check; not an independent trust-domain claim."""
        return self.head() == (record["seq"], record["commit_digest"])


class Receipt:
    def __init__(self, signing_key: SigningKey):
        self.signing_key = signing_key
        self.verify_key = signing_key.verify_key

    @staticmethod
    def body(material: Material, effect: dict[str, Any], witness: dict[str, Any]) -> dict[str, Any]:
        consumption = {
            "issuer_namespace": material.auth["issuer_namespace"], "issuer_key_id": material.auth["issuer_key_id"],
            "grant_id": material.auth["grant_id"], "authorization_identity_digest": material.auth_id,
            "signed_grant_digest": material.grant_digest, "operation_id": material.operation_id,
            "authorization_request_digest": material.request_digest, "full_core_request_digest": material.full_digest,
            "action_digest": material.action_digest, "resource": material.request["resource"],
        }
        return {
            "schema": "guardian.receipt-lineage.v2", **consumption,
            "consumption_commitment": domain_hex(b"guardian.v3.consumption.v1\0", consumption),
            "recovery_state": "RECEIPT_ISSUED", "effect_service_id": "local-effect-service-v1",
            "effect_digest": effect["effect_digest"], "authenticated_effect_outcome": "COMMITTED",
            "result_digest": effect["result_digest"], "witness_id": "local-witness-v1",
            "commit_sequence": witness["seq"], "previous_commitment": witness["previous_commitment"],
            "commit_digest": witness["commit_digest"], "witness_signature": witness["signature"],
            "inclusion_proof": witness["commit_digest"], "consistency_proof": witness["previous_commitment"],
            "freshness_challenge": "LOCAL_NOT_INDEPENDENT", "witness_head": witness["commit_digest"],
            "witness_key_id": witness["witness_key_id"],
        }

    def issue(self, material: Material, effect: dict[str, Any], witness: dict[str, Any]) -> dict[str, Any]:
        body = self.body(material, effect, witness)
        return {**body, "signature": b64(self.signing_key.sign(RECEIPT_DOMAIN + canonical(body)).signature)}

    def verify(self, receipt: dict[str, Any], material: Material, effect: dict[str, Any], witness: Witness) -> bool:
        try:
            record = witness.operation(material.operation_id)
            if not isinstance(receipt, dict) or record is None:
                return False
            body = {key: value for key, value in receipt.items() if key != "signature"}
            expected = self.body(material, effect, record)
            if canonical(body) != canonical(expected):
                return False
            self.verify_key.verify(RECEIPT_DOMAIN + canonical(body), unb64(receipt["signature"]))
            return witness.verify({k: v for k, v in record.items() if k != "witness_key_id"}, material, effect)
        except (BadSignatureError, ValueError, TypeError, KeyError):
            return False


class V3Adapter:
    def __init__(self, root: str | Path, issuer_verify_key: bytes, client_verify_key: bytes, client_id: str, broker_signing_key: SigningKey, witness: Witness, effect_service: EffectService, receipt: Receipt, now: int = NOW, verifier: GrantVerifier | None = None):
        self.root = Path(root)
        self.registry = AuthorizationRegistry(self.root / "registry.sqlite")
        self.verifier = verifier or GrantVerifier(issuer_verify_key, now=now)
        self.client_verify_key = client_verify_key
        self.client_id = client_id
        self.broker_signing_key = broker_signing_key
        self.core = CoreExecutionV3(effect_service, broker_signing_key)
        self.effect_service = effect_service
        self.witness = witness
        self.receipt = receipt

    def _response(self, status: str, reason: str, material: Material | None = None, receipt: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"schema": "guardian.ipc-response.v03", "status": status, "reason": reason, "operation_id": material.operation_id if material else None, "authorization_identity": material.auth_id if material else None, "receipt": receipt}

    @staticmethod
    def _match_committed_effect(row, effect):
        if row["state"] in {"EFFECT_COMMITTED", "WITNESS_COMMITTED", "RECEIPT_ISSUED"}:
            if any(row[key] != effect[key] for key in ("effect_digest", "result_digest")):
                raise V3Error("REGISTRY_EFFECT_CONFLICT")

    def _stored_commit_response(self, material: Material, row: sqlite3.Row) -> dict[str, Any]:
        try:
            receipt = json.loads(row["receipt_json"])
            effect = self.effect_service.observe(material)
            self._match_committed_effect(row, effect)
            witness = self.witness.operation(material.operation_id)
            if (witness is None or json.loads(row["witness_json"]) != witness
                or not self.receipt.verify(receipt, material, effect, self.witness)):
                return self._response("HOLD", "LINEAGE_UNVERIFIABLE", material)
        except (V3Error, ValueError, KeyError, TypeError, OSError, sqlite3.Error):
            return self._response("HOLD", "LINEAGE_UNVERIFIABLE", material)
        return self._response("COMMITTED", "ALREADY_COMMITTED", material, receipt)

    def _load(self, raw: bytes, peer: dict[str, Any]) -> tuple[dict[str, Any], Material, dict[str, str]]:
        env = decode_envelope(raw)
        peer_identity = authenticate_peer(peer, self.client_verify_key, self.client_id)
        material = self.verifier.verify(env)
        if peer_identity["actor"] != material.auth["actor"]:
            raise PermissionError("IPC_ACTOR_MISMATCH")
        return env, material, peer_identity

    def execute(self, raw: bytes, peer: dict[str, Any], execution_id: str, crash_point: str | None = None) -> dict[str, Any]:
        material = None
        try:
            _env, material, _peer = self._load(raw, peer)
            if crash_point == "before_consumption":
                raise SimulatedCrash("before_consumption")
            row, inserted = self.registry.reserve(material, execution_id)
            if not inserted:
                if row["state"] == "RECEIPT_ISSUED":
                    response = self._stored_commit_response(material, row)
                    self.registry.attempt(execution_id, material.auth_id, response["status"], response["reason"], row["state"])
                    return response
                if row["state"] in ("EFFECT_UNKNOWN", "RESERVED", "EFFECT_PENDING", "EFFECT_COMMITTED", "WITNESS_COMMITTED"):
                    response = self._response("HOLD", "RECOVERY_REQUIRED", material)
                    self.registry.attempt(execution_id, material.auth_id, response["status"], response["reason"], row["state"])
                    return response
            if crash_point == "after_reservation":
                raise SimulatedCrash("after_reservation")
            self.registry.transition(material, "RESERVED", "EFFECT_PENDING")
            if crash_point == "after_consumption":
                raise SimulatedCrash("after_consumption")
            try:
                self.core.execute("guardian-v3-adapter", material)
            except V3Error as exc:
                if str(exc) in {"EFFECT_SERVICE_UNAVAILABLE", "EFFECT_OUTCOME_UNKNOWN", "FILE_PRECONDITION"}:
                    self.registry.transition(material, "EFFECT_PENDING", "EFFECT_UNKNOWN")
                    response = self._response("HOLD", str(exc) if str(exc) != "FILE_PRECONDITION" else "EFFECT_OUTCOME_UNKNOWN", material)
                    self.registry.attempt(execution_id, material.auth_id, response["status"], response["reason"], "EFFECT_UNKNOWN")
                    return response
                raise
            try:
                effect = self.effect_service.observe(material)
            except (V3Error, ValueError, TypeError, KeyError, OSError, sqlite3.Error):
                return self._response("HOLD", "EVIDENCE_UNVERIFIABLE", material)
            self.registry.transition(material, "EFFECT_PENDING", "EFFECT_COMMITTED", effect_digest=effect["effect_digest"], result_digest=effect["result_digest"])
            if crash_point == "after_effect":
                raise SimulatedCrash("after_effect")
            try:
                witness = self.witness.append(material, effect)
            except V3Error as exc:
                if str(exc) == "WITNESS_UNAVAILABLE":
                    response = self._response("HOLD", "WITNESS_UNAVAILABLE", material)
                    self.registry.attempt(execution_id, material.auth_id, response["status"], response["reason"], "EFFECT_COMMITTED")
                    return response
                raise
            self.registry.transition(material, "EFFECT_COMMITTED", "WITNESS_COMMITTED", witness_json=json.dumps(witness, sort_keys=True, separators=(",", ":")))
            if crash_point == "after_witness":
                raise SimulatedCrash("after_witness")
            receipt = self.receipt.issue(material, effect, witness)
            if not self.receipt.verify(receipt, material, effect, self.witness):
                return self._response("HOLD", "LINEAGE_UNVERIFIABLE", material)
            self.registry.transition(material, "WITNESS_COMMITTED", "RECEIPT_ISSUED", receipt_json=json.dumps(receipt, sort_keys=True, separators=(",", ":")))
            response = self._response("COMMITTED", "COMMITTED", material, receipt)
            if crash_point == "after_receipt":
                raise SimulatedCrash("after_receipt")
            self.registry.attempt(execution_id, material.auth_id, response["status"], response["reason"], "RECEIPT_ISSUED")
            return response
        except SimulatedCrash:
            raise
        except (V3Error, PermissionError, ValueError, KeyError) as exc:
            response = self._response("REJECTED", str(exc), material)
            self.registry.attempt(execution_id, material.auth_id if material else None, response["status"], response["reason"], None)
            return response

    def recover(self, raw: bytes, peer: dict[str, Any], challenge: str, os_actor: str) -> dict[str, Any]:
        """Reconcile an existing authorization. This path cannot reserve or invoke effects."""
        try:
            authenticate_recovery_peer(peer, self.client_verify_key, self.client_id, challenge, raw, os_actor)
            env = decode_recovery(raw)
            material = self.verifier.verify(env)
            if os_actor != material.auth["actor"]:
                raise PermissionError("IPC_ACTOR_MISMATCH")
        except (V3Error, PermissionError, ValueError, KeyError, TypeError) as exc:
            return self._response("REJECTED", str(exc))

        db = self.registry.connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM authorizations WHERE issuer_namespace=? AND grant_id=?",
                             (material.auth["issuer_namespace"], material.auth["grant_id"])).fetchone()
            if row is None:
                return self._response("HOLD", "NO_PRIOR_AUTHORIZATION", material)
            if not self.registry.matches(row, material):
                return self._response("REJECTED", "AUTHORIZATION_ID_CONFLICT")
            if row["state"] == "RECEIPT_ISSUED":
                return self._stored_commit_response(material, row)
            if row["state"] not in {"EFFECT_PENDING", "EFFECT_UNKNOWN", "EFFECT_COMMITTED", "WITNESS_COMMITTED"}:
                return self._response("HOLD", "EFFECT_OUTCOME_UNKNOWN", material)

            effect = self.effect_service.observe(material)
            self._match_committed_effect(row, effect)
            witness = self.witness.operation(material.operation_id)
            if row["state"] == "WITNESS_COMMITTED":
                if witness is None or json.loads(row["witness_json"]) != witness:
                    return self._response("HOLD", "LINEAGE_UNVERIFIABLE", material)
            if witness is None:
                witness = self.witness.append(material, effect)
            receipt = self.receipt.issue(material, effect, witness)
            if not self.receipt.verify(receipt, material, effect, self.witness):
                return self._response("HOLD", "LINEAGE_UNVERIFIABLE", material)
            db.execute("""UPDATE authorizations SET state='RECEIPT_ISSUED',effect_digest=?,result_digest=?,
                          witness_json=?,receipt_json=? WHERE issuer_namespace=? AND grant_id=?""",
                       (effect["effect_digest"], effect["result_digest"], canonical(witness).decode("ascii"),
                        canonical(receipt).decode("ascii"), material.auth["issuer_namespace"], material.auth["grant_id"]))
            db.commit()
            return self._response("COMMITTED", "RECOVERED_COMMITTED_EFFECT", material, receipt)
        except (V3Error, ValueError, KeyError, TypeError, OSError, sqlite3.Error):
            return self._response("HOLD", "EVIDENCE_UNVERIFIABLE", material)
        finally:
            db.close()

    def legacy_v02(self, raw: bytes, execution_id: str) -> dict[str, Any]:
        response = self._response("REJECTED", "LEGACY_PATH_DISABLED")
        self.registry.attempt(execution_id, None, response["status"], response["reason"], None)
        return response


def build_peer(signing_key: SigningKey, client_id: str = "guardian-v3-client", actor: str = ACTOR, nonce: str = "0" * 64) -> dict[str, str]:
    body = {"schema": "guardian.ipc.v03", "client_id": client_id, "actor": actor, "nonce": nonce}
    return {**body, "signature": b64(signing_key.sign(b"guardian.ipc.v03.peer-attestation.v1\0" + canonical(body)).signature)}


def build_material(signing_key: SigningKey, grant_id: str, content: str = "payload-α", *, instance_id: str = INSTANCE_ID,
                   issuer_namespace: str = ISSUER_NAMESPACE, actor: str = ACTOR, action: str = "protect",
                   resource: str = RESOURCE, scope: str = SCOPE, policy_digest: str = POLICY_DIGEST,
                   policy_version: int = 1, before_sha256: str | None = None, now: int = NOW,
                   expires_at: int | None = None) -> dict[str, Any]:
    before_sha256 = before_sha256 or sha_hex(EMPTY_BYTES)
    expires_at = expires_at if expires_at is not None else now + 600
    request_without_nonce = {"schema": "guardian.action.v0", "actor": actor, "action": action, "resource": resource, "scope": scope, "policy_version": policy_version, "expires_at": expires_at, "content": content, "evidence": {"before_sha256": before_sha256}}
    req_digest = authorization_request_digest(request_without_nonce)
    act = action_digest(action, resource, scope, policy_digest, policy_version, req_digest)
    op = operation_id(issuer_namespace, grant_id, act)
    nonce = replay_nonce(op)
    request = {**request_without_nonce, "nonce": nonce}
    candidate = {"instance_id": instance_id, "policy_digest": policy_digest, "action": action, "resource": resource, "content": content}
    auth = {"schema": "guardian.auth-adapter.v1", "sig_alg": "Ed25519", "issuer_namespace": issuer_namespace, "issuer_key_id": sha_hex(bytes(signing_key.verify_key)), "grant_id": grant_id, "target_instance": instance_id, "actor": actor, "policy_digest": policy_digest, "policy_version": policy_version, "action": action, "resource": resource, "scope": scope, "authorization_request_digest": req_digest, "candidate_request_digest": sha_hex(canonical(candidate)), "action_digest": act, "operation_id": op, "core_replay_nonce": nonce, "before_sha256": before_sha256, "not_before": now - 10, "expires_at": expires_at, "key_valid_until": now + 3600}
    auth["signature"] = b64(signing_key.sign(b"guardian.auth-adapter.v1\0" + canonical(auth)).signature)
    return {"candidate_request": candidate, "request": request, "authorization": auth}


def envelope(material: dict[str, Any], attempt: str = "attempt-1") -> bytes:
    request_id = sha_hex(("request:" + attempt).encode())
    client_nonce = sha_hex(("client:" + attempt).encode())
    return json.dumps({"schema": "guardian.ipc.v03", "request_id": request_id, "client_nonce": client_nonce, **material}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
