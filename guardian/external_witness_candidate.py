"""Local research candidate for an append-only external checkpoint witness.

This is a laboratory implementation only.  SQLite, the process, its key and
its restore authority are local and may share an administrator with Guardian.
It is therefore not independent freshness or coordinated-rollback evidence.
"""
from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from .external_checkpoint_adapter import canonical, digest, key_id, record_digest


WITNESS_SCHEMA = "guardian.external-witness.v1"
COMMIT_DOMAIN = b"guardian.external-witness.commit.v1\0"
HEAD_DOMAIN = b"guardian.external-witness.head.v1\0"


class WitnessCandidateError(ValueError):
    pass


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def commit_digest(epoch: str, sequence: int, previous: str | None, checkpoint_digest: str) -> str:
    body = {"epoch": epoch, "sequence": sequence, "previous_commitment": previous, "checkpoint_digest": checkpoint_digest}
    return hashlib.sha256(COMMIT_DOMAIN + canonical(body)).hexdigest()


class LocalExternalWitness:
    """Compare-and-append witness with authenticated head and inclusion proof."""

    trust_class = "LOCAL_MODEL"

    def __init__(self, path: str | Path, signing_key: SigningKey, witness_id: str = "guardian-v3-local-witness"):
        self.path = str(path)
        self.signing_key = signing_key
        self.verify_key = signing_key.verify_key
        self.witness_id = witness_id
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS commits (epoch TEXT NOT NULL, sequence INTEGER NOT NULL, previous_commitment TEXT, checkpoint_digest TEXT NOT NULL, commit_digest TEXT NOT NULL UNIQUE, checkpoint_json TEXT NOT NULL, signature TEXT NOT NULL, commit_signature TEXT NOT NULL, PRIMARY KEY(epoch, sequence))")

    def _head(self, db: sqlite3.Connection) -> dict[str, Any]:
        row = db.execute("SELECT * FROM commits ORDER BY sequence DESC LIMIT 1").fetchone()
        if row is None:
            return {"epoch": None, "sequence": 0, "commit_digest": None, "witness_id": self.witness_id, "witness_key_id": key_id(bytes(self.verify_key))}
        cols = [item[1] for item in db.execute("PRAGMA table_info(commits)").fetchall()]
        record = dict(zip(cols, row))
        return {"epoch": record["epoch"], "sequence": record["sequence"], "commit_digest": record["commit_digest"], "witness_id": self.witness_id, "witness_key_id": key_id(bytes(self.verify_key))}

    def head(self) -> dict[str, Any]:
        with closing(sqlite3.connect(self.path)) as db:
            head = self._head(db)
        signature = self.signing_key.sign(HEAD_DOMAIN + canonical(head)).signature
        return {"schema": WITNESS_SCHEMA + ".head", "head": head, "signature": _b64(signature), "trust_class": self.trust_class}

    def append(self, checkpoint: dict[str, Any], *, expected_previous_commitment: str | None, expected_epoch: str, expected_sequence: int, challenge_digest: str) -> dict[str, Any]:
        if not isinstance(checkpoint, dict) or set(checkpoint) != {"record", "signature"}:
            raise WitnessCandidateError("CHECKPOINT_ENVELOPE")
        record = checkpoint["record"]
        if not isinstance(record, dict) or record.get("authority") != "NONE":
            raise WitnessCandidateError("AUTHORITY_ESCALATION")
        if record.get("witness_id") != self.witness_id or record.get("witness_key_id") != key_id(bytes(self.verify_key)):
            raise WitnessCandidateError("WITNESS_IDENTITY")
        if record.get("epoch") != expected_epoch or record.get("sequence") != expected_sequence:
            raise WitnessCandidateError("SEQUENCE")
        if record.get("freshness_challenge_digest") != challenge_digest:
            raise WitnessCandidateError("FRESHNESS_CHALLENGE")
        try:
            VerifyKey(bytes(self.verify_key)).verify(b"guardian.external-checkpoint.v1\0" + canonical(record), _unb64(checkpoint["signature"]))
        except (BadSignatureError, ValueError, TypeError) as exc:
            raise WitnessCandidateError("CHECKPOINT_SIGNATURE") from exc
        cp_digest = record_digest(record)
        previous = record.get("previous_checkpoint_digest")
        if previous != expected_previous_commitment:
            raise WitnessCandidateError("PREDECESSOR")
        commit = commit_digest(expected_epoch, expected_sequence, expected_previous_commitment, cp_digest)
        commit_body = {"epoch": expected_epoch, "sequence": expected_sequence, "previous_commitment": expected_previous_commitment, "checkpoint_digest": cp_digest, "commit_digest": commit}
        commit_signature = _b64(self.signing_key.sign(COMMIT_DOMAIN + canonical(commit_body)).signature)
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                head = self._head(db)
                if head["epoch"] not in (None, expected_epoch) or head["sequence"] + 1 != expected_sequence or head["commit_digest"] != expected_previous_commitment:
                    raise WitnessCandidateError("COMPARE_APPEND_CONFLICT")
                db.execute("INSERT INTO commits(epoch,sequence,previous_commitment,checkpoint_digest,commit_digest,checkpoint_json,signature,commit_signature) VALUES(?,?,?,?,?,?,?,?)", (expected_epoch, expected_sequence, expected_previous_commitment, cp_digest, commit, json.dumps(checkpoint, sort_keys=True, separators=(",", ":")), checkpoint["signature"], commit_signature))
                db.commit()
            except Exception:
                db.rollback()
                raise
        return {"schema": WITNESS_SCHEMA + ".inclusion", "checkpoint": checkpoint, "checkpoint_digest": cp_digest, "commit": commit_body, "commit_signature": commit_signature, "head": self.head(), "trust_class": self.trust_class}

    def verify_inclusion(self, proof: dict[str, Any]) -> bool:
        if not isinstance(proof, dict) or proof.get("schema") != WITNESS_SCHEMA + ".inclusion":
            return False
        commit = proof.get("commit")
        if not isinstance(commit, dict):
            return False
        if commit.get("commit_digest") != commit_digest(commit.get("epoch"), commit.get("sequence"), commit.get("previous_commitment"), proof.get("checkpoint_digest")):
            return False
        try:
            self.verify_key.verify(COMMIT_DOMAIN + canonical(commit), _unb64(proof["commit_signature"]))
            self.verify_key.verify(b"guardian.external-checkpoint.v1\0" + canonical(proof["checkpoint"]["record"]), _unb64(proof["checkpoint"]["signature"]))
        except (BadSignatureError, ValueError, TypeError, KeyError):
            return False
        return proof.get("checkpoint_digest") == record_digest(proof["checkpoint"]["record"])
