"""Single-writer local evidence recovery for the PQ lab. No new dispatch on recovery."""
from contextlib import closing
from contextvars import ContextVar
import sqlite3
from subprocess import SubprocessError

from nacl.exceptions import BadSignatureError

from guardian.integration_v3 import GrantVerifier, V3Error
from guardian.policy import canonical
from . import crypto
from .gate import Companion, Gate, attachment, challenge, digest
from .policy import authority


def intent(material, proof):
    return b"guardian.pq31.precommit.v1\0" + canonical({
        "operation": material.operation_id, "state": proof.state,
        "grant": material.grant_digest, "request": material.full_digest,
        "signature": digest(proof.signature)})


def hold(reason):
    return dict(status="HOLD", reason=reason, receipt=None, execution_authorized=False, grant=None)


class JournalGate(Gate):
    """history is an operator-controlled snapshot lookup, never part of an IPC request."""
    def __init__(self, *args, history, **kwargs):
        super().__init__(*args, **kwargs)
        self.history = history
        self._restore = ContextVar("restore", default=None)
        self._active = ContextVar("active_adapter", default=None)
        with closing(self._open()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS admissions (
                operation TEXT PRIMARY KEY, state TEXT NOT NULL, signature BLOB NOT NULL,
                attestation BLOB NOT NULL, observation BLOB)""")

    def _open(self):
        db = sqlite3.connect(self.pin_db)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _record(self, m, proof):
        # No reconstruction from a cached receipt. An already reserved grant must
        # have a matching precommit in place even if this request is otherwise valid.
        adapter = self._active.get()
        with closing(self._open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            saved = db.execute("SELECT state,signature,attestation FROM admissions WHERE operation=?",
                               (m.operation_id,)).fetchone()
            if saved is None:
                if adapter.registry.get(m) is not None:
                    raise V3Error("ABSENT_PRECOMMIT")
                signed = self.observer.sign(intent(m, proof)).signature
                db.execute("INSERT INTO admissions VALUES(?,?,?,?,NULL)",
                           (m.operation_id, proof.state, proof.signature, signed))
            else:
                if saved[:2] != (proof.state, proof.signature):
                    raise V3Error("COMPANION_CONFLICT")
                self.observer.verify_key.verify(intent(m, proof), saved[2])

    def _read(self, envelope, checked):
        # Called by V3Adapter.recover only after authenticating the recovery transcript.
        op = envelope["authorization"]["operation_id"]
        if type(op) is not str:
            raise V3Error("OPERATION_ID")
        with closing(self._open()) as db:
            saved = db.execute("SELECT state,signature,attestation FROM admissions WHERE operation=?",
                               (op,)).fetchone()
        if saved is None:
            raise V3Error("ABSENT_PRECOMMIT")
        proof = Companion(*saved[:2])
        s = self.history.get(proof.state)
        if s is None or s.digest() != proof.state or s.identity() != self._head.identity():
            raise V3Error("MISSING_SNAPSHOT")
        m = GrantVerifier(self.issuer, now=s.at).verify(envelope)
        self.observer.verify_key.verify(intent(m, proof), saved[2])
        if (authority(s, m.auth["actor"]) != "ALLOW" or not self._pin(m, s)
                or not crypto.verify(s.algorithm, s.public, challenge(m, s), proof.signature)):
            raise V3Error("UNVERIFIED_PRECOMMIT")
        checked.append((m, proof))
        return m

    def verify(self, envelope):
        try:
            checked = self._restore.get()
            if checked is not None:
                return self._read(envelope, checked)
            m = super().verify(envelope)
            proof, _ = self._pending.get()
            self._record(m, proof)
            if not self._fresh():
                raise V3Error("PQ_STALE_TIME")
            return m
        except (sqlite3.Error, OSError, SubprocessError, BadSignatureError, TypeError) as exc:
            raise V3Error("JOURNAL_UNAVAILABLE") from exc

    def _observation(self, material, proof, receipt):
        with closing(self._open()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state,signature,attestation,observation FROM admissions WHERE operation=?",
                             (material.operation_id,)).fetchone()
            if row is None or row[:2] != (proof.state, proof.signature):
                raise V3Error("ABSENT_PRECOMMIT")
            self.observer.verify_key.verify(intent(material, proof), row[2])
            data = attachment(material, proof, receipt)
            value = row[3]
            if value is None:
                value = self.observer.sign(data).signature
                db.execute("UPDATE admissions SET observation=? WHERE operation=? AND observation IS NULL",
                           (value, material.operation_id))
            self.observer.verify_key.verify(data, value)
            return value

    def execute(self, adapter, raw, peer, execution_id, proof):
        token = self._active.set(adapter)
        try:
            result = super().execute(adapter, raw, peer, execution_id, proof)
            if result["reason"] in {"JOURNAL_UNAVAILABLE", "ABSENT_PRECOMMIT"}:
                return hold(result["reason"])
            return result
        except (sqlite3.Error, OSError, BadSignatureError, V3Error, TypeError):
            return hold("RECONCILIATION_REQUIRED")
        finally:
            self._active.reset(token)

    def recover(self, adapter, frame, peer, nonce, actor):
        """Authenticated observation only. The v03 path reconciles existing records."""
        with self._lock:
            if adapter.verifier is not self:
                raise ValueError("UNGUARDED_ADAPTER")
            checked = []
            token = self._restore.set(checked)
            try:
                result = adapter.recover(frame, peer, nonce, actor)
            finally:
                self._restore.reset(token)
            if result["reason"] in {"MISSING_SNAPSHOT", "ABSENT_PRECOMMIT", "JOURNAL_UNAVAILABLE",
                                    "UNVERIFIED_PRECOMMIT"}:
                return hold(result["reason"])
            result.update(execution_authorized=False, grant=None)
            if result["status"] != "COMMITTED":
                return result
            (m, proof), = checked
            try:
                observation = self._observation(m, proof, result["receipt"])
            except (V3Error, sqlite3.Error, OSError, BadSignatureError, TypeError):
                return hold("OBSERVATION_UNVERIFIABLE")
            return dict(result, status="EVIDENCE_RECOVERED", pq_observation=observation, companion=proof)
