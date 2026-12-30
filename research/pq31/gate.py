"""Research adapter. Trusted local state feed and clock. No modification of v03 bytes."""
from contextvars import ContextVar
from contextlib import closing
import sqlite3
from dataclasses import dataclass
from hashlib import sha256
from subprocess import SubprocessError
from threading import Lock

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from guardian.integration_v3 import (GrantVerifier, RECEIPT_DOMAIN, V3Error, b64,
                                     decode_envelope, unb64)
from guardian.policy import canonical
from guardian.receiptos_witness_v2 import rvr_recompute
from . import crypto
from .policy import authority


def digest(data):
    return sha256(data).hexdigest()


def challenge(m, s):
    return b"guardian.pq31.grant-companion.v1\0" + canonical({
        "state": s.digest(), "grant": m.grant_digest, "operation": m.operation_id,
        "request": m.full_digest, "issuer": m.auth["issuer_key_id"],
        "actor": m.auth["actor"], "action": m.action_digest,
    })


@dataclass(frozen=True)
class Companion:
    state: str
    signature: bytes


def attachment(m, proof, receipt):
    return b"guardian.pq31.observation.v1\0" + canonical({
        "operation": m.operation_id, "state": proof.state,
        "proof": digest(proof.signature), "receipt": digest(canonical(receipt)),
    })


class Gate:
    """One agent per gate. Use as V3Adapter.verifier. Only execute supplies context."""
    def __init__(self, issuer_public, initial, observer, pin_db, clock):
        self.issuer = issuer_public
        self.observer = observer
        self._lock = Lock()
        self._head = initial
        self.clock = clock
        self.pin_db = pin_db
        with closing(sqlite3.connect(pin_db)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS pins (id TEXT PRIMARY KEY, grant_hash TEXT, state TEXT)")
        self._pending = ContextVar("pending", default=None)

    def advance(self, new):
        """Administrative input only. Position is a total order, including within a block."""
        with self._lock:
            old = self._head
            if (new.identity() != old.identity() or new.position <= old.position or new.at < old.at
                    or new.acquired < old.acquired or new.bound_at < old.bound_at
                    or new.delegation_epoch < old.delegation_epoch
                    or (new.owner != old.owner and new.acquired <= old.position)
                    or (old.terminal and not new.terminal)
                    or (old.revoked and not new.revoked and new.public == old.public)):
                raise ValueError("INVALID_TRANSITION")
            self._head = new

    def _fresh(self):
        when = self.clock()
        return type(when) is int and self._head.at == when

    def _pin(self, m, state, create=False):
        # The issuer is trusted to register grants here at issuance, before distribution.
        with closing(sqlite3.connect(self.pin_db)) as db, db:
            row = (m.auth_id, m.grant_digest, state.digest())
            if create:
                db.execute("INSERT OR IGNORE INTO pins VALUES(?,?,?)", row)
            stored = db.execute("SELECT id,grant_hash,state FROM pins WHERE id=?", (m.auth_id,)).fetchone()
            return stored == row

    def prepare(self, raw):
        """Trusted issuer hook at issuance, never a network method. Pin once per grant ID."""
        with self._lock:
            state = self._head
            m = GrantVerifier(self.issuer, now=state.at).verify(decode_envelope(raw))
            if not self._fresh() or authority(state, m.auth["actor"]) != "ALLOW":
                raise V3Error("ISSUANCE_BLOCKED")
            if not self._pin(m, state, create=True):
                raise V3Error("GRANT_ALREADY_BOUND")
            return challenge(m, state), state.digest()

    def verify(self, envelope):
        """Invoked inside Guardian after IPC authentication and before registry.reserve."""
        pending = self._pending.get()
        if pending is None:
            raise V3Error("PQ_CONTEXT_REQUIRED")
        proof, checked = pending
        s = self._head
        m = GrantVerifier(self.issuer, now=s.at).verify(envelope)
        if authority(s, m.auth["actor"]) != "ALLOW":
            raise V3Error("NO_LIVE_AUTHORITY")
        try:
            pinned = self._pin(m, s)
        except sqlite3.Error as exc:
            raise V3Error("PQ_PIN_STORE_UNAVAILABLE") from exc
        if (not pinned
                or type(proof) is not Companion or proof.state != s.digest()):
            raise V3Error("STALE_OR_MISSING_BINDING")
        try:
            valid = crypto.verify(s.algorithm, s.public, challenge(m, s), proof.signature)
        except (OSError, SubprocessError) as exc:
            raise V3Error("PQ_BACKEND_UNAVAILABLE") from exc
        if not valid:
            raise V3Error("PQ_SIGNATURE")
        if not self._fresh():
            raise V3Error("PQ_STALE_TIME")
        checked.append(m)
        return m

    def _observation(self, material, proof, receipt):
        return self.observer.sign(attachment(material, proof, receipt)).signature

    def execute(self, adapter, raw, peer, execution_id, proof):
        # Serialize state-feed updates through commit in this process only.
        with self._lock:
            if adapter.verifier is not self:
                raise ValueError("UNGUARDED_ADAPTER")
            s = self._head
            if authority(s, s.actor) == "HOLD":
                return {"status": "HOLD", "reason": "INSUFFICIENT_HISTORY", "receipt": None}
            checked = []
            token = self._pending.set((proof, checked))
            try:
                result = adapter.execute(raw, peer, execution_id)
            finally:
                self._pending.reset(token)
            if result["reason"] in {"PQ_BACKEND_UNAVAILABLE", "PQ_PIN_STORE_UNAVAILABLE", "PQ_STALE_TIME"}:
                return dict(result, status="HOLD")
            if (result["status"], result["reason"]) == ("COMMITTED", "COMMITTED"):
                result["pq_observation"] = self._observation(checked[0], proof, result["receipt"])
            return result


def historical(raw, proof, receipt, observation, effect_bytes, *, history,
               issuer_public, receipt_public, observer_public):
    """Verify using externally pinned public keys and trusted historical records only."""
    def outcome(value):
        return {"evidence": value, "execution_authorized": False, "grant": None}

    if type(proof) is not Companion or type(proof.state) is not str:
        return outcome("REFUTED")
    s = history.get(proof.state)
    if s is None or authority(s, s.actor) == "HOLD":
        return outcome("UNVERIFIABLE")
    if s.digest() != proof.state or len({issuer_public, receipt_public, observer_public}) != 3:
        return outcome("REFUTED")
    try:
        m = GrantVerifier(issuer_public, now=s.at).verify(decode_envelope(raw))
        VerifyKey(observer_public).verify(attachment(m, proof, receipt), observation)
        body = {k: v for k, v in receipt.items() if k != "signature"}
        VerifyKey(receipt_public).verify(RECEIPT_DOMAIN + canonical(body), unb64(receipt["signature"]))
        expected = {
            "schema": "guardian.receipt-lineage.v2", "operation_id": m.operation_id,
            "signed_grant_digest": m.grant_digest, "full_core_request_digest": m.full_digest,
            "authorization_identity_digest": m.auth_id, "action_digest": m.action_digest,
            "resource": m.request["resource"], "authenticated_effect_outcome": "COMMITTED",
            "issuer_key_id": m.auth["issuer_key_id"],
        }
        if any(body[k] != v for k, v in expected.items()):
            return outcome("REFUTED")
        if authority(s, m.auth["actor"]) != "ALLOW" or not crypto.verify(
                s.algorithm, s.public, challenge(m, s), proof.signature):
            return outcome("REFUTED")
        inputs = {"guardian": {"resource": body["resource"], "operation_id": m.operation_id},
                  "effect": {"status": "COMMITTED", "bytes_b64": b64(effect_bytes),
                             "effect_digest": body["effect_digest"], "result_digest": body["result_digest"]}}
        return outcome("VERIFIED_SCOPED" if rvr_recompute(inputs)["status"] == "VERIFIED" else "REFUTED")
    except (OSError, SubprocessError):
        return outcome("UNVERIFIABLE")
    except (BadSignatureError, V3Error, ValueError, TypeError, KeyError, AttributeError, PermissionError):
        return outcome("REFUTED")
