from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import gc
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nacl.signing import SigningKey

from guardian.integration_v3 import (ACTOR, NOW, GrantVerifier, Receipt, V3Adapter, V3Error,
                                     Witness, build_material, build_peer, decode_envelope, envelope)
from .crypto import TestSigner, verify
from .custody import read_case
from .gate import Gate, Companion, challenge, historical
from .policy import State, authority, delegated_signature
from .reference import cases
from guardian.process_effect import ProcessEffectService


def pub(k):
    return bytes(k.verify_key)


def flip(data):
    return bytes([data[0] ^ 1]) + data[1:]


def initial(key):
    return State(31337, "lab-registry", "agent-7", 5, NOW, "seller", 1, "seller", 2,
                 ACTOR, 1, "app-key-A", key.algorithm, key.public, NOW - 1, NOW + 500)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.ml = TestSigner(Path(tmp.name) / "ml", "ML-DSA-65")
        cls.slh = TestSigner(Path(tmp.name) / "slh", "SLH-DSA-SHA2-128s")

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(gc.collect)
        self.root = Path(tmp.name)
        self.issuer, self.client, self.broker, self.receipt, self.observer = (
            SigningKey.generate() for _ in range(5))
        self.peer = build_peer(self.client)
        self.s = initial(self.ml)
        self.pin_db = self.root / "pins.db"
        self.now = NOW
        self.gate = Gate(pub(self.issuer), self.s, self.observer, self.pin_db, lambda: self.now)
        self.service = ProcessEffectService(self.root / "effect.db", pub(self.broker),
                                            self.broker, self.root / "worker")
        self.adapter = V3Adapter(self.root / "broker", pub(self.issuer), pub(self.client),
                                 "guardian-v3-client", self.broker,
                                 Witness(self.root / "w.db", SigningKey.generate()),
                                 self.service, Receipt(self.receipt), verifier=self.gate)
        self.raw, self.proof = self.issue("a", self.ml)

    def issue(self, name, key):
        raw = envelope(build_material(self.issuer, name))
        msg, pin = self.gate.prepare(raw)
        return raw, Companion(pin, key.sign(msg))

    def run_action(self, execution="exec", raw=None, proof=None):
        return self.gate.execute(self.adapter, raw or self.raw, self.peer, execution,
                                 proof if proof is not None else self.proof)

    def counts(self, n):
        self.assertEqual((self.adapter.registry.counts()["authorizations"],
                          self.service.worker_start_count(), self.service.effect_count()), (n, n, n))

    def advance(self, state):
        self.gate.advance(state)
        self.now = state.at

    def updated(self, **kw):
        return replace(self.s, position=6, at=NOW + 1, **kw)

    def test_valid_signature_revoked(self):
        m = GrantVerifier(pub(self.issuer)).verify(decode_envelope(self.raw))
        self.assertTrue(verify(self.s.algorithm, self.s.public, challenge(m, self.s), self.proof.signature))
        self.advance(self.updated(revoked=True))
        with self.assertRaisesRegex(V3Error, "ISSUANCE_BLOCKED"):
            self.gate.prepare(envelope(build_material(self.issuer, "new-auth")))
        self.assertEqual(self.run_action()["reason"], "NO_LIVE_AUTHORITY")
        self.counts(0)

    def test_seller_after_transfer(self):
        self.advance(self.updated(owner="buyer", acquired=6))
        with self.assertRaisesRegex(V3Error, "ISSUANCE_BLOCKED"):
            self.gate.prepare(envelope(build_material(self.issuer, "new-auth")))
        self.assertEqual(self.run_action()["reason"], "NO_LIVE_AUTHORITY")
        self.counts(0)

    def test_escrow_return_requires_rebind(self):
        self.advance(self.updated(owner="escrow", acquired=6))
        returned = replace(self.s, acquired=7, position=7, at=NOW + 2)
        self.advance(returned)
        with self.assertRaisesRegex(V3Error, "ISSUANCE_BLOCKED"):
            self.gate.prepare(envelope(build_material(self.issuer, "new-auth")))
        self.assertEqual(self.run_action()["reason"], "NO_LIVE_AUTHORITY")
        self.counts(0)
        self.advance(replace(returned, position=8, bound_at=8))
        self.assertEqual(self.run_action("old")["status"], "REJECTED")
        raw, proof = self.issue("rebound", self.ml)
        self.assertEqual(self.run_action("new", raw, proof)["reason"], "COMMITTED")
        self.counts(1)

    def test_changed_delegation_after_preparation(self):
        self.advance(self.updated(delegation_epoch=2))
        self.assertEqual(self.run_action()["reason"], "STALE_OR_MISSING_BINDING")
        self.counts(0)

    def test_key_rotation_after_grant(self):
        key = TestSigner(self.root / "new", self.ml.algorithm)
        self.advance(self.updated(bound_at=6, public=key.public))
        self.assertEqual(self.run_action()["status"], "REJECTED")
        self.counts(0)

    def test_migration_old_grant_cannot_be_rewrapped(self):
        new = self.updated(bound_at=6, algorithm=self.slh.algorithm, public=self.slh.public)
        self.advance(new)
        with self.assertRaisesRegex(V3Error, "GRANT_ALREADY_BOUND"):
            self.gate.prepare(self.raw)
        m = GrantVerifier(pub(self.issuer)).verify(decode_envelope(self.raw))
        fresh = Companion(new.digest(), self.slh.sign(challenge(m, new)))
        self.assertEqual(self.run_action("resigned", proof=fresh)["status"], "REJECTED")
        self.counts(0)
        raw, proof = self.issue("new", self.slh)
        self.assertEqual(self.run_action("bad", raw, replace(proof, signature=flip(proof.signature)))["reason"],
                         "PQ_SIGNATURE")
        self.assertEqual(self.run_action("valid", raw, proof)["reason"], "COMMITTED")
        self.counts(1)

    def test_history_and_finality(self):
        self.advance(self.updated(complete=False))
        self.assertEqual(self.run_action()["status"], "HOLD")
        self.advance(replace(self.s, at=NOW + 2, position=7, finalized=False))
        self.assertEqual(self.run_action("again")["status"], "HOLD")
        self.counts(0)

    def test_restart_and_repin(self):
        reopened = Gate(pub(self.issuer), self.s, self.observer, self.pin_db, lambda: self.now)
        self.gate = self.adapter.verifier = reopened
        self.assertEqual(self.run_action()["reason"], "COMMITTED")
        migrated = self.updated(bound_at=6, algorithm=self.slh.algorithm, public=self.slh.public)
        reopened = Gate(pub(self.issuer), migrated, self.observer, self.pin_db, lambda: NOW + 1)
        with self.assertRaisesRegex(V3Error, "GRANT_ALREADY_BOUND"):
            reopened.prepare(self.raw)
        self.counts(1)

    def test_stale_clock_and_missing_pins(self):
        self.now += 1
        self.assertEqual(self.run_action()["status"], "HOLD")
        self.now = NOW
        self.pin_db.unlink()
        self.assertEqual(self.run_action("no-store")["status"], "HOLD")
        self.counts(0)

    def test_terminal(self):
        self.advance(self.updated(terminal=True))
        with self.assertRaisesRegex(V3Error, "ISSUANCE_BLOCKED"):
            self.gate.prepare(envelope(build_material(self.issuer, "new-auth")))
        self.assertEqual(self.run_action()["reason"], "NO_LIVE_AUTHORITY")
        with self.assertRaises(ValueError):
            self.advance(replace(self.s, at=NOW + 2, position=7))
        self.counts(0)

    def test_key_slot_change(self):
        self.advance(self.updated(account_key="app-key-B"))
        self.assertEqual(self.run_action()["reason"], "STALE_OR_MISSING_BINDING")
        self.counts(0)

    def test_delegated_eoa_validation_profiles(self):
        self.assertTrue(delegated_signature("ERC-8107", True, True, False))
        self.assertFalse(delegated_signature("ERC-8448", True, True, False))
        self.assertTrue(delegated_signature("ERC-8448", True, False, True))
        with self.assertRaises(ValueError):
            delegated_signature("unknown", True, True, True)

    def test_missing_and_invalid_signatures(self):
        direct = self.adapter.execute(self.raw, self.peer, "direct")
        self.assertEqual(direct["reason"], "PQ_CONTEXT_REQUIRED")
        self.assertEqual(self.gate.execute(self.adapter, self.raw, self.peer, "missing", None)["status"],
                         "REJECTED")
        proof = replace(self.proof, signature=flip(self.proof.signature))
        self.assertEqual(self.run_action("bad", proof=proof)["reason"], "PQ_SIGNATURE")
        bad = json.loads(self.raw)
        bad["authorization"]["signature"] = "AAAA"
        self.assertEqual(self.run_action("bad-classic", json.dumps(bad).encode())["reason"], "AUTH_SIGNATURE")
        with patch("research.pq31.crypto.openssl", side_effect=FileNotFoundError):
            self.assertEqual(self.run_action("backend")["status"], "HOLD")
        self.counts(0)

    def test_cross_grant_and_wrong_profile(self):
        other, _ = self.issue("other", self.ml)
        self.assertEqual(self.run_action(raw=other)["reason"], "PQ_SIGNATURE")
        self.assertFalse(verify(self.slh.algorithm, self.ml.public, b"x", bytes(7856)))
        self.counts(0)

    def test_concurrent_replay(self):
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(self.run_action, [str(i) for i in range(8)]))
        self.assertEqual(sum(r["reason"] == "COMMITTED" for r in results), 1)
        self.assertEqual(sum(r["reason"] == "ALREADY_COMMITTED" for r in results), 7)
        self.assertEqual(sum("pq_observation" in r for r in results), 1)
        self.counts(1)

    def test_historical_rotation_and_substitution(self):
        result = self.run_action()
        self.assertEqual(result["reason"], "COMMITTED")
        data = dict(raw=self.raw, proof=self.proof, receipt=result["receipt"],
                    observation=result["pq_observation"],
                    effect_bytes=self.service.worker_output(result["operation_id"]),
                    history={self.s.digest(): self.s}, issuer_public=pub(self.issuer),
                    receipt_public=pub(self.receipt), observer_public=pub(self.observer))
        expected = {"evidence": "VERIFIED_SCOPED", "execution_authorized": False, "grant": None}
        self.assertEqual(historical(**data), expected)
        rotated = self.updated(algorithm=self.slh.algorithm, public=self.slh.public, bound_at=6)
        self.advance(rotated)
        self.assertEqual(self.run_action("after")["status"], "REJECTED")
        self.assertEqual(historical(**data), expected)
        self.assertEqual(historical(**dict(data, history={}))["evidence"], "UNVERIFIABLE")
        for changes in (dict(effect_bytes=b"other"), dict(observation=flip(data["observation"])),
                        dict(proof=replace(self.proof, signature=flip(self.proof.signature))),
                        dict(receipt=dict(data["receipt"], resource="other")),
                        dict(history={self.s.digest(): rotated}),
                        dict(receipt_public=pub(self.broker)), dict(observer_public=pub(self.client))):
            self.assertEqual(historical(**dict(data, **changes))["evidence"], "REFUTED")
        self.counts(1)

    def test_rollback_or_wrong_agent(self):
        for value in (self.s, self.updated(agent="different"), self.updated(chain=1)):
            with self.assertRaises(ValueError):
                self.advance(value)

    def test_reference(self):
        rows = list(cases())
        self.assertEqual(len(rows), 1024)
        for inputs, expected in rows:
            self.assertEqual(authority(replace(self.s, **inputs), "agent"), expected, str(inputs))

    def test_custody(self):
        fixtures = json.loads(Path(__file__).with_name("custody.json").read_bytes())
        self.assertEqual(len(fixtures["cases"]), 12)
        differing = []
        for i, case in enumerate(fixtures["cases"], 1):
            decision, owner = read_case(case, fixtures["consumer_cutoff"])
            self.assertEqual(decision, case["expected"], case["name"])
            self.assertIs(owner, case["erc8547_anchor_time_authority"])
            if decision["decision"] == "ADMIT" and not owner:
                differing.append(i)
        self.assertEqual(differing, [2, 3, 4, 8])
