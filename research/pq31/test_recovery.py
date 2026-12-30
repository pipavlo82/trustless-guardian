"""Crash a disposable child and reopen actual SQLite stores in a new adapter."""
from contextlib import closing
from dataclasses import replace
import gc
from multiprocessing import get_context
import os
from pathlib import Path
from secrets import token_hex
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nacl.signing import SigningKey

from guardian.integration_v3 import (ACTOR, NOW, Receipt, SimulatedCrash, V3Adapter,
                                     Witness, build_material, build_peer, envelope)
from guardian.ipc_v03 import recovery_peer, recovery_request
from guardian.process_effect import ProcessEffectService
from .crypto import TestSigner
from .gate import Companion, historical
from .recovery import JournalGate
from .test_gate import initial, pub


def open_lab(root, seeds, state, archive):
    issuer, client, broker, signer, witness, observer = map(SigningKey, seeds)
    service = ProcessEffectService(root / "effect.db", pub(broker), broker, root / "worker")
    gate = JournalGate(pub(issuer), state, observer, root / "pins.db", lambda: state.at,
                       history=archive)
    adapter = V3Adapter(root / "broker", pub(issuer), pub(client), "guardian-v3-client", broker,
                        Witness(root / "local.db", witness), service, Receipt(signer), verifier=gate)
    return gate, adapter


def child(root, seeds, state, raw, proof, point):
    gate, adapter = open_lab(root, seeds, state, {})
    execute = adapter.execute
    if point == "worker_committed":
        dispatch = adapter.core.execute

        def after_worker(*args):
            dispatch(*args)
            os._exit(77)
        adapter.core.execute = after_worker
    elif point == "before_observation":
        gate._observation = lambda *args: os._exit(77)
    elif point == "after_observation":
        store = gate._observation

        def stop(*args):
            store(*args)
            os._exit(77)
        gate._observation = stop
    else:
        adapter.execute = lambda *args: execute(*args, crash_point=point)
    try:
        gate.execute(adapter, raw, build_peer(SigningKey(seeds[1])), "initial", proof)
    except SimulatedCrash as exc:
        if str(exc) == point:
            os._exit(77)
        raise
    raise RuntimeError("Crash point was not reached")


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.pq = TestSigner(Path(folder.name) / "pq", "ML-DSA-65")

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(gc.collect)
        self.root = Path(tmp.name)
        self.keys = [SigningKey.generate() for _ in range(6)]
        self.seeds = [bytes(k) for k in self.keys]
        self.old = initial(self.pq)
        self.history = {self.old.digest(): self.old}
        self.gate, self.adapter = open_lab(self.root, self.seeds, self.old, self.history)
        self.raw = envelope(build_material(self.keys[0], "grant"))
        msg, pin = self.gate.prepare(self.raw)
        self.proof = Companion(pin, self.pq.sign(msg))
        self.frame = recovery_request(self.raw)

    def crash(self, point):
        p = get_context("spawn").Process(target=child, args=(
            self.root, self.seeds, self.old, self.raw, self.proof, point))
        p.start()
        p.join(30)
        if p.is_alive():
            p.terminate()
            p.join()
            self.fail("Child timed out")
        self.assertEqual(p.exitcode, 77)
        p.close()
        # Old grant is now expired and the identity has changed hands.
        current = replace(self.old, position=6, acquired=6, owner="buyer", at=NOW+900)
        self.gate, self.adapter = open_lab(self.root, self.seeds, current, self.history)

    def restore(self, client=None):
        nonce = token_hex(32)
        peer = recovery_peer(client or self.keys[1], "guardian-v3-client", ACTOR, nonce, self.frame)
        with patch.object(self.adapter.core, "execute", side_effect=AssertionError("dispatch")), \
                patch.object(self.adapter.registry, "reserve", side_effect=AssertionError("reserve")):
            return self.gate.recover(self.adapter, self.frame, peer, nonce, ACTOR)

    def db(self, sql):
        with closing(sqlite3.connect(self.root / "pins.db")) as conn, conn:
            return conn.execute(sql).fetchall()

    def counts(self, n):
        svc = self.adapter.effect_service
        self.assertEqual((svc.worker_start_count(), svc.effect_count()), (n, n))

    def success(self, point):
        self.crash(point)
        prior = self.db("SELECT observation FROM admissions")[0][0]
        self.assertEqual(prior is not None, point == "after_observation")
        first = self.restore()
        self.assertEqual(first["status"], "EVIDENCE_RECOVERED", first.get("reason"))
        self.assertFalse(first["execution_authorized"])
        self.assertIsNone(first["grant"])
        self.assertEqual(first["companion"], self.proof)
        if prior is not None:
            self.assertEqual(prior, first["pq_observation"])
        with patch.object(self.gate.observer, "sign", side_effect=AssertionError("resign")):
            again = self.restore()
        for k in ("receipt", "pq_observation", "companion"):
            self.assertEqual(again[k], first[k])
        result = historical(self.raw, self.proof, first["receipt"], first["pq_observation"],
                            self.adapter.effect_service.worker_output(first["operation_id"]),
                            history=self.history, issuer_public=pub(self.keys[0]),
                            receipt_public=pub(self.keys[3]), observer_public=pub(self.keys[5]))
        self.assertEqual(result["evidence"], "VERIFIED_SCOPED")
        live = self.gate.execute(self.adapter, self.raw, build_peer(self.keys[1]), "new", self.proof)
        self.assertEqual(live["status"], "REJECTED")
        self.counts(1)

    def test_after_worker_before_registry(self):
        self.success("worker_committed")

    def test_after_effect(self):
        self.success("after_effect")

    def test_after_witness(self):
        self.success("after_witness")

    def test_after_receipt(self):
        self.success("after_receipt")

    def test_before_observation(self):
        self.success("before_observation")

    def test_after_observation(self):
        self.success("after_observation")

    def test_interrupted_before_effect(self):
        self.crash("after_consumption")
        self.assertEqual(self.restore()["status"], "HOLD")
        self.assertEqual(self.db("SELECT observation FROM admissions"), [(None,)])
        self.counts(0)

    def test_reserved_only(self):
        self.crash("after_reservation")
        self.assertEqual(self.restore()["status"], "HOLD")
        self.counts(0)

    def test_unreserved(self):
        self.crash("before_consumption")
        self.assertEqual(self.restore()["reason"], "NO_PRIOR_AUTHORIZATION")
        self.counts(0)

    def test_corrupt_attachment(self):
        self.crash("after_observation")
        self.db("UPDATE admissions SET observation=zeroblob(64)")
        self.assertEqual(self.restore()["status"], "HOLD")
        self.assertEqual(self.db("SELECT observation FROM admissions"), [(bytes(64),)])
        self.counts(1)

    def test_authentication_and_history(self):
        self.crash("after_effect")
        self.assertEqual(self.restore(SigningKey.generate())["status"], "REJECTED")
        self.history.clear()
        self.assertEqual(self.restore()["status"], "HOLD")
        self.assertEqual(self.db("SELECT observation FROM admissions"), [(None,)])
        self.counts(1)

    def test_lost_precommit(self):
        self.crash("after_receipt")
        self.db("DELETE FROM admissions")
        self.assertEqual(self.restore()["reason"], "ABSENT_PRECOMMIT")
        self.counts(1)

    def test_altered_precommit(self):
        self.crash("after_effect")
        self.db("UPDATE admissions SET signature=zeroblob(3309)")
        self.assertEqual(self.restore()["status"], "HOLD")
        self.counts(1)

    def test_regular_commit(self):
        res = self.gate.execute(self.adapter, self.raw, build_peer(self.keys[1]), "first", self.proof)
        self.assertEqual(res["reason"], "COMMITTED")
        self.assertEqual(self.restore()["pq_observation"], res["pq_observation"])
        self.counts(1)
