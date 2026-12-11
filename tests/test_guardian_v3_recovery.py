"""Recovery and receipt negative controls with independent durable observations."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import copy
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from nacl.signing import SigningKey

from guardian.integration_v3 import EffectService, Receipt, V3Adapter, Witness, V3Error, build_material, build_peer, envelope
from guardian.integration_v3 import SimulatedCrash
from guardian.ipc_v03 import recovery_peer, recovery_request
from tools import v03_receipt_oracle as oracle
from tools import v03_source_manifest as manifest


def export(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class Fixture:
    def __init__(self, root, grant="portable-recovery", keys=None):
        self.root = root
        self.keys = keys or tuple(SigningKey.generate() for _ in range(5))
        self.issuer, self.client, self.broker, self.witness_key, self.receipt_key = self.keys
        self.material = build_material(self.issuer, grant, content="fixture-ї")
        self.actor = self.material["authorization"]["actor"]
        self.client_id = "recovery-fixture"
        self.adapter = self.restart()

    def restart(self):
        return V3Adapter(self.root / "registry", bytes(self.issuer.verify_key), bytes(self.client.verify_key),
                         self.client_id, self.broker, Witness(self.root / "witness.sqlite", self.witness_key),
                         EffectService(self.root / "effect.sqlite", bytes(self.broker.verify_key)), Receipt(self.receipt_key))

    def admit(self, crash_point=None):
        return self.adapter.execute(envelope(self.material, "admit"), build_peer(self.client, self.client_id, self.actor),
                                    "admit", crash_point)

    def recover(self, *, material=None, signed_actor=None, challenge="1" * 64, signed_challenge=None, key=None, adapter=None):
        raw = recovery_request(envelope(material or self.material, "recover"))
        peer = recovery_peer(key or self.client, self.client_id, signed_actor or self.actor, signed_challenge or challenge, raw)
        return (adapter or self.adapter).recover(raw, peer, challenge, self.actor)

    def rows(self, path, table):
        with closing(sqlite3.connect((self.root / path).as_uri() + "?mode=ro", uri=True)) as con:
            con.row_factory = sqlite3.Row
            return [dict(row) for row in con.execute("SELECT * FROM " + table)]

    def update(self, path, command, args=()):
        with closing(sqlite3.connect(self.root / path)) as con, con:
            con.execute(command, args)

    def receipt_args(self):
        data = self.rows("effect.sqlite", "effects")[0]["effect_bytes"]
        return (self.material, bytes(self.issuer.verify_key), data, self.rows("effect.sqlite", "operations")[0],
                self.rows("registry/registry.sqlite", "authorizations")[0], self.rows("witness.sqlite", "commits")[0],
                bytes(self.witness_key.verify_key), bytes(self.receipt_key.verify_key))


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.fx = Fixture(self.root)

    def completed(self):
        result = self.fx.admit()
        self.assertEqual(result["status"], "COMMITTED")
        self.assertTrue(oracle.verify(result["receipt"], *self.fx.receipt_args()))
        return result["receipt"]

    def denied(self, result, status):
        self.assertEqual(result["status"], status)
        self.assertIsNone(result["receipt"])
        self.assertEqual(len(self.fx.rows("effect.sqlite", "effects")), 1)

    def test_recovery_signature(self):
        self.completed()
        self.denied(self.fx.recover(key=SigningKey.generate()), "REJECTED")

    def test_os_actor(self):
        self.completed()
        self.denied(self.fx.recover(signed_actor="unrelated-synthetic-actor"), "REJECTED")

    def test_recovery_challenge(self):
        self.completed()
        self.denied(self.fx.recover(signed_challenge="0" * 64), "REJECTED")

    def test_registry_lineage(self):
        self.completed()
        self.fx.update("registry/registry.sqlite", "UPDATE authorizations SET full_digest=?", ("4" * 64,))
        self.denied(self.fx.recover(), "REJECTED")

    def test_configured_resource(self):
        self.completed()
        other = build_material(self.fx.issuer, "portable-recovery", resource="lab://different")
        self.denied(self.fx.recover(material=other), "REJECTED")

    def test_resource_binding_is_independent_guard(self):
        other = build_material(self.fx.issuer, "resource-only", resource="lab://different")
        with self.assertRaisesRegex(V3Error, "RESOURCE_BINDING"):
            self.fx.adapter.verifier.verify(json.loads(envelope(other, "verify")))

    def test_retained_effect_commitment(self):
        self.completed()
        self.fx.update("effect.sqlite", "UPDATE effects SET effect_digest=?", ("c" * 64,))
        self.denied(self.fx.recover(), "HOLD")

    def test_retained_result(self):
        self.completed()
        self.fx.update("effect.sqlite", "UPDATE operations SET result_json=?", ('{"status":"INCONSISTENT"}',))
        self.denied(self.fx.recover(), "HOLD")

    def test_unknown_outcome_stays_hold(self):
        with self.assertRaises(SimulatedCrash):
            self.fx.admit(crash_point="after_consumption")
        result = self.fx.recover(adapter=self.fx.restart())
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["receipt"])
        self.assertEqual(len(self.fx.rows("effect.sqlite", "effects")), 0)
        self.assertEqual(len(self.fx.rows("registry/registry.sqlite", "authorizations")), 1)

    def test_concurrent_recovery_resolves_once(self):
        with self.assertRaises(SimulatedCrash):
            self.fx.admit(crash_point="after_effect")
        adapters = [self.fx.restart(), self.fx.restart()]
        barrier = threading.Barrier(2, timeout=4)
        def recover(index):
            barrier.wait()
            return self.fx.recover(challenge=str(index + 1) * 64, adapter=adapters[index])
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(recover, range(2)))
        self.assertEqual({r["status"] for r in results}, {"COMMITTED"})
        self.assertEqual({r["reason"] for r in results}, {"RECOVERED_COMMITTED_EFFECT", "ALREADY_COMMITTED"})
        self.assertEqual(results[0]["receipt"], results[1]["receipt"])
        self.assertTrue(oracle.verify(results[0]["receipt"], *self.fx.receipt_args()))
        self.assertEqual(len(self.fx.rows("witness.sqlite", "commits")), 1)
        self.assertEqual(len(self.fx.rows("effect.sqlite", "effects")), 1)

    def test_witness_state_requires_current_effect_observation(self):
        with self.assertRaises(SimulatedCrash):
            self.fx.admit(crash_point="after_witness")
        self.fx.update("effect.sqlite", "DELETE FROM effects")
        result = self.fx.recover(adapter=self.fx.restart())
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["receipt"])

    def test_every_receipt_field_and_signature_binds(self):
        actual = self.completed()
        args = self.fx.receipt_args()
        adapter = self.fx.adapter
        material = adapter.verifier.verify(json.loads(envelope(self.fx.material, "verify")))
        effect = adapter.effect_service.observe(material)
        for field in actual:
            with self.subTest(field=field):
                changed = copy.deepcopy(actual)
                if field == "signature":
                    changed[field] = export(bytes(64))
                else:
                    changed[field] = "substitution" if not isinstance(changed[field], int) else changed[field] + 1
                    body = {k: v for k, v in changed.items() if k != "signature"}
                    changed["signature"] = export(self.fx.receipt_key.sign(b"guardian.receipt-lineage.v2\0" + oracle.encode(body)).signature)
                # Align the recorded receipt row to avoid a trivial prior-row mismatch.
                alternate = (*args[:4], {**args[4], "receipt_json": json.dumps(changed)}, *args[5:])
                self.assertFalse(oracle.verify(changed, *alternate))
                self.assertFalse(adapter.receipt.verify(changed, material, effect, adapter.witness))

    def test_cross_operation_receipt_and_effect(self):
        actual = self.completed()
        second = Fixture(self.root / "second", grant="other-operation", keys=self.fx.keys)
        alternate = second.admit()
        second_args = second.receipt_args()
        self.assertTrue(oracle.verify(alternate["receipt"], *second_args))
        self.assertFalse(oracle.verify(actual, *second_args))
        # Use effect evidence with the same payload but associated with a different operation.
        own = self.fx.receipt_args()
        self.assertFalse(oracle.verify(actual, *own[:2], *second_args[2:4], *own[4:]))


class ManifestTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        import subprocess
        self.git = lambda *args: subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)
        self.git("init", "-q")
        (self.root / "guardian").mkdir()
        self.source = self.root / "guardian" / "example.py"
        self.source.write_bytes(b"source\n")
        self.git("add", "guardian/example.py")
        self.path = self.root / manifest.MANIFEST
        self.record = manifest.build(self.root)
        self.write(self.record)

    def write(self, record):
        self.path.write_bytes(json.dumps(record).encode())

    def test_manifest_missing_entry(self):
        self.assertEqual(manifest.verify(self.root)["members"], 1)
        self.write({**self.record, "count": 0, "members": []})
        with self.assertRaisesRegex(ValueError, "MEMBER_COVERAGE"):
            manifest.verify(self.root)

    def test_manifest_duplicate_and_substitution(self):
        self.write({**self.record, "count": 2, "members": self.record["members"] * 2})
        with self.assertRaisesRegex(ValueError, "DUPLICATE_MEMBER"):
            manifest.verify(self.root)
        self.write(self.record)
        self.source.write_bytes(b"altered\n")
        with self.assertRaisesRegex(ValueError, "SOURCE_DIGEST"):
            manifest.verify(self.root)
        self.source.unlink()
        with self.assertRaisesRegex(ValueError, "MISSING_OR_REDIRECTED"):
            manifest.verify(self.root)


if __name__ == "__main__":
    unittest.main()
