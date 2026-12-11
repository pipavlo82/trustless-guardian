"""Small branch-local v03 smoke controls; full evidence is produced by tools/."""
import json
import tempfile
import unittest
from pathlib import Path

from nacl.signing import SigningKey

from guardian.integration_v3 import EffectService, Receipt, V3Adapter, Witness, build_material, build_peer, envelope


class IntegrationV3(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.issuer = SigningKey.generate(); self.client = SigningKey.generate(); self.broker = SigningKey.generate(); self.witness_key = SigningKey.generate(); self.receipt_key = SigningKey.generate()
        self.effect = EffectService(self.root / "effect.sqlite", bytes(self.broker.verify_key))
        self.witness = Witness(self.root / "witness.sqlite", self.witness_key)
        self.receipt = Receipt(self.receipt_key)
        self.adapter = V3Adapter(self.root / "broker", bytes(self.issuer.verify_key), bytes(self.client.verify_key), "guardian-v3-client", self.broker, self.witness, self.effect, self.receipt)
        self.material = build_material(self.issuer, "smoke-grant")
        self.raw = envelope(self.material, "smoke")
        self.peer = build_peer(self.client)

    def test_single_use_ignores_execution_id(self):
        first = self.adapter.execute(self.raw, self.peer, "execution-a")
        second = self.adapter.execute(self.raw, self.peer, "execution-b")
        self.assertEqual(first["status"], "COMMITTED")
        self.assertEqual(second["status"], "COMMITTED")
        self.assertEqual(self.effect.effect_count(), 1)

    def test_legacy_entrypoint_is_denied(self):
        result = self.adapter.legacy_v02(b"legacy", "legacy")
        self.assertEqual(result["reason"], "LEGACY_PATH_DISABLED")
        self.assertEqual(self.effect.effect_count(), 0)

    def test_candidate_request_digest_is_enforced(self):
        value = json.loads(self.raw.decode())
        value["candidate_request"]["content"] = "forged"
        result = self.adapter.execute(json.dumps(value, separators=(",", ":")).encode(), self.peer, "tampered")
        self.assertEqual(result["status"], "REJECTED")
        self.assertEqual(self.effect.effect_count(), 0)

    def test_direct_effect_requires_broker_capability(self):
        material = self.adapter.verifier.verify(json.loads(self.raw.decode()))
        with self.assertRaises(PermissionError):
            self.effect.execute("attacker", {}, material)
        self.assertEqual(self.effect.effect_count(), 0)

    def test_receipt_verifies_against_witness(self):
        response = self.adapter.execute(self.raw, self.peer, "receipt")
        material = self.adapter.verifier.verify(json.loads(self.raw.decode()))
        effect = self.effect.status(material.operation_id)
        self.assertTrue(self.receipt.verify(response["receipt"], material, effect, self.witness))


if __name__ == "__main__":
    unittest.main()
