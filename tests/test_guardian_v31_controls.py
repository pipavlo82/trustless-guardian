"""Portable synthetic checkpoint and source-attribution controls."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from nacl.signing import SigningKey

from guardian.external_checkpoint_adapter import envelope, make_record
from guardian.external_witness_candidate import LocalExternalWitness, WitnessCandidateError
from guardian.native_checkpoint_recovery import NativeCheckpointRecoveryGate
from guardian.native_evidence_binding import SourceBindingError, verify_source_binding


class CheckpointControls(unittest.TestCase):
    def setUp(self):
        self.key = SigningKey.generate()
        self.context = {
            "guardian_instance_id": "lab", "agent_id": "agent", "session_id": "session",
            "task_id": "task", "workflow_lineage": "workflow", "operation_id": "operation",
            "authorization_identity": "authorization", "authorization_registry_commitment": "registry",
            "receipt_log_head": "receipt", "agent_state_commitment": "state",
            "effect_lineage_commitment": "effect", "policy_digest": "policy",
            "recovery_state": "COMMITTED", "witness_id": "witness", "epoch": "epoch",
            "freshness_challenge": "test-challenge",
        }
        self.expected = dict(self.context, previous_checkpoint_digest=None,
                             witness_public_key=bytes(self.key.verify_key).hex())
        self.proof = self.sign()
        self.callback = Mock(return_value={"status": "COMMITTED", "reason": "ALREADY_COMMITTED"})
        self.gate = NativeCheckpointRecoveryGate(self.callback)

    def sign(self, **changes):
        record = make_record(dict(self.context, **changes), self.key)
        return envelope(record, self.key)

    def recover(self, proof, minimum=1):
        return self.gate.recover(proof, self.expected, b"local", {}, "challenge", "actor",
                                 minimum_sequence=minimum)

    def held(self, result, reason):
        self.assertEqual((result["status"], result["reason"]), ("HOLD", reason))
        self.assertIs(result["execution_authorized"], False)
        self.assertIsNone(result["grant"])
        self.callback.assert_not_called()

    def test_valid_observation(self):
        result = self.recover(self.proof)
        self.assertEqual(result["status"], "COMMITTED")
        self.assertIs(result["execution_authorized"], False)
        self.assertIsNone(result["grant"])
        self.callback.assert_called_once()

    def test_missing(self):
        self.held(self.recover(None), "CHECKPOINT_MISSING")

    def test_signature(self):
        self.held(self.recover(dict(self.proof, signature="AA")), "CHECKPOINT_SIGNATURE")

    def test_identity(self):
        self.held(self.recover(self.sign(authorization_identity="other")), "AUTHORIZATION_IDENTITY")

    def test_stale(self):
        self.held(self.recover(self.proof, minimum=2), "STALE_CHECKPOINT")

    def test_challenge(self):
        self.held(self.recover(self.sign(freshness_challenge="old")), "FRESHNESS_CHALLENGE")

    def test_conflict(self):
        other = make_record(self.context, self.key, sequence=2)
        pair = [self.proof, envelope(other, self.key)]
        self.held(self.gate.validate_conflict(pair, self.expected), "CHECKPOINT_CONFLICT")

    def store(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return LocalExternalWitness(Path(tmp.name) / "witness.db", self.key, witness_id="witness")

    def append(self, store, proof):
        return store.append(proof, expected_previous_commitment=None, expected_epoch="epoch",
                            expected_sequence=1, challenge_digest=sha256(b"test-challenge").hexdigest())

    def test_inclusion(self):
        store = self.store()
        proof = self.append(store, self.proof)
        self.assertTrue(store.verify_inclusion(proof))
        self.assertEqual(store.head()["head"]["sequence"], 1)

    def test_concurrent_append(self):
        store = self.store()

        def attempt(proof):
            try:
                self.append(store, proof)
                return "APPENDED"
            except WitnessCandidateError as exc:
                return str(exc)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, (self.proof, self.sign(operation_id="other"))))
        self.assertCountEqual(results, ["APPENDED", "COMPARE_APPEND_CONFLICT"])
        self.assertEqual(store.head()["head"]["sequence"], 1)


class SourceControls(unittest.TestCase):
    """Model commit identities. The public manifest checks real source bytes."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "pins.json"
        payload = b"synthetic source"
        (self.root / "example.py").write_bytes(payload)
        self.pins = {"implementation_commit": "a" * 40,
                     "source_files": {"example.py": {"sha256": sha256(payload).hexdigest()}}}

    def run_check(self, implementation="a", review="b"):
        self.path.write_bytes(json.dumps(self.pins).encode())
        with patch("guardian.native_evidence_binding._git_head", return_value="b" * 40):
            return verify_source_binding(self.path, self.root, implementation * 40, review * 40)

    def test_bound(self):
        self.assertEqual(self.run_check()["source_file_count"], 1)

    def test_implementation(self):
        with self.assertRaisesRegex(SourceBindingError, "IMPLEMENTATION_COMMIT_MISMATCH"):
            self.run_check(implementation="c")

    def test_review(self):
        with self.assertRaisesRegex(SourceBindingError, "GIT_HEAD_MISMATCH"):
            self.run_check(review="d")

    def test_source_bytes(self):
        (self.root / "example.py").write_bytes(b"changed")
        with self.assertRaisesRegex(SourceBindingError, "SOURCE_HASH_MISMATCH"):
            self.run_check()
