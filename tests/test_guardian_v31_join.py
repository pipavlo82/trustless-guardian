"""Local cross-branch regression. Real disposable worker, local SQLite witnesses."""
from copy import deepcopy
import gc
import hashlib
import sys
import json
from pathlib import Path
import secrets
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nacl.signing import SigningKey

from guardian.external_checkpoint_adapter import envelope, make_record
from guardian.integration_v3 import ACTOR, Receipt, V3Adapter, Witness, build_peer
from guardian.ipc_v03 import recovery_peer, recovery_request
from guardian.native_checkpoint_recovery import NativeCheckpointRecoveryGate
from guardian.policy import canonical
from guardian.process_effect import ProcessEffectService
from guardian.receiptos_witness_v2 import (
    RoleSeparatedWitnessV2, WitnessProtocolError, receiptos_packet,
    rvr_recompute, veca_evaluate,
)
from guardian.resonance_adapter import ResonanceIntentAdapter


def sha(data):
    return hashlib.sha256(data).hexdigest()


def intent(session):
    payload = "synthetic-local-payload"
    return {
        "schema": "resonance.execution-intent.v23", "version": 23,
        "agent_id": "resonance-agent-v5", "session_id": session,
        "operation": "RUN_TOOL", "tool": "synthetic_request_hash",
        "resource_id": "synthetic-request-hash", "service": "LOCAL_LAB",
        "destination": "docker://disposable/tmp/guardian-action",
        "payload": payload, "input_digest": sha(payload.encode()),
    }


def oracle(path):
    cmd = [sys.executable, "-P", "-B"]
    if sys.flags.optimize:
        cmd.append("-O")
    cmd.extend(["tools/independent_receiptos_witness_oracle.py", str(path)])
    proc = subprocess.run(cmd, capture_output=True, timeout=20)
    if proc.returncode not in (0, 1) or not proc.stdout:
        raise RuntimeError(proc.stderr.decode(errors="replace"))
    return {"exit_code": proc.returncode, "result": json.loads(proc.stdout)}


class JoinedRecovery(unittest.TestCase):
    def test_recover_once_then_export_same_receipt(self):
        with TemporaryDirectory() as tmp:
            try:
                self.exercise(Path(tmp))
            finally:
                gc.collect()  # release legacy SQLite context managers on Windows

    def exercise(self, root):
        issuer, client, broker, signer, v1key, guardian, witness = (
            SigningKey.generate() for _ in range(7)
        )
        service = ProcessEffectService(
            root / "effect.db", bytes(broker.verify_key), broker, root / "worker"
        )
        adapter = V3Adapter(
            root / "broker", bytes(issuer.verify_key), bytes(client.verify_key),
            "guardian-v3-client", broker, Witness(root / "local.db", SigningKey.generate()),
            service, Receipt(signer),
        )
        request = intent("v31-local")
        raw, _ = ResonanceIntentAdapter().make_envelope(request, issuer, "grant", "attempt")
        mat = adapter.verifier.verify(json.loads(raw))
        # Count actual subprocess calls as well as distinct rows in the effect store.
        with patch("guardian.process_effect.subprocess.run", wraps=subprocess.run) as calls:
            first = adapter.execute(raw, build_peer(client), "initial")
            self.assertEqual(first["status"], "COMMITTED")
            original = first["receipt"]
            effect = dict(service.status(mat.operation_id),
                          effect_bytes=service.worker_output(mat.operation_id))
            context = {
                "guardian_instance_id": mat.auth["target_instance"],
                "agent_id": request["agent_id"], "session_id": request["session_id"],
                "task_id": "local", "workflow_lineage": sha(raw),
                "authorization_identity": mat.auth_id,
                "authorization_registry_commitment": original["consumption_commitment"],
                "receipt_log_head": sha(canonical(original)),
                "agent_state_commitment": sha(canonical(request)),
                "effect_lineage_commitment": sha(canonical({
                    "effect": effect["effect_digest"], "result": effect["result_digest"]
                })),
                "policy_digest": mat.auth["policy_digest"], "recovery_state": "COMMITTED",
                "operation_id": mat.operation_id, "witness_id": "local-v1",
                "epoch": "local-1", "freshness_challenge": secrets.token_hex(32),
            }
            expected = dict(context, previous_checkpoint_digest=None,
                            witness_public_key=bytes(v1key.verify_key).hex())
            v1 = envelope(make_record(context, v1key), v1key)
            gate = NativeCheckpointRecoveryGate(adapter.recover)

            def recover(proof):
                challenge = secrets.token_hex(32)
                rr = recovery_request(raw)
                peer = recovery_peer(client, "guardian-v3-client", ACTOR, challenge, rr)
                return gate.recover(proof, expected, rr, peer, challenge, ACTOR,
                                    minimum_sequence=1)

            # Independent local checkpoint envelope, same committed operation.
            wrong = envelope(make_record(dict(context, operation_id="other"), v1key), v1key)
            for proof in (None, wrong):
                denied = recover(proof)
                self.assertEqual(denied["status"], "HOLD")
                self.assertIs(denied["recovery_called"], False)

            result = recover(v1)
            self.assertEqual((result["status"], result["reason"]), ("COMMITTED", "ALREADY_COMMITTED"))
            self.assertIs(result["recovery_called"], True)
            restored = result["recovery"]["receipt"]
            self.assertEqual(restored, original)
            self.assertEqual(restored["operation_id"], mat.operation_id)
            self.assertEqual(restored["authorization_identity_digest"], mat.auth_id)
            for key in ("effect_digest", "result_digest"):
                self.assertEqual(restored[key], effect[key])

            # Generate a new v2 observation. Never reinterpret the v1 signature as v2.
            args = (root / "v2.db", guardian, witness, mat.auth["target_instance"],
                    "local-v2", "local-2")
            with self.assertRaisesRegex(WitnessProtocolError, "DISTINCT_KEYS_REQUIRED"):
                RoleSeparatedWitnessV2(args[0], guardian, guardian, *args[3:])
            store = RoleSeparatedWitnessV2(*args)
            self.assertNotEqual(store.guardian_key_id, store.witness_key_id)
            challenge = secrets.token_hex(32)
            cp = store.checkpoint_from_guardian(mat, effect, restored, challenge, 1, "0" * 64)
            observed = store.append(cp, challenge)
            with self.assertRaises(WitnessProtocolError):
                store.append(cp, challenge)
            refused = recover(cp)
            self.assertEqual(refused["status"], "HOLD")
            self.assertIs(refused["recovery_called"], False)
            reopened = RoleSeparatedWitnessV2(*args)
            self.assertTrue(reopened.verify(observed, challenge))
            recovered = reopened.recovery_observation(1, observed["checkpoint_digest"], challenge)
            self.assertEqual(recovered["status"], "RECOVERY_OBSERVATION")
            for k, v in recovered["receipt"].items():
                self.assertEqual(v, observed[k])
            packet = receiptos_packet(mat, effect, restored, observed)
            for record in (result, refused, observed, recovered, packet):
                self.assertIs(record["grant"], None)
                self.assertIs(record["grant_issued"], False)
                self.assertIs(record["execution_authorized"], False)
            rvr = rvr_recompute(packet)
            self.assertEqual(rvr["status"], "VERIFIED")
            veca = veca_evaluate(packet, rvr)
            self.assertEqual(veca["status"], "VERIFIED_SCOPED")
            self.assertEqual(veca["execution_authority"], "NONE")
            self.assertEqual((calls.call_count, service.worker_start_count(),
                              service.effect_count()), (1, 1, 1))

        capsule = {
            "packet": packet, "guardian_receipt": restored,
            "guardian_instance_id": store.guardian_instance_id,
            "witness_id": store.witness_id, "epoch": store.epoch, "challenge": challenge,
            "guardian_signer_public_key": bytes(guardian.verify_key).hex(),
            "witness_public_key": bytes(witness.verify_key).hex(),
            "receipt_public_key": bytes(signer.verify_key).hex(),
        }
        path = root / "capsule.json"
        path.write_bytes(canonical(capsule))
        check = oracle(path)
        self.assertEqual(check["exit_code"], 0, check)
        self.assertEqual(check["result"]["status"], "VERIFIED_SCOPED")
        self.assertEqual(check["result"]["execution_authority"], "NONE")

        mutations = [
            (("effect", "effect_digest"), "0" * 64, "EFFECT_OR_RESULT"),
            (("guardian", "instance_id"), "other", "LINEAGE"),
            (("witness", "commit", "commit_digest"), "f" * 64, "COMMIT_DIGEST"),
            (("execution_authorized",), True, "PACKET_AUTHORITY"),
            (("guardian", "receipt_signature"), "other", "RECEIPT_BINDING"),
            (("lineage", "sequence"), 2, "LINEAGE_COMMITMENT"),
        ]
        for fields, value, reason in mutations:
            with self.subTest(path=fields):
                altered = deepcopy(capsule)
                section = altered["packet"]
                for field in fields[:-1]:
                    section = section[field]
                section[fields[-1]] = value
                path.write_bytes(canonical(altered))
                self.assertEqual(oracle(path), {
                    "exit_code": 1, "result": {"status": "REFUTED", "reason": reason},
                })
