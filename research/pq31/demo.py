"""Generate disposable public evidence or replay it with separate local lab pins."""
import argparse
from dataclasses import asdict, replace
import gc
import json
from pathlib import Path
from secrets import token_hex
from tempfile import TemporaryDirectory

from nacl.signing import SigningKey

from guardian.integration_v3 import (ACTOR, NOW, GrantVerifier, Receipt, V3Adapter,
                                     Witness, build_peer, decode_envelope)
from guardian.process_effect import ProcessEffectService
from guardian.policy import parse
from guardian.receiptos_witness_v2 import (RoleSeparatedWitnessV2, receiptos_packet,
                                          rvr_recompute, veca_evaluate)
from guardian.resonance_adapter import ResonanceIntentAdapter
from .crypto import TestSigner
from .gate import Companion, Gate, digest, historical
from .policy import State


def public(k):
    return bytes(k.verify_key)


def save(path, data):
    with path.open("x", encoding="utf8") as output:
        json.dump(data, output, indent=2, sort_keys=True)
        output.write("\n")


def generate(root, dest):
    dest.mkdir()
    issuer, client, broker, signer, observer, guard, witness = (SigningKey.generate() for _ in range(7))
    pq = TestSigner(root / "pq", "ML-DSA-65")
    state = State(31337, "lab-registry", "resonance-agent-v5", 5, NOW, "seller", 1, "seller", 2,
                  ACTOR, 1, "app-A", pq.algorithm, pq.public, NOW - 1, NOW + 500)
    gate = Gate(public(issuer), state, observer, root / "pins.db", lambda: NOW)
    service = ProcessEffectService(root / "effects.db", public(broker), broker, root / "worker")
    adapter = V3Adapter(root / "broker", public(issuer), public(client), "guardian-v3-client",
                        broker, Witness(root / "w.db", SigningKey.generate()), service,
                        Receipt(signer), verifier=gate)
    payload = "synthetic-local-payload"
    intent = dict(schema="resonance.execution-intent.v23", version=23, agent_id=state.agent,
                  session_id="lab-pq31", operation="RUN_TOOL", tool="synthetic_request_hash",
                  resource_id="synthetic-request-hash", service="LOCAL_LAB",
                  destination="docker://disposable/tmp/guardian-action", payload=payload,
                  input_digest=digest(payload.encode()))
    raw, _ = ResonanceIntentAdapter().make_envelope(intent, issuer, "lab", "attempt")
    message, pin = gate.prepare(raw)
    proof = Companion(pin, pq.sign(message))
    first = gate.execute(adapter, raw, build_peer(client), "one", proof)
    if first["reason"] != "COMMITTED":
        raise ValueError(first["reason"])
    m = GrantVerifier(public(issuer), now=state.at).verify(decode_envelope(raw))
    receipt = first["receipt"]
    effect = dict(service.status(m.operation_id), effect_bytes=service.worker_output(m.operation_id))
    store = RoleSeparatedWitnessV2(root / "role.db", guard, witness,
                                   m.auth["target_instance"], "local-v2", "lab-epoch")
    nonce = token_hex(32)
    cp = store.checkpoint_from_guardian(m, effect, receipt, nonce, 1, "0" * 64)
    observed = store.append(cp, nonce)
    if not store.verify(observed, nonce):
        raise ValueError("WITNESS")
    packet = receiptos_packet(m, effect, receipt, observed)
    rvr = rvr_recompute(packet)
    veca = veca_evaluate(packet, rvr)
    if (rvr["status"], veca["status"], veca["execution_authority"]) != (
            "VERIFIED", "VERIFIED_SCOPED", "NONE"):
        raise ValueError("EVIDENCE")
    gate.advance(replace(state, owner="buyer", acquired=6, position=6))
    after = gate.execute(adapter, raw, build_peer(client), "two", proof)
    if (after["reason"], service.worker_start_count(), service.effect_count()) != ("NO_LIVE_AUTHORITY", 1, 1):
        raise ValueError("OWNERSHIP")
    save(dest / "lab-pins.json", dict(issuer_public=public(issuer).hex(),
                                      observer_public=public(observer).hex(), receipt_public=public(signer).hex(),
                                      state=dict(asdict(state), public=state.public.hex())))
    save(dest / "evidence.json", dict(raw=raw.hex(), signature=proof.signature.hex(), pin=pin,
                                      receipt=receipt, observation=first["pq_observation"].hex(),
                                      effect_bytes=effect["effect_bytes"].hex()))
    save(dest / "capsule.json", dict(packet=packet, guardian_receipt=receipt,
                                     guardian_instance_id=store.guardian_instance_id,
                                     witness_id=store.witness_id, epoch=store.epoch, challenge=nonce,
                                     guardian_signer_public_key=public(guard).hex(),
                                     witness_public_key=public(witness).hex(),
                                     receipt_public_key=public(signer).hex()))
    print(json.dumps(dict(first=first["reason"], after_transfer=after["reason"], effects=service.effect_count(),
                          rvr=rvr["status"], veca=veca["status"], authority=veca["execution_authority"])))


def replay(folder):
    # Synthetic pins travel alongside the example for reproducibility only.
    pins = parse((folder / "lab-pins.json").read_bytes())
    fields = pins.pop("state")
    state = State(**dict(fields, public=bytes.fromhex(fields["public"])))
    data = parse((folder / "evidence.json").read_bytes())
    capsule = parse((folder / "capsule.json").read_bytes())
    if (capsule["guardian_receipt"] != data["receipt"]
            or capsule["receipt_public_key"] != pins["receipt_public"]
            or rvr_recompute(capsule["packet"])["status"] != "VERIFIED"):
        raise ValueError("CAPSULE_BINDING")
    proof = Companion(data["pin"], bytes.fromhex(data["signature"]))
    result = historical(bytes.fromhex(data["raw"]), proof, data["receipt"],
                        bytes.fromhex(data["observation"]), bytes.fromhex(data["effect_bytes"]),
                        history={state.digest(): state}, **{k: bytes.fromhex(v) for k, v in pins.items()})
    print(json.dumps(result))
    if result != dict(evidence="VERIFIED_SCOPED", execution_authorized=False, grant=None):
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["generate", "replay"])
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    if args.mode == "generate":
        with TemporaryDirectory() as tmp:
            try:
                generate(Path(tmp), args.folder)
            finally:
                gc.collect()
    replay(args.folder)
