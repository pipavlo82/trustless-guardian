"""Authenticated guardian.ipc.v03 boundary.

The v02 parser remains available only for frozen historical replay. Protected
execution must enter through this module and a verified peer attestation.
"""
from __future__ import annotations

import base64
import hashlib
from typing import Any

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from .policy import canonical, parse


SCHEMA = "guardian.ipc.v03"
PEER_DOMAIN = b"guardian.ipc.v03.peer-attestation.v1\0"
RECOVERY = "guardian.ipc.v03.recover.v1"
RECOVERY_HELLO = {"schema": "guardian.ipc.v03.recovery-hello.v1"}
RECOVERY_CHALLENGE = "guardian.ipc.v03.recovery-challenge.v1"
RECOVERY_PEER = "guardian.ipc.v03.recovery-peer.v1"
RECOVERY_DOMAIN = b"guardian.ipc.v03.recovery-peer.v1\0"


def sha_hex(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _decode(value: str) -> bytes:
    if not isinstance(value, str) or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in value):
        raise ValueError("IPC_PEER_ENCODING")
    try:
        return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise ValueError("IPC_PEER_ENCODING") from exc


def peer_preimage(peer: dict[str, Any]) -> bytes:
    unsigned = {key: peer[key] for key in ("schema", "client_id", "actor", "nonce")}
    return PEER_DOMAIN + canonical(unsigned)


def authenticate_peer(peer: dict[str, Any], verify_key: bytes | VerifyKey, expected_client_id: str) -> dict[str, str]:
    if not isinstance(peer, dict) or set(peer) != {"schema", "client_id", "actor", "nonce", "signature"}:
        raise ValueError("IPC_PEER_SCHEMA")
    if peer["schema"] != SCHEMA or peer["client_id"] != expected_client_id:
        raise PermissionError("IPC_PEER_IDENTITY")
    if not isinstance(peer["actor"], str) or not peer["actor"] or not isinstance(peer["nonce"], str) or len(peer["nonce"]) != 64:
        raise ValueError("IPC_PEER_FIELDS")
    signature = _decode(peer["signature"])
    if len(signature) != 64:
        raise ValueError("IPC_PEER_SIGNATURE")
    try:
        VerifyKey(bytes(verify_key)).verify(peer_preimage(peer), signature)
    except BadSignatureError as exc:
        raise PermissionError("IPC_PEER_SIGNATURE") from exc
    return {"client_id": peer["client_id"], "actor": peer["actor"], "peer_nonce": peer["nonce"]}


def decode_envelope(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > 16384:
        raise ValueError("IPC_SIZE")
    value = parse(raw)
    expected = {"schema", "request_id", "client_nonce", "candidate_request", "request", "authorization"}
    if not isinstance(value, dict) or set(value) != expected or value["schema"] != SCHEMA:
        raise ValueError("IPC_V03_SCHEMA")
    for key in ("request_id", "client_nonce"):
        if not isinstance(value[key], str) or len(value[key]) != 64 or any(ch not in "0123456789abcdef" for ch in value[key]):
            raise ValueError("IPC_V03_REQUEST_ID")
    if not isinstance(value["candidate_request"], dict) or not isinstance(value["request"], dict) or not isinstance(value["authorization"], dict):
        raise ValueError("IPC_V03_BODY")
    return value


def decode_recovery(raw: bytes) -> dict[str, Any]:
    if not isinstance(raw, bytes) or len(raw) > 16384:
        raise ValueError("IPC_SIZE")
    frame = parse(raw)
    if not isinstance(frame, dict) or set(frame) != {"schema", "request"} or frame["schema"] != RECOVERY:
        raise ValueError("IPC_V03_RECOVERY_SCHEMA")
    return decode_envelope(canonical(frame["request"]))


def recovery_request(raw: bytes) -> bytes:
    return canonical({"schema": RECOVERY, "request": decode_envelope(raw)})


def _challenge(value: str) -> None:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError("IPC_RECOVERY_CHALLENGE")


def recovery_peer(signing_key, client_id: str, actor: str, challenge: str, raw: bytes) -> dict[str, str]:
    _challenge(challenge)
    body = {"schema": RECOVERY_PEER, "client_id": client_id, "actor": actor,
            "challenge": challenge, "request_sha256": sha_hex(raw)}
    signature = signing_key.sign(RECOVERY_DOMAIN + canonical(body)).signature
    return {**body, "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")}


def authenticate_recovery_peer(peer, verify_key, client_id, challenge, raw, os_actor):
    _challenge(challenge)
    fields = {"schema", "client_id", "actor", "challenge", "request_sha256"}
    if not isinstance(peer, dict) or set(peer) != fields | {"signature"} or peer["schema"] != RECOVERY_PEER:
        raise ValueError("IPC_RECOVERY_PEER")
    if not os_actor or peer["actor"] != os_actor:
        raise PermissionError("IPC_V03_OS_ACTOR_MISMATCH")
    if peer["client_id"] != client_id:
        raise PermissionError("IPC_PEER_IDENTITY")
    if peer["challenge"] != challenge or peer["request_sha256"] != sha_hex(raw):
        raise PermissionError("IPC_RECOVERY_TRANSCRIPT")
    signature = _decode(peer["signature"])
    if len(signature) != 64:
        raise ValueError("IPC_PEER_SIGNATURE")
    try:
        VerifyKey(bytes(verify_key)).verify(RECOVERY_DOMAIN + canonical({k: peer[k] for k in fields}), signature)
    except BadSignatureError as exc:
        raise PermissionError("IPC_PEER_SIGNATURE") from exc
