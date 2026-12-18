"""Minimal Resonance V2.3 intent adapter for the local Guardian V3 gate.

Resonance remains an untrusted intent producer.  This module deliberately fixes
the Guardian action/resource/scope and lets the signed-grant issuer and v03
broker remain authoritative.  The frozen Resonance source is not imported or
modified by this adapter. Tests supply synthetic intents.
"""
from __future__ import annotations

import hashlib
from typing import Any, Callable

from .integration_v3 import (
    ACTOR, INSTANCE_ID, POLICY_DIGEST, RESOURCE, SCOPE, build_material,
    envelope,
)
from .policy import canonical


INTENT_SCHEMA = "resonance.execution-intent.v23"
INTENT_FIELDS = {
    "schema", "version", "agent_id", "session_id", "operation", "tool",
    "resource_id", "destination", "service", "payload", "input_digest",
}
EXPECTED_INTENT = {
    "version": 23,
    "agent_id": "resonance-agent-v5",
    "operation": "RUN_TOOL",
    "tool": "synthetic_request_hash",
    "resource_id": "synthetic-request-hash",
    "destination": "docker://disposable/tmp/guardian-action",
    "service": "LOCAL_LAB",
}
CONTENT_PREFIX = "resonance-intent-v23:"


def sha_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical_intent(intent: dict[str, Any]) -> bytes:
    return canonical(intent)


def normalize_intent(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw, dict) or set(raw) != INTENT_FIELDS:
        raise ValueError("RESONANCE_INTENT_SCHEMA")
    if raw["schema"] != INTENT_SCHEMA:
        raise ValueError("RESONANCE_INTENT_VERSION")
    for key, expected in EXPECTED_INTENT.items():
        if raw[key] != expected:
            raise ValueError("RESONANCE_INTENT_SCOPE")
    if not isinstance(raw["session_id"], str) or not raw["session_id"]:
        raise ValueError("RESONANCE_SESSION")
    if not isinstance(raw["payload"], str) or not raw["payload"]:
        raise ValueError("RESONANCE_PAYLOAD")
    expected_input = sha_hex(raw["payload"].encode("utf-8"))
    if raw["input_digest"] != expected_input:
        raise ValueError("RESONANCE_INPUT_DIGEST")
    return dict(raw)


def intent_digest(intent: dict[str, Any]) -> str:
    return sha_hex(canonical_intent(intent))


def bound_content(intent: dict[str, Any]) -> str:
    """Bind the complete normalized intent to the Guardian request bytes."""
    return f"{CONTENT_PREFIX}{intent_digest(intent)}:{intent['payload']}"


class ResonanceIntentAdapter:
    """Translate intent into a fixed-scope signed v03 envelope."""

    def __init__(self, grant_builder: Callable[..., dict[str, Any]] = build_material):
        self.grant_builder = grant_builder

    def make_envelope(self, intent: dict[str, Any], issuer_key, grant_id: str, attempt: str) -> tuple[bytes, dict[str, Any]]:
        normalized = normalize_intent(intent)
        material = self.grant_builder(
            issuer_key,
            grant_id,
            content=bound_content(normalized),
            instance_id=INSTANCE_ID,
            actor=ACTOR,
            action="protect",
            resource=RESOURCE,
            scope=SCOPE,
        )
        return envelope(material, attempt), normalized

    @staticmethod
    def verify_binding(intent: dict[str, Any], request: dict[str, Any]) -> bool:
        normalized = normalize_intent(intent)
        return request.get("content") == bound_content(normalized)
