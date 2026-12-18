"""Additive native checkpoint gate for the existing Guardian V3 recovery path.

The gate composes the already-authenticated V3Adapter recovery operation.  It
does not issue grants, reserve authorizations, or invoke an effect on its own.
Checkpoint evidence is validated before the broker recovery callback is called;
invalid, stale, conflicting, missing, or unavailable evidence returns HOLD.
"""
from __future__ import annotations

from typing import Any, Callable

from .external_checkpoint_adapter import evaluate, evaluate_conflict


class NativeCheckpointRecoveryGate:
    """Evidence gate around an existing authenticated broker recovery path."""

    def __init__(self, recover: Callable[[bytes, dict[str, Any], str, str], dict[str, Any]]):
        self._recover = recover

    @staticmethod
    def _hold(reason: str, *, checkpoint: dict[str, Any] | None = None) -> dict[str, Any]:
        return {
            "status": "HOLD",
            "reason": reason,
            "checkpoint": checkpoint,
            "recovery_called": False,
            "grant_issued": False,
            "execution_authorized": False,
            "grant": None,
        }

    def validate(self, evidence: dict[str, Any] | None, expected: dict[str, Any], *, previous_head: str | None = None, minimum_sequence: int | None = None) -> dict[str, Any]:
        """Validate evidence without touching broker state or recovery I/O."""
        return evaluate(evidence, expected, previous_head=previous_head, minimum_sequence=minimum_sequence)

    def validate_conflict(self, evidence: list[dict[str, Any]], expected: dict[str, Any], *, previous_head: str | None = None, minimum_sequence: int | None = None) -> dict[str, Any]:
        """Reject a split view even if two individual observations verify."""
        return evaluate_conflict(evidence, expected, previous_head=previous_head, minimum_sequence=minimum_sequence)

    def recover(self, evidence: dict[str, Any] | None, expected: dict[str, Any], recovery_raw: bytes, peer: dict[str, Any], challenge: str, os_actor: str, *, previous_head: str | None = None, minimum_sequence: int | None = None) -> dict[str, Any]:
        """Validate the checkpoint, then delegate to existing authenticated recovery."""
        decision = self.validate(evidence, expected, previous_head=previous_head, minimum_sequence=minimum_sequence)
        if decision.get("status") != "CURRENT_OBSERVATION":
            return self._hold(decision.get("reason", "CHECKPOINT_UNVERIFIABLE"), checkpoint=decision)
        result = self._recover(recovery_raw, peer, challenge, os_actor)
        return {
            "status": result.get("status", "UNKNOWN"),
            "reason": result.get("reason", "RECOVERY_RESULT"),
            "checkpoint": decision,
            "recovery": result,
            "recovery_called": True,
            "grant_issued": False,
            "execution_authorized": False,
            "grant": None,
        }
