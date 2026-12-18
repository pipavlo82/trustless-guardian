"""Local process effect adapter for actual, bounded integration evidence."""
from __future__ import annotations

import json
from pathlib import Path
import secrets
import subprocess
import sys

from nacl.signing import SigningKey

from .integration_v3 import (
    CAPABILITY_DOMAIN, EffectService, V3Error, b64, canonical, effect_digest,
)

WORKER_DOMAIN = b"guardian.worker-dispatch.v1\0"


class ProcessEffectService(EffectService):
    """EffectService that starts a signed, disposable local worker process.

    The worker output is independently compared with the effect bytes later.
    This tests the integration seam, not Docker isolation or administrative
    independence.
    """

    def __init__(self, path, broker_verify_key: bytes, broker_signing_key: SigningKey, work_root):
        super().__init__(path, broker_verify_key)
        self.worker_signing_key = broker_signing_key
        self.work_root = Path(work_root)
        self.work_root.mkdir(parents=True, exist_ok=True)
        import sqlite3
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS worker_invocations(operation_id TEXT PRIMARY KEY, output_path TEXT NOT NULL, effect_sha256 TEXT NOT NULL)")

    def worker_start_count(self) -> int:
        import sqlite3
        with sqlite3.connect(self.path) as db:
            return db.execute("SELECT COUNT(*) FROM worker_invocations").fetchone()[0]

    def worker_output(self, operation_id: str) -> bytes:
        import sqlite3
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT output_path FROM worker_invocations WHERE operation_id=?", (operation_id,)).fetchone()
        if row is None:
            raise V3Error("WORKER_OUTPUT_MISSING")
        return Path(row[0]).read_bytes()

    def execute(self, principal: str, capability: dict, material):
        self._check_capability(principal, capability, material)
        import sqlite3
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT * FROM operations WHERE operation_id=?", (material.operation_id,)).fetchone()
        if row is not None:
            return super().execute(principal, capability, material)

        effect = ("guardian-v3-effect\0" + material.request["content"]).encode("utf-8")
        effect_hex = effect_digest(material.request["resource"], effect)
        output = self.work_root / f"{material.operation_id}.effect"
        body = {
            "schema": "guardian.worker-dispatch.v1",
            "operation_id": material.operation_id,
            "auth_id": material.auth_id,
            "action_digest": material.action_digest,
            "resource": material.request["resource"],
            "effect_digest": effect_hex,
            "dispatch_nonce": secrets.token_hex(16),
        }
        token = {**body, "signature": b64(self.worker_signing_key.sign(WORKER_DOMAIN + canonical(body)).signature)}
        spec = self.work_root / f"{material.operation_id}.spec.json"
        spec.write_bytes(canonical({
            "token": token,
            "broker_public_key": bytes(self.worker_signing_key.verify_key).hex(),
            "resource": material.request["resource"],
            "content": material.request["content"],
            "output_path": str(output),
        }))
        command = [sys.executable, "-B"]
        if sys.flags.optimize:
            command.append("-O")
        command.extend(["-m", "guardian.worker_process", str(spec)])
        proc = subprocess.run(command, capture_output=True, text=True, timeout=10)
        if proc.returncode != 0 or not output.exists() or output.read_bytes() != effect:
            raise V3Error("WORKER_EXECUTION_FAILED")
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT OR IGNORE INTO worker_invocations(operation_id,output_path,effect_sha256) VALUES(?,?,?)", (material.operation_id, str(output), effect_hex))
        return super().execute(principal, capability, material)
