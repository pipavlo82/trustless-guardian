"""One physical source edit per disposable copy, one named regression per edit."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

EDIT = [
    ("policy", "s.revoked is not False or ", "", "valid_signature_revoked"),
    ("policy", "s.bound_at < s.acquired", "False", "escrow_return_requires_rebind"),
    ("policy", "s.at < s.until", "s.at <= s.until", "reference"),
    ("policy", "s.finalized is not True", "False", "history_and_finality"),
    ("policy", "s.terminal is not False", "False", "terminal"),
    ("policy", "return erc1271_ok if code_present else ecdsa_ok", "return ecdsa_ok or erc1271_ok",
     "delegated_eoa_validation_profiles"),
    ("gate", "if not valid:", "if False:", "missing_and_invalid_signatures"),
    ("gate", "if (not pinned", "if (False", "migration_old_grant_cannot_be_rewrapped"),
    ("gate", 'if not self._fresh():', 'if False:', 'stale_clock_and_missing_pins'),
    ("gate", 'if rvr_recompute(inputs)["status"] == "VERIFIED"', 'if True',
     "historical_rotation_and_substitution"),
    ("gate", '("COMMITTED", "COMMITTED"):', '("COMMITTED", result["reason"]):', "concurrent_replay"),
    ("custody", 'and companion["pq_pubkey"] == binding["pq_pubkey"]', 'and True', 'custody'),
]


def run():
    root = Path(__file__).resolve().parents[2]
    for number, (module, before, after, test) in enumerate(EDIT, 1):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for directory in ("guardian", "research"):
                shutil.copytree(root / directory, folder / directory, ignore=shutil.ignore_patterns("__pycache__"))
            path = folder / "research" / "pq31" / (module + ".py")
            source = path.read_text(encoding="utf8")
            if source.count(before) != 1:
                raise ValueError(f"Ambiguous edit {number}")
            path.write_text(source.replace(before, after), encoding="utf8")
            name = "research.pq31.test_gate.Tests.test_" + test
            proc = subprocess.run([sys.executable, "-B", "-m", "unittest", name], cwd=folder,
                                  capture_output=True, text=True, timeout=60)
            status = "SURVIVED" if proc.returncode == 0 else "ERROR"
            if (proc.returncode == 1 and "AssertionError:" in proc.stderr
                    and "FAILED (failures=1)" in proc.stderr and "Ran 1 test" in proc.stderr):
                status = "SEMANTIC_KILL"
            detail = next((l for l in proc.stderr.splitlines() if "AssertionError:" in l), "")
            yield dict(id=number, module=module, test=test, status=status, detail=detail[:180])


if __name__ == "__main__":
    results = list(run())
    print(json.dumps(results, sort_keys=True, indent=2))
    if not all(x["status"] == "SEMANTIC_KILL" for x in results):
        raise SystemExit(1)
