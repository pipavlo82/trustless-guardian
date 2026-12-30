"""Run every preview group and fail on missing tests or skips."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


def main():
    sys.path.insert(0, str(ROOT))
    loader = unittest.TestLoader()
    groups = [
        ("core", 34, loader.discover(str(ROOT / "tests"), "test_guardian_v3*.py")),
        ("pq", 19, loader.loadTestsFromName("research.pq31.test_gate")),
        ("recovery", 14, loader.loadTestsFromName("research.pq31.test_recovery")),
    ]
    combined = unittest.TestSuite()
    for name, minimum, group in groups:
        count = group.countTestCases()
        if count < minimum:
            raise SystemExit(f"{name} discovered {count} of at least {minimum}")
        print(f"{name} {count}", flush=True)
        combined.addTests(group)
    expected = combined.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(combined)
    if not result.wasSuccessful() or result.skipped or result.expectedFailures or result.testsRun != expected:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
