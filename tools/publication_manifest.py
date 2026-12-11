"""Manifest verifier for the sanitized public tree only.

This helper uses Git's tracked file list and standard-library SHA-256. It does
not import Guardian, inspect private workspaces or reproduce the historical
43-member research closure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "PUBLICATION_MANIFEST.json"
SCHEMA = "guardian.v3.sanitized-publication-manifest.v1"


def tracked_files() -> list[str]:
    raw = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    names = [item.decode("utf-8") for item in raw.split(b"\0") if item]
    return sorted(name for name in names if name != "PUBLICATION_MANIFEST.json")


def build() -> dict:
    members = {}
    for name in tracked_files():
        path = ROOT / name
        data = path.read_bytes()
        members[name] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    return {"schema": SCHEMA, "count": len(members), "members": members}


def verify() -> dict:
    record = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if record.get("schema") != SCHEMA:
        raise ValueError("SCHEMA")
    actual = build()
    if record.get("count") != actual["count"] or set(record.get("members", {})) != set(actual["members"]):
        raise ValueError("MEMBER_COVERAGE")
    for name, expected in record["members"].items():
        if expected != actual["members"][name]:
            raise ValueError(f"SOURCE_DIGEST:{name}")
    return {"schema": SCHEMA, "count": actual["count"], "status": "VERIFIED"}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.write:
        MANIFEST.write_text(json.dumps(build(), indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(json.dumps({"count": build()["count"], "status": "WRITTEN"}, sort_keys=True))
    elif args.verify:
        print(json.dumps(verify(), sort_keys=True))
    else:
        parser.error("choose --write or --verify")


if __name__ == "__main__":
    main()
