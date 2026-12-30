"""Exact source inventory for clean Git checkouts and standalone releases."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "PUBLICATION_MANIFEST.json"
SCHEMA = "guardian.v3.1.public-source.v1"
PILOT_ARCHIVE = (
    "research/pq31/witness/independent-pilot/"
    "Guardian_Witness_Independent_Pilot_EN.zip"
)
PILOT_SHA256 = "b1a4702355de64af3facc429309087e2db270b5d252eeb6354eda6389d67977e"


def inventory(root):
    members = {}
    stack = [root]
    while stack:
        directory = stack.pop()
        for path in directory.iterdir():
            if directory == root and path.name == ".git":
                continue
            name = path.relative_to(root).as_posix()
            if path.is_symlink() or path.is_junction():
                raise ValueError("REDIRECTED_PATH:" + name)
            if path.is_dir():
                stack.append(path)
                continue
            if not path.is_file():
                raise ValueError("UNEXPECTED_TYPE:" + name)
            if (name not in {"LICENSE", ".gitignore", ".gitattributes", PILOT_ARCHIVE}
                    and path.suffix not in {".py", ".md", ".json", ".yml"}):
                raise ValueError("UNEXPECTED_FILE:" + name)
            if name != NAME:
                data = path.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                if name == PILOT_ARCHIVE and digest != PILOT_SHA256:
                    raise ValueError("PILOT_ARCHIVE_MISMATCH")
                members[name] = {"bytes": len(data), "sha256": digest}
    record = {"schema": SCHEMA, "count": len(members), "members": members}
    return (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()


def verify(root=ROOT):
    expected = inventory(root)
    if (root / NAME).read_bytes() != expected:
        raise ValueError("PUBLICATION_MANIFEST_MISMATCH")
    return {"status": "VERIFIED", "count": json.loads(expected)["count"],
            "manifest_sha256": hashlib.sha256(expected).hexdigest()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true", required=True)
    parser.parse_args()
    print(json.dumps(verify(), sort_keys=True))
