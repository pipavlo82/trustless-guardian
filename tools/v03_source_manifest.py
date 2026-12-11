"""Separate v03 source closure. The manifest excludes itself and frozen archive payloads."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "V03_SOURCE_MANIFEST.json"
SCHEMA = "guardian.v03.source-manifest.v1"
FIXED = {".github/workflows/guardian.yml", "LICENSE", "THIRD_PARTY_NOTICES.md", "runtime-lock.json"}


def scoped(name):
    return (name in FIXED or (name.startswith("guardian/") and name.endswith(".py"))
            or name.startswith("docs/guardian-v3/")
            or (name.startswith("tools/") and name.endswith(".py") and
                (name.startswith("tools/v03_") or name in {"tools/lab.py", "tools/v02_worker.py", "tools/v02_lab.py",
                  "tools/v02_campaign.py", "tools/agent_worker.py", "tools/prepare.py",
                  "tools/guardian_v3_replacement_controls.py"}))
            or (name.startswith("tests/test_guardian_v3") and name.endswith(".py")))


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("DUPLICATE_JSON_KEY")
        obj[key] = value
    return obj


def command(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args], timeout=40)


def files(root):
    tracked = command(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z").decode().split("\0")
    return {n for n in tracked if scoped(n)}


def sum256(value):
    return hashlib.sha256(value).hexdigest()


def data_path(root, name):
    path = root / name
    ancestors = [path, *(p for p in path.parents if p != root and p.is_relative_to(root))]
    if (any(p.is_symlink() or p.is_junction() for p in ancestors)
        or not path.resolve().is_relative_to(root.resolve()) or not path.is_file()):
        raise ValueError("MISSING_OR_REDIRECTED:" + name)
    return path


def build(root):
    rows = []
    for name in sorted(files(root)):
        content = data_path(root, name).read_bytes()
        rows.append({"path": name, "bytes": len(content), "sha256": sum256(content)})
    return {"schema": SCHEMA, "members": rows, "count": len(rows)}


def verify(root, commit=None, manifest=None):
    root = root.resolve()
    manifest_file = root / MANIFEST if manifest is None else manifest
    raw = manifest_file.read_bytes()
    record = json.loads(raw, object_pairs_hook=unique)
    if set(record) != {"schema", "members", "count"} or record["schema"] != SCHEMA or type(record["count"]) is not int:
        raise ValueError("MANIFEST_SCHEMA")
    if not isinstance(record["members"], list) or record["count"] != len(record["members"]):
        raise ValueError("MANIFEST_COUNT")
    declared = {}
    for member in record["members"]:
        if not isinstance(member, dict) or set(member) != {"path", "bytes", "sha256"}:
            raise ValueError("MEMBER_SCHEMA")
        name = member["path"]
        if (not isinstance(name, str) or not re.fullmatch(r"[.A-Za-z0-9_/-]+", name) or name.startswith("/")
            or any(s in ("", ".", "..") for s in name.split("/"))):
            raise ValueError("MEMBER_PATH")
        if any(key.casefold() == name.casefold() for key in declared):
            raise ValueError("DUPLICATE_MEMBER")
        if (type(member["bytes"]) is not int or member["bytes"] < 0 or not isinstance(member["sha256"], str)
            or not re.fullmatch("[a-f0-9]{64}", member["sha256"])):
            raise ValueError("MEMBER_DIGEST")
        declared[name] = member
    if set(declared) != files(root):
        raise ValueError("MEMBER_COVERAGE")
    if commit is not None and command(root, "cat-file", "blob", f"{commit}:{MANIFEST}") != raw:
        raise ValueError("MANIFEST_COMMIT")
    if commit is not None:
        names = command(root, "ls-tree", "-r", "--name-only", "-z", commit).decode().split("\0")
        if {name for name in names if scoped(name)} != set(declared):
            raise ValueError("COMMIT_COVERAGE")
    for name, row in declared.items():
        data = data_path(root, name).read_bytes()
        if len(data) != row["bytes"] or sum256(data) != row["sha256"]:
            raise ValueError("SOURCE_DIGEST:" + name)
        if commit is not None and command(root, "cat-file", "blob", f"{commit}:{name}") != data:
            raise ValueError("SOURCE_COMMIT:" + name)
    return {"status": "VERIFIED", "scope": SCHEMA, "members": len(declared), "sha256": sum256(raw), "commit": commit}


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--root", type=Path, default=ROOT)
    cli.add_argument("--write", action="store_true")
    cli.add_argument("--commit")
    args = cli.parse_args()
    if args.write:
        text = json.dumps(build(args.root), sort_keys=True, indent=2) + "\n"
        (args.root / MANIFEST).write_text(text, encoding="utf-8", newline="\n")
    print(json.dumps(verify(args.root, args.commit), sort_keys=True))
