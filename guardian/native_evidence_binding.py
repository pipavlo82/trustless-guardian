"""Source-to-evidence binding for the additive native checkpoint fixture."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess


COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


class SourceBindingError(ValueError):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}:{detail}")
        self.code = code
        self.detail = detail


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_head(root: Path) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    value = completed.stdout.strip()
    return value if COMMIT_RE.fullmatch(value) else None


def _validate_commit(value: object, field: str) -> str:
    if not isinstance(value, str) or not COMMIT_RE.fullmatch(value):
        raise SourceBindingError("MALFORMED_COMMIT", field)
    return value


def verify_source_binding(
    manifest_path: Path,
    repo_root: Path,
    expected_implementation_commit: str,
    expected_review_commit: str,
) -> dict:
    """Verify manifest pins and source bytes without consulting runner output."""
    expected_implementation_commit = _validate_commit(expected_implementation_commit, "expected_implementation_commit")
    expected_review_commit = _validate_commit(expected_review_commit, "expected_review_commit")
    manifest_path = manifest_path.resolve()
    repo_root = repo_root.resolve()
    try:
        pins = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SourceBindingError("MANIFEST_UNREADABLE", type(exc).__name__) from exc

    manifest_implementation = _validate_commit(pins.get("implementation_commit"), "manifest.implementation_commit")
    if manifest_implementation != expected_implementation_commit:
        raise SourceBindingError("IMPLEMENTATION_COMMIT_MISMATCH", manifest_implementation)

    metadata_commit = pins.get("metadata_commit")
    if metadata_commit is not None:
        _validate_commit(metadata_commit, "manifest.metadata_commit")

    git_head = _git_head(repo_root)
    if git_head is not None and git_head != expected_review_commit:
        raise SourceBindingError("GIT_HEAD_MISMATCH", git_head)

    sources = {}
    for section in ("source_files", "additive_source_files"):
        section_values = pins.get(section, {})
        if not isinstance(section_values, dict):
            raise SourceBindingError("MALFORMED_SOURCE_SECTION", section)
        for relative, entry in section_values.items():
            if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
                raise SourceBindingError("UNSAFE_SOURCE_PATH", str(relative))
            if not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str):
                raise SourceBindingError("MALFORMED_SOURCE_ENTRY", relative)
            sources[relative] = entry["sha256"]

    verified = []
    for relative, expected_hash in sorted(sources.items()):
        path = repo_root / relative
        if not path.is_file():
            raise SourceBindingError("SOURCE_MISSING", relative)
        actual_hash = _sha256(path)
        if actual_hash != expected_hash:
            raise SourceBindingError("SOURCE_HASH_MISMATCH", relative)
        verified.append({"path": relative, "sha256": actual_hash})

    return {
        "status": "PASS_SCOPED",
        "manifest_path": manifest_path.name,
        "implementation_commit": expected_implementation_commit,
        "review_commit": expected_review_commit,
        "metadata_commit": metadata_commit,
        "git_head": git_head,
        "source_file_count": len(verified),
        "source_files": verified,
        "metadata_self_hash": "EXCLUDED_TO_AVOID_CYCLE",
    }
