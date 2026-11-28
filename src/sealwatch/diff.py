"""Deterministic comparison of baseline records and a current scan."""

from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from sealwatch.canon import b64_to_path

_SECURITY_METADATA = ("mode", "uid", "gid", "xattrs", "link_target_b64", "other_kind")
_FORENSIC_METADATA = ("dev", "ino", "nlink", "mtime_ns", "ctime_ns")


def _index(records: list[dict[str, Any]]) -> dict[bytes, dict[str, Any]]:
    result: dict[bytes, dict[str, Any]] = {}
    for record in records:
        try:
            path = b64_to_path(record["path_b64"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"record has an invalid path_b64: {exc}") from exc
        if path in result:
            raise ValueError("duplicate path in scan records")
        result[path] = record
    return result


def compare_records(
    baseline_records: list[dict[str, Any]],
    observed_records: list[dict[str, Any]],
    *,
    detect_moves: bool = True,
) -> list[dict[str, Any]]:
    """Return added/deleted/modified/meta/info findings in raw-path order.

    Move detection is heuristic and only pairs non-empty regular files whose
    SHA-256 and size match. Empty files are intentionally excluded.
    """
    before = _index(baseline_records)
    after = _index(observed_records)
    old_paths, new_paths = set(before), set(after)
    deleted_paths = sorted(old_paths - new_paths)
    added_paths = sorted(new_paths - old_paths)
    findings: list[dict[str, Any]] = []

    if detect_moves:
        added_by_content: dict[tuple[str, int], deque[bytes]] = defaultdict(deque)
        for path in added_paths:
            record = after[path]
            if record.get("type") == "file" and record.get("size", 0) > 0 and record.get("sha256"):
                added_by_content[(record["sha256"], record["size"])].append(path)
        moved_old: set[bytes] = set()
        moved_new: set[bytes] = set()
        for old_path in deleted_paths:
            record = before[old_path]
            if record.get("type") != "file" or record.get("size", 0) <= 0 or not record.get("sha256"):
                continue
            candidates = added_by_content.get((record["sha256"], record["size"]))
            if candidates:
                new_path = candidates.popleft()
                moved_old.add(old_path)
                moved_new.add(new_path)
                findings.append(
                    {
                        "kind": "moved",
                        "path_b64": before[old_path]["path_b64"],
                        "from_path_b64": before[old_path]["path_b64"],
                        "to_path_b64": after[new_path]["path_b64"],
                        "before": before[old_path],
                        "after": after[new_path],
                    }
                )
        deleted_paths = [path for path in deleted_paths if path not in moved_old]
        added_paths = [path for path in added_paths if path not in moved_new]

    for path in added_paths:
        findings.append({"kind": "added", "path_b64": after[path]["path_b64"], "before": None, "after": after[path]})
    for path in deleted_paths:
        findings.append({"kind": "deleted", "path_b64": before[path]["path_b64"], "before": before[path], "after": None})

    for path in sorted(old_paths & new_paths):
        old, new = before[path], after[path]
        content_changed = (
            old.get("type") != new.get("type")
            or (
                old.get("type") == "file"
                and new.get("type") == "file"
                and old.get("size") != new.get("size")
            )
            or (
                old.get("type") == "other"
                and new.get("type") == "other"
                and old.get("other_kind") != new.get("other_kind")
            )
            or (
                old.get("type") == "file"
                and old.get("sha256") is not None
                and new.get("sha256") is not None
                and old.get("sha256") != new.get("sha256")
            )
        )
        if content_changed:
            kind = "modified"
        elif any(old.get(field) != new.get(field) for field in _SECURITY_METADATA):
            kind = "meta"
        elif any(old.get(field) != new.get(field) for field in _FORENSIC_METADATA):
            kind = "info"
        else:
            continue
        findings.append({"kind": kind, "path_b64": new["path_b64"], "before": old, "after": new})

    findings.sort(key=lambda item: b64_to_path(item["path_b64"]))
    return findings
