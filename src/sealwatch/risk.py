"""Explainable path/mode heuristics; outputs are labels, not verdicts."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import stat
from typing import Any

from sealwatch.canon import b64_to_path

SCRIPT_EXTENSIONS = {".php", ".py", ".sh", ".pl", ".jsp", ".aspx", ".js"}
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
TAG_SEVERITY = {
    "new-executable": "high",
    "script-in-upload-dir": "high",
    "setuid-added": "high",
    "setgid-added": "high",
    "world-writable": "high",
    "perm-widened": "medium",
    "owner-changed": "medium",
    "config-modified": "medium",
    "ssh-keys-changed": "high",
    "symlink-retargeted": "medium",
    "symlink-escapes-root": "medium",
    "hidden-file-added": "low",
    "binary-modified": "high",
}
TAG_EXPLANATION = {
    "new-executable": "New file has one or more execute permission bits.",
    "script-in-upload-dir": "New script-like file is under a configured upload directory.",
    "setuid-added": "The set-user-ID bit was newly set.",
    "setgid-added": "The set-group-ID bit was newly set.",
    "world-writable": "Other users gained write permission.",
    "perm-widened": "One or more permission bits became more permissive.",
    "owner-changed": "The file owner or group changed.",
    "config-modified": "Content changed in a path matching configured config globs.",
    "ssh-keys-changed": "Content changed in an authorized_keys file.",
    "symlink-retargeted": "The symbolic link target changed.",
    "symlink-escapes-root": "The symbolic link target appears absolute or escapes the monitored root.",
    "hidden-file-added": "A new dotfile appeared.",
    "binary-modified": "Content changed in a file that was executable in the baseline.",
}


def _relative_path(finding: dict[str, Any]) -> str:
    return os.fsdecode(b64_to_path(finding["path_b64"])).replace(os.sep, "/")


def _under_prefix(path: str, prefix: str) -> bool:
    clean = prefix.strip("/")
    return path == clean or path.startswith(clean + "/")


def _tag(finding: dict[str, Any], options: dict[str, Any]) -> list[str]:
    kind = finding.get("kind")
    before, after = finding.get("before") or {}, finding.get("after") or {}
    path = _relative_path(finding)
    tags: list[str] = []
    mode_before = before.get("mode", 0)
    mode_after = after.get("mode", 0)
    if kind == "added" and mode_after & 0o111:
        tags.append("new-executable")
    risk_options = options.get("risk", {})
    ext = posixpath.splitext(path.lower())[1]
    if kind == "added" and ext in SCRIPT_EXTENSIONS and any(
        _under_prefix(path, prefix) for prefix in risk_options.get("upload_dirs", [])
    ):
        tags.append("script-in-upload-dir")
    if not mode_before & stat.S_ISUID and mode_after & stat.S_ISUID:
        tags.append("setuid-added")
    if not mode_before & stat.S_ISGID and mode_after & stat.S_ISGID:
        tags.append("setgid-added")
    if mode_after & stat.S_IWOTH and not mode_before & stat.S_IWOTH:
        tags.append("world-writable")
    if mode_after & 0o7777 & ~(mode_before & 0o7777) and kind in {"meta", "modified"}:
        tags.append("perm-widened")
    if kind in {"meta", "modified"} and (
        before.get("uid") != after.get("uid") or before.get("gid") != after.get("gid")
    ):
        tags.append("owner-changed")
    if kind == "modified" and any(
        fnmatch.fnmatchcase(path, pattern) for pattern in risk_options.get("config_globs", [])
    ):
        tags.append("config-modified")
    if kind == "modified" and path.endswith("authorized_keys"):
        tags.append("ssh-keys-changed")
    if kind == "meta" and before.get("type") == "symlink" and before.get("link_target_b64") != after.get("link_target_b64"):
        tags.append("symlink-retargeted")
    if after.get("type") == "symlink" and (
        kind == "added" or before.get("link_target_b64") != after.get("link_target_b64")
    ):
        target_b64 = after.get("link_target_b64")
        if target_b64:
            target = os.fsdecode(b64_to_path(target_b64))
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            if target.startswith("/") or resolved == ".." or resolved.startswith("../"):
                tags.append("symlink-escapes-root")
    if kind == "added" and posixpath.basename(path).startswith("."):
        tags.append("hidden-file-added")
    if kind == "modified" and mode_before & 0o111:
        tags.append("binary-modified")
    return sorted(set(tags))


def classify_finding(
    finding: dict[str, Any], options: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Return a copy with stable heuristic tags, severity and explanation text."""
    tagged = dict(finding)
    tags = _tag(finding, options or {})
    default = {"added": "low", "modified": "medium", "deleted": "low"}.get(
        finding.get("kind"), "low"
    )
    severity = max(
        [default, *(TAG_SEVERITY[tag] for tag in tags)], key=SEVERITY_ORDER.__getitem__
    )
    tagged["tags"] = tags
    tagged["severity"] = severity
    tagged["heuristic"] = True
    tagged["risk_explanations"] = [TAG_EXPLANATION[tag] for tag in tags]
    return tagged


def classify_findings(
    findings: list[dict[str, Any]], options: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    return [classify_finding(finding, options) for finding in findings]
