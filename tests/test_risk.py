import hashlib

import pytest

from sealwatch.canon import path_to_b64
from sealwatch.risk import classify_finding


def rec(path: bytes, *, mode=0o100644, uid=1, gid=1, kind="file", target=None):
    return {
        "path_b64": path_to_b64(path),
        "type": kind,
        "mode": mode,
        "uid": uid,
        "gid": gid,
        "sha256": hashlib.sha256(path).hexdigest(),
        "size": len(path),
        "link_target_b64": path_to_b64(target) if target else None,
    }


def finding(kind, path: bytes, before=None, after=None):
    return {
        "kind": kind,
        "path_b64": path_to_b64(path),
        "before": before,
        "after": after,
    }


@pytest.mark.parametrize(
    "item,options,tag",
    [
        (finding("added", b"bin/tool", after=rec(b"bin/tool", mode=0o100755)), {}, "new-executable"),
        (finding("added", b"uploads/a.php", after=rec(b"uploads/a.php")), {"risk": {"upload_dirs": ["uploads"]}}, "script-in-upload-dir"),
        (finding("added", b"tool", after=rec(b"tool", mode=0o104755)), {}, "setuid-added"),
        (finding("added", b"tool", after=rec(b"tool", mode=0o102755)), {}, "setgid-added"),
        (finding("added", b"shared", after=rec(b"shared", mode=0o100666)), {}, "world-writable"),
        (finding("meta", b"file", before=rec(b"file"), after=rec(b"file", mode=0o100664)), {}, "perm-widened"),
        (finding("meta", b"file", before=rec(b"file"), after=rec(b"file", uid=2)), {}, "owner-changed"),
        (finding("modified", b"config.ini", before=rec(b"config.ini"), after=rec(b"config.ini")), {"risk": {"config_globs": ["*.ini"]}}, "config-modified"),
        (finding("modified", b".ssh/authorized_keys", before=rec(b".ssh/authorized_keys"), after=rec(b".ssh/authorized_keys")), {}, "ssh-keys-changed"),
        (finding("meta", b"link", before=rec(b"link", kind="symlink", target=b"a"), after=rec(b"link", kind="symlink", target=b"b")), {}, "symlink-retargeted"),
        (finding("added", b"link", after=rec(b"link", kind="symlink", target=b"../../etc/passwd")), {}, "symlink-escapes-root"),
        (finding("added", b".hidden", after=rec(b".hidden")), {}, "hidden-file-added"),
        (finding("modified", b"bin/server", before=rec(b"bin/server", mode=0o100755), after=rec(b"bin/server", mode=0o100755)), {}, "binary-modified"),
    ],
)
def test_each_risk_tag(item, options, tag):
    result = classify_finding(item, options)

    assert tag in result["tags"]
    assert result["heuristic"] is True


def test_highest_severity_wins_and_no_tag_uses_kind_default():
    critical = classify_finding(
        finding("meta", b"file", before=rec(b"file"), after=rec(b"file", mode=0o100666))
    )
    ordinary = classify_finding(finding("modified", b"file"))

    assert critical["severity"] == "high"
    assert ordinary["severity"] == "medium"
