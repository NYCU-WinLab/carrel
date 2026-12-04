#!/usr/bin/env python3
"""Off-site store for the control plane's nightly backup, as an SSH forced command.

It runs on a host outside the cluster (today spawner, the old PVE) and accepts 2
requests: a gzip archive under 10 MB, kept as control-<date>.tar.gz, 14 days; and
the private site marks after each approval, kept as site-marks.json with the larger
of each mark, so a rebuilt CT 100 never hands a site id or octet out again (#1236).
"""

import base64
import fcntl
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

BASE = Path("/var/lib/carrel-backups")
KEEP = 14


def store(archive, incomplete=False):
    if not 1 <= len(archive) <= 10_000_000 or not archive.startswith(b"\x1f\x8b"):
        raise ValueError("invalid backup archive")
    name = datetime.now(UTC).strftime("control-%Y-%m-%d.tar.gz")
    # An archive that reports missing node files never replaces one already stored
    # for the day, which may be the complete one (#627).
    if incomplete and (BASE / name).exists():
        return {"file": name, "kept": True}
    pending = BASE / "pending"
    pending.write_bytes(archive)
    pending.chmod(0o600)
    pending.replace(BASE / name)
    for old in sorted(BASE.glob("control-*.tar.gz"))[:-KEEP]:
        old.unlink()
    return {"file": name, "bytes": len(archive)}


# The private site pool (internal/carrel private_sites.go): octets 1 to 99, so a
# next octet of 100 marks the pool used up.
MARK_LIMITS = {"next_site_id": 1_000_000, "next_octet": 100}


def site_marks(req):
    new = {}
    for key, limit in MARK_LIMITS.items():
        value = req.get(key)
        if type(value) is not int or not 0 <= value <= limit:
            raise ValueError(f"invalid {key}")
        new[key] = value
    path = BASE / "site-marks.json"
    try:
        old = json.loads(path.read_text())
    except FileNotFoundError:
        old = {}
    marks = {}
    for key, value in new.items():
        kept = old.get(key, 0) if isinstance(old, dict) else 0
        marks[key] = max(value, kept if type(kept) is int else 0)
    # Durable before the answer: an acknowledged mark must survive a power cut.
    pending = BASE / "site-marks.pending"
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(marks, sort_keys=True))
        f.flush()
        os.fsync(f.fileno())
    os.chmod(pending, 0o600)
    pending.replace(path)
    directory = os.open(BASE, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return marks


def main():
    BASE.mkdir(mode=0o700, exist_ok=True)
    with (BASE / "lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        raw = sys.stdin.buffer.read(14_000_001)
        if len(raw) > 14_000_000:
            raise ValueError("oversized request")
        req = json.loads(raw)
        if req.get("op") == "site_marks":
            result = site_marks(req)
        elif req.get("op") == "backup":
            result = store(base64.b64decode(req["archive"], validate=True), bool(req.get("missing_nodes")))
        else:
            raise ValueError("unknown operation")
        print(json.dumps({"ok": True, "result": result}))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 (the forced command answers every failure in JSON)
        print(json.dumps({"ok": False, "error": str(e)}))
        sys.exit(1)
