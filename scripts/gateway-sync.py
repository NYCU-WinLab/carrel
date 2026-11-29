#!/usr/bin/env python3
"""The infra gateway's forced command: apply its DNS hosts, Caddy routes and TLS files.

Runs in CT 101 for the control plane's key (configure-nodes.py installs it). One JSON
request on stdin: {"op": "sync", "hosts", "caddy", "certificates"} or {"op": "status"}.

On a site with no gateway CT 101 is the tenant resolver alone and has no Caddy. There the
sync is {"op": "sync", "hosts"}. Which of the 2 shapes is accepted is a fact of this
container, whether Caddy is installed, and never the caller's choice (issue #991).
"""

import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HOSTS = Path("/etc/carrel-hosts")
CADDY = Path("/etc/caddy/Caddyfile")
CADDY_BIN = Path("/usr/local/bin/caddy")
STATE = Path("/var/lib/carrel-gateway")
CERTS = Path("/etc/caddy/carrel-certs")


def run(*args):
    subprocess.run(args, check=True, capture_output=True, text=True, timeout=60)


def write(path, content):
    pending = path.with_name(path.name + ".carrel-next")
    pending.write_text(content)
    pending.chmod(0o644)
    pending.replace(path)


def private_directory(path):
    path.mkdir(mode=0o750, parents=True, exist_ok=True)
    path.chmod(0o750)
    shutil.chown(path, "root", "caddy")


def certificates(bundles):
    """Write each PEM pair readable by Caddy only.

    Names are fixed directories: a tenant slug, "_origin" for carrel's own
    name, or "_grant-<id>" for a special domain (PLAN 6.10); no slug can match
    the last two. Returns a digest of the set and the stale
    directories, which go only after Caddy accepted the new routes.
    """
    if not isinstance(bundles, dict):
        raise ValueError("expected certificate bundles")  # noqa: TRY004  the caller maps ValueError to invalid_request
    private_directory(CERTS)
    digest = hashlib.sha256()
    for name in sorted(bundles):
        pair = bundles[name]
        if not re.fullmatch(r"_origin|_grant-[0-9a-f]{16}|[a-z][a-z0-9-]{0,31}", name) or set(pair) != {"fullchain", "privkey"}:
            raise ValueError("invalid certificate bundle")
        private_directory(CERTS / name)
        for file in ("fullchain", "privkey"):
            path = CERTS / name / (file + ".pem")
            if not path.exists() or path.read_text() != pair[file]:
                pending = path.with_name(path.name + ".carrel-next")
                pending.unlink(missing_ok=True)
                # Created 0640 from the start: a key is never world-readable.
                with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640), "w") as stream:
                    stream.write(pair[file])
                shutil.chown(pending, "root", "caddy")
                pending.replace(path)
            digest.update((name + file + pair[file]).encode())
    stale = [p for p in CERTS.iterdir() if p.is_dir() and p.name not in bundles]
    return digest.hexdigest(), stale


def status():
    """Receipts of the hosts and routes, and a digest of each certificate held."""
    result = {
        name: (STATE / (name + ".sha256")).read_text() if (STATE / (name + ".sha256")).exists() else None
        for name in ("hosts", "caddy")
    }
    held = {}
    if CERTS.is_dir():
        for directory in CERTS.iterdir():
            chain = directory / "fullchain.pem"
            if directory.is_dir() and chain.is_file():
                held[directory.name] = hashlib.sha256(chain.read_bytes()).hexdigest()
    result["certificates"] = held
    return result


def apply(state):
    # No caller-controlled paths, command names, services or validation flags.
    keys = set(state)
    targets = [("hosts", HOSTS, "carrel-dns"), ("caddy", CADDY, "caddy")]
    if not CADDY_BIN.exists():
        # The resolver alone: a request that carries routes is for a gateway
        # this container is not, and is refused whole.
        if keys != {"hosts"} or not isinstance(state["hosts"], str):
            raise ValueError("expected hosts text alone: this container has no Caddy")
        targets = targets[:1]
    elif keys not in ({"hosts", "caddy"}, {"hosts", "caddy", "certificates"}) or any(
        not isinstance(state[k], str) for k in ("hosts", "caddy")
    ):
        raise ValueError("expected hosts and caddy text")
    STATE.mkdir(parents=True, exist_ok=True)
    changes = []
    # Caddy validates the files the routes name, so they land first; a new
    # certificate alone changes the receipt and reloads Caddy.
    cert_digest, stale = certificates(state["certificates"]) if "certificates" in state else ("", [])
    for name, path, service in targets:
        content = state[name]
        digest = hashlib.sha256((content + (cert_digest if name == "caddy" else "")).encode()).hexdigest()
        receipt = STATE / (name + ".sha256")
        changed = not path.exists() or path.read_text() != content
        applied = receipt.exists() and receipt.read_text() == digest
        if changed or not applied:
            if name == "caddy":
                pending = path.with_name(path.name + ".carrel-validate")
                try:
                    pending.write_text(content)
                    pending.chmod(0o644)
                    run(str(CADDY_BIN), "validate", "--adapter", "caddyfile", "--config", str(pending))
                finally:
                    pending.unlink(missing_ok=True)
            write(path, content)
            run("systemctl", "restart" if name == "hosts" else "reload-or-restart", service)
            # A failed apply must be retried even when the file already changed.
            write(receipt, digest)
            changes.append(name)
        else:
            # Recover stopped services without rewriting or reloading healthy ones.
            run("systemctl", "start", service)
    for directory in stale:
        shutil.rmtree(directory)
    return {"changed": changes}


def main():
    raw = sys.stdin.buffer.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("gateway configuration too large")
    request = json.loads(raw)
    op = request.pop("op", None) if isinstance(request, dict) else None
    if op == "status" and not request:
        return status()
    if op != "sync":
        raise ValueError("unknown operation")
    # A sync whose caller timed out keeps running here; the next one waits.
    STATE.mkdir(parents=True, exist_ok=True)
    with open(STATE / "lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return apply(request)


if __name__ == "__main__":
    try:
        print(json.dumps({"ok": True, "result": main()}))
    except Exception as e:  # noqa: BLE001 (the forced command answers every failure in JSON)
        detail = str(e)
        if isinstance(e, subprocess.CalledProcessError) and e.stderr:
            # Why caddy validate or a reload failed; never configuration text.
            detail += ": " + e.stderr.strip()
        print(json.dumps({"ok": False, "error": detail[-400:]}))
        sys.exit(1)
