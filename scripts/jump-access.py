#!/usr/bin/env python3
"""The SSH jump host's AuthorizedKeysCommand: ask the control plane at each login (issue #1369).

sshd runs it as `jump-access.py <user> %t %k` (user, key type, base64 key). It
posts them to POST /internal/jump-access with the bearer token from a
root-owned file and prints the authorized_keys line the control plane answers.
Every printed line must forward only to tenant machines. For the `jump` user
that is LINE: port 22 (issue #98), or a port a machine without SSH declares
(issue #94), which its firewall admits. For the `ca` user it is CERT_LINE: the
lab CA, the certificate's principals and port 22 targets of tenant machines.

While the control plane cannot be reached (an error, a timeout of 5 s, a bad
status or a malformed answer) the last good answer for that key is used for up
to MAX_AGE (30 minutes) and then nothing is printed, so the login is refused.
A key with no cached answer is refused during an outage: the jump host keeps
no pushed copy of the keys or the certificate map. A good answer replaces the
cache entry and an empty one removes it, so a revoked key is gone at the next
call and a key the control plane does not know leaves no file behind. Each
store first removes entries older than MAX_AGE (never read again) and writes
no new entry once MAX_ENTRIES are kept, so offered certificates the control
plane answers (it does not check their signer; sshd does, later) cannot fill
the disk; an outage then only loses the fallback for new keys. Anything else
prints nothing.

`jump-access.py --check`, run as the same user, asks for a key nobody has and
exits 0 when the control plane answers, else 1 with the reason. The deploy
runs it before it stops the old release (install-control.py), and an operator
can run it to see why logins are refused.
"""

import hashlib
import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

URL_FILE = Path("/etc/carrel-jump/access-url")
TOKEN_FILE = Path("/etc/carrel-jump/access-token")
CACHE = Path("/var/lib/carrel-jump/access")
USERS = ("jump", "ca")
MAX_AGE = 30 * 60
MAX_ENTRIES = 4096
TIMEOUT = 5
MAX_BODY = 65536
TYPE = re.compile(
    r"(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa)(?:-cert-v01@openssh\.com)?", re.ASCII)
BLOB = re.compile(r"[A-Za-z0-9+/]{1,16384}={0,2}", re.ASCII)


# A tenant machine's address, and a forward to any port of one.
ADDRESS = r"10\.(?:200|[1-9]|1[1-9]|[2-9]\d)\.(?:[1-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-4])\.(?:[1-9]\d|10\d)"
TARGET = r'permitopen="' + ADDRESS + r':(?:[1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d\d|655[0-2]\d|6553[0-5])"'
LINE = re.compile(
    r'restrict,port-forwarding,command="/usr/sbin/nologin",' + TARGET + "(?:," + TARGET + ")*"
    r" (?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,3}",
    re.ASCII,
)
# The lab CA's public key, with no comment; a principal as Carrel names it.
CA = r"(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,2}"
PRINCIPAL = r"[a-z0-9][a-z0-9._-]{0,63}|project:[a-z0-9][a-z0-9-]{0,62}"
SSH_TARGET = r'permitopen="' + ADDRESS + r':22"'
CERT_LINE = re.compile(
    r'cert-authority,principals="(?:' + PRINCIPAL + r")(?:,(?:" + PRINCIPAL + r'))*",'
    r'restrict,port-forwarding,command="/usr/sbin/nologin",' + SSH_TARGET + "(?:," + SSH_TARGET + ")*"
    " " + CA,
    re.ASCII,
)


def valid(user, text):
    """True when text is empty or every line is one the user may be given."""
    if text == "":
        return True
    if not text.endswith("\n"):
        return False
    pattern = LINE if user == "jump" else CERT_LINE
    return all(pattern.fullmatch(line) for line in text[:-1].split("\n"))


def safe(st):
    """Owned by root (or by us, in tests) and writable by nobody else."""
    return st.st_uid in (0, os.geteuid()) and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def trusted(path):
    if not safe(os.stat(path)):
        raise OSError("untrusted file")
    return path.read_text().strip()


def ask(user, key_type, blob):
    """The control plane's answer, or None on any failure."""
    url, token = trusted(URL_FILE), trusted(TOKEN_FILE)
    if not url.startswith(("http://", "https://")) or not token:
        return None
    req = urllib.request.Request(
        url, json.dumps({"user": user, "type": key_type, "key": blob}).encode(),
        {"Authorization": "Bearer " + token, "Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            if r.status != 200:
                return None
            raw = r.read(MAX_BODY + 1)
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if len(raw) > MAX_BODY:
        return None
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text if valid(user, text) else None


def cache_path(user, key_type, blob):
    return CACHE / hashlib.sha256(f"{user} {key_type} {blob}".encode()).hexdigest()


def prune():
    """Remove entries older than MAX_AGE and return how many are left."""
    left = 0
    now = time.time()
    with os.scandir(CACHE) as it:
        for entry in it:
            try:
                if now - entry.stat(follow_symlinks=False).st_mtime > MAX_AGE:
                    os.unlink(entry.path)
                    continue
            except OSError:
                pass
            left += 1
    return left


def store(path, text):
    try:
        CACHE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if prune() >= MAX_ENTRIES and not path.exists():
            return  # full: a new key only goes without the outage fallback
        pending = path.with_name(path.name + ".next")
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        pending.replace(path)
    except OSError:
        pass  # no cache only shortens an outage


def forget(path):
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass  # the entry is only read during an outage, within MAX_AGE


def cached(user, path):
    try:
        st = os.stat(path)
        if not safe(st) or not 0 <= time.time() - st.st_mtime <= MAX_AGE:
            return None
        text = path.read_text()
    except (OSError, ValueError):
        return None
    return text if valid(user, text) else None


def answer(user, key_type, blob):
    if user not in USERS or not TYPE.fullmatch(key_type) or not BLOB.fullmatch(blob):
        return ""
    path = cache_path(user, key_type, blob)
    try:
        text = ask(user, key_type, blob)
    except Exception:  # noqa: BLE001 (an unreadable setting counts as an outage)
        text = None
    if text is None:
        return cached(user, path) or ""
    if text:
        store(path, text)
    else:
        forget(path)  # only granted keys are kept, so offered unknown keys add no files
    return text


def check():
    """0 when the control plane answers a login check from here, else 1 and why on stderr."""
    try:
        text = ask("jump", "ssh-ed25519", "AAAA")
    except Exception as error:  # noqa: BLE001 (any unreadable setting is the answer)
        print(f"cannot use {URL_FILE} and {TOKEN_FILE}: {type(error).__name__}", file=sys.stderr)
        return 1
    if text is None:
        print(f"no usable answer from {trusted(URL_FILE)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        sys.exit(check())
    try:
        found = answer(*sys.argv[1:4]) if len(sys.argv) == 4 else ""
    except Exception:  # noqa: BLE001 (a failure admits nothing)
        found = ""
    if found:
        sys.stdout.write(found)
