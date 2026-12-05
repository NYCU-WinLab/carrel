#!/usr/bin/env python3
"""Login-time helper for sshd on a guest: AuthorizedPrincipalsCommand and AuthorizedKeysCommand.

    guest-access.py principals %u
    guest-access.py keys %u

It asks Carrel who may log in now and prints the answer. When Carrel cannot be
reached it prints the last good answer for up to 30 minutes (the limit
jump-access.py has); after that, and on any error, it prints nothing, so login by
certificate or key is refused.
"""

import json
import os
import re
import stat
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

CONFIG = Path("/etc/carrel/guest.json")
CACHE = Path("/var/lib/carrel/guest-access.json")
CACHE_OWNER = 0
MAX_AGE = 30 * 60
TIMEOUT = 5
DEFAULT_BASE = "http://10.200.0.3:8080"
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}", re.ASCII)
PRINCIPAL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}|project:[a-z0-9][a-z0-9-]{0,62}", re.ASCII)
KEY = re.compile(
    r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,3} carrel:[A-Za-z0-9._-]{1,64}",
    re.ASCII,
)


def clean(answer):
    """(principals, keys) when every line is valid, else None."""
    if not isinstance(answer, dict):
        return None
    principals, keys = answer.get("principals"), answer.get("keys")
    if not isinstance(principals, list) or len(principals) > 51:
        return None
    if not all(isinstance(p, str) and PRINCIPAL.fullmatch(p) for p in principals):
        return None
    if not isinstance(keys, str) or len(keys) > 1 << 16:
        return None
    lines = keys.splitlines()
    if not all(KEY.fullmatch(line) for line in lines):
        return None
    return principals, lines


def fetch():
    """The cleaned answer; None when Carrel refused or answered badly; raises OSError when unreachable."""
    config = json.loads(CONFIG.read_text())
    body = json.dumps({"vmid": config["vmid"], "token": config["token"]}).encode()
    request = urllib.request.Request(
        config.get("report_base", DEFAULT_BASE) + "/internal/guest-access",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            answer = json.loads(response.read(1 << 17))
    except urllib.error.HTTPError as err:
        if err.code in (400, 401, 403, 404):
            raise PermissionError from err  # refused: not an outage
        raise
    except ValueError:
        return None
    return clean(answer)


def save(principals, lines):
    CACHE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    staged = CACHE.with_name("." + CACHE.name + ".tmp")
    staged.unlink(missing_ok=True)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"at": time.time(), "principals": principals, "keys": "\n".join(lines)}, f)
    os.replace(staged, CACHE)


def cached():
    """The last good answer if it is root-owned, private and not older than MAX_AGE."""
    try:
        fd = os.open(CACHE, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd) as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != CACHE_OWNER or info.st_mode & 0o022:
                return None
            data = json.load(f)
        age = time.time() - float(data["at"])
        if age < 0 or age > MAX_AGE:
            return None
        return clean({"principals": data["principals"], "keys": data["keys"] + "\n" if data["keys"] else ""})
    except (OSError, ValueError, KeyError, TypeError):
        return None


def answer():
    try:
        got = fetch()
    except PermissionError:
        CACHE.unlink(missing_ok=True)
        return None
    except (OSError, KeyError, ValueError):  # Carrel unreachable or a server fault
        return cached()
    if got is not None:
        try:
            save(*got)
        except OSError:
            pass
    return got


def main(argv):
    if len(argv) != 3 or argv[1] not in ("principals", "keys") or not USER.fullmatch(argv[2]):
        return 1
    try:
        got = answer()
    except Exception:  # noqa: BLE001  nothing may reach sshd but valid lines
        return 1
    if got is None:
        return 0
    principals, lines = got
    out = principals if argv[1] == "principals" else lines
    sys.stdout.write("".join(line + "\n" for line in out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
