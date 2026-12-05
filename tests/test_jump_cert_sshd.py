"""The jump host's certificate path against a real sshd run with the production config (issue #361).

The two drop-ins are the real jump_sshd (bootstrap-platform.py, for B09's site file) and JUMP_CERT_SSHD
(configure-nodes.py). Only what an unprivileged sshd cannot do is swapped: the
command's path, the user it runs as and the keys file's path. One local account
stands in for both `ca` and `jump`.
"""

import getpass
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)

pytestmark = pytest.mark.skipif(
    not SSHD or not shutil.which("ssh") or not shutil.which("ssh-keygen") or os.geteuid() == 0,
    reason="needs sshd, ssh and ssh-keygen, and a non-root user",
)

OWNER, OTHER = "10.200.1.10:22", "10.200.2.10:22"
# The B09 site file, so the drop-in carries its jump_exempt_sources.
B09_SITE = json.loads((ROOT / "sites/b09/cluster.json").read_text())


# Directives newer than some supported sshd. Any other rejected directive is a
# typo in production config and must fail, not skip.
NEWER_DIRECTIVES = ("PerSourcePenaltyExemptList",)


REJECTED = re.compile(r"(?:Bad configuration option:|Unsupported option)\s+(\S+)\s*$")
TERMINATING = re.compile(r"terminating, \d+ bad configuration options?$")


def skip_if_older_sshd(stderr):
    # Skip only when every error line is a rejected directive named exactly in
    # NEWER_DIRECTIVES, plus sshd's final "terminating" line. Any other error
    # line (a typo, an invalid argument) is a real failure.
    lines = [x.strip() for x in stderr.splitlines() if x.strip()]
    rejected = [REJECTED.search(x) for x in lines if not TERMINATING.search(x)]
    if rejected and all(m and m.group(1) in NEWER_DIRECTIVES for m in rejected):
        pytest.skip("this sshd is older than the production one: " + stderr.strip()[:200])


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def keygen(path, *args):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path, *args], check=True)


@pytest.fixture(scope="module")
def jump(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("jump")
    tmp.chmod(0o700)
    for name in ("ca", "id", "key", "host", "leftover"):
        keygen(tmp / name)
    subprocess.run(
        ["ssh-keygen", "-q", "-s", tmp / "ca", "-I", "test", "-n", "alice,project:robotics", tmp / "id.pub"],
        check=True,
    )
    ca = " ".join((tmp / "ca.pub").read_text().split()[:2])
    # jump-access.py as sshd runs it, for the local account instead of `jump` and `ca`. Only the
    # network call is swapped: ask() answers a key from the keys file and a certificate with
    # alice's line, as the control plane would; the helper's own checks and cache run for real,
    # and sshd checks the certificate's signer and principals against that line.
    cert_line = (
        'cert-authority,principals="alice",restrict,port-forwarding,command="/usr/sbin/nologin",'
        f'permitopen="{OWNER}" {ca}\n'
    )
    keys = tmp / "jump-keys"
    pub = " ".join((tmp / "key.pub").read_text().split()[:2])
    keys.write_text(f'restrict,port-forwarding,command="/usr/sbin/nologin",permitopen="{OWNER}" {pub}\n')
    wrapper = tmp / "jump-access"
    wrapper.write_text(
        f"#!{sys.executable}\n"
        "import importlib.util, sys\n"
        "def load(name, path):\n"
        "    spec = importlib.util.spec_from_file_location(name, path)\n"
        "    m = importlib.util.module_from_spec(spec)\n"
        "    spec.loader.exec_module(m)\n"
        "    return m\n"
        f"m = load('jump_access', {str(ROOT / 'scripts/jump-access.py')!r})\n"
        f"m.CACHE = m.Path({str(tmp / 'access-cache')!r})\n"
        "def ask(user, key_type, blob):\n"
        "    if user == 'ca':\n"
        f"        return {cert_line!r}\n"
        f"    lines = [x for x in open({str(keys)!r}).read().splitlines() if x.split()[-2:] == [key_type, blob]]\n"
        "    return ''.join(x + '\\n' for x in lines)\n"
        "m.ask = ask\n"
        "user = 'ca' if sys.argv[2].endswith('-cert-v01@openssh.com') else 'jump'\n"
        "print(m.answer(user, sys.argv[2], sys.argv[3]), end='')\n"
    )
    # sshd runs the command only from a root-owned path: go through env.
    assert Path("/usr/bin/env").owner() == "root"
    command = f"/usr/bin/env {sys.executable} {wrapper}"

    jump_sshd = load("bootstrap-platform.py").jump_sshd(B09_SITE)
    cert_sshd = load("configure-nodes.py").JUMP_CERT_SSHD
    for text, old in (
        (cert_sshd, load("configure-nodes.py").JUMP_ACCESS),
        (cert_sshd, "AuthorizedKeysCommandUser nobody"),
        (cert_sshd, "Match User jump,ca"),
    ):
        assert old in text
    cert_sshd = (
        cert_sshd.replace(load("configure-nodes.py").JUMP_ACCESS, command)
        .replace("AuthorizedKeysCommandUser nobody", f"AuthorizedKeysCommandUser {getpass.getuser()}")
        .replace("Match User jump,ca", f"Match User {getpass.getuser()}")
    )
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # sshd keeps the first value it reads, as in /etc/ssh/sshd_config.d: the drop-ins come first,
    # through Include as in production, so a Match block ends with its file.
    # A site bootstrapped before #1396 names the pushed keys file in this drop-in. Here it still
    # holds a key, as after a push that was never cleaned up.
    left = " ".join((tmp / "leftover.pub").read_text().split()[:2])
    (tmp / "pushed-keys").write_text(
        f'restrict,port-forwarding,command="/usr/sbin/nologin",permitopen="{OWNER}" {left}\n'
    )
    (tmp / "jump.conf").write_text(jump_sshd + f"AuthorizedKeysFile {tmp / 'pushed-keys'}\n")
    (tmp / "certs.conf").write_text(cert_sshd)
    config = tmp / "sshd_config"
    config.write_text(
        f"Include {tmp / 'certs.conf'}\nInclude {tmp / 'jump.conf'}\n"
        f"Port {port}\nListenAddress 127.0.0.1\nHostKey {tmp / 'host'}\nPidFile {tmp / 'sshd.pid'}\n"
        "UsePAM no\nStrictModes no\n"
    )
    check = subprocess.run([SSHD, "-t", "-f", config], capture_output=True, text=True, check=False)
    skip_if_older_sshd(check.stderr)
    assert check.returncode == 0, check.stderr
    # The log goes to a file: a pipe nobody reads fills after about 50
    # connections and then blocks sshd (#656).
    with open(tmp / "sshd.log", "w") as log:
        server = subprocess.Popen([SSHD, "-D", "-e", "-f", config], stderr=log, text=True)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise AssertionError("sshd did not start")
            yield tmp, port
        finally:
            server.terminate()
            server.wait(timeout=10)


def forward(jump, identity, target):
    """ssh -W through the jump host: (refused by permitopen, authenticated)."""
    tmp, port = jump
    args = [
        "ssh",
        "-F",
        "/dev/null",
        "-p",
        str(port),
        "-i",
        tmp / identity,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=2",
        "-W",
        target,
        f"{getpass.getuser()}@127.0.0.1",
    ]
    try:
        err = subprocess.run(
            args, capture_output=True, text=True, timeout=5, check=False, stdin=subprocess.DEVNULL
        ).stderr
    except subprocess.TimeoutExpired as e:
        # The jump host let it through and is still dialing a machine that is not here.
        err = (e.stderr or b"").decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
    return "administratively prohibited" in err, "Permission denied" not in err


def test_a_certificate_reaches_the_owners_machine_and_no_other_tenants(jump):
    # sshd offers id-cert.pub with the key id; alice's principal opens only her machine.
    assert forward(jump, "id", OWNER) == (False, True)
    assert forward(jump, "id", OTHER) == (True, True)


def test_a_key_still_works_on_the_jump_user(jump):
    assert forward(jump, "key", OWNER) == (False, True)
    assert forward(jump, "key", OTHER) == (True, True)


def test_a_key_the_jump_host_does_not_know_is_refused(jump):
    tmp, _ = jump
    keygen(tmp / "stranger")
    assert forward(jump, "stranger", OWNER)[1] is False


def test_a_certificate_from_another_ca_is_refused(jump):
    tmp, _ = jump
    keygen(tmp / "other-ca")
    keygen(tmp / "forged")
    subprocess.run(
        ["ssh-keygen", "-q", "-s", tmp / "other-ca", "-I", "test", "-n", "alice", tmp / "forged.pub"],
        check=True,
    )
    assert forward(jump, "forged", OWNER)[1] is False


def test_a_key_left_in_the_pushed_keys_file_is_refused(jump):
    """#1396: `AuthorizedKeysFile none` for the two users, so a line an earlier push left in a
    site's keys file admits nobody."""
    tmp, _ = jump
    assert (tmp / "leftover.pub").read_text().split()[1] in (tmp / "pushed-keys").read_text()
    assert forward(jump, "leftover", OWNER)[1] is False


LEGACY_KEYS_FILE = "AuthorizedKeysFile .ssh/authorized_keys /etc/carrel-jump/%u\n"


@pytest.mark.parametrize("legacy", [False, True])
def test_the_match_block_does_not_leak_into_later_files(tmp_path, legacy):
    # legacy: a site bootstrapped before #1396 still has the pushed keys file in carrel-jump.conf.
    # Production reads the drop-ins first, through one glob as Debian does; a setting
    # read after them must stay global, so it uses a value that is not the default.
    cert_sshd = load("configure-nodes.py").JUMP_CERT_SSHD
    assert "Match User jump,ca" in cert_sshd
    keygen(tmp_path / "host")
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "carrel-jump-certs.conf").write_text(cert_sshd)
    jump_sshd = load("bootstrap-platform.py").jump_sshd(B09_SITE)
    assert "AuthorizedKeysFile" not in jump_sshd
    (dropins / "carrel-jump.conf").write_text(jump_sshd + (LEGACY_KEYS_FILE if legacy else ""))
    config = tmp_path / "sshd_config"
    config.write_text(f"Include {dropins}/*.conf\nHostKey {tmp_path / 'host'}\nClientAliveInterval 37\n")

    def effective(user):
        run = subprocess.run(
            [SSHD, "-T", "-f", config, "-C", f"user={user},host=h,addr=10.200.0.3"],
            capture_output=True,
            text=True,
            check=False,
        )
        skip_if_older_sshd(run.stderr)
        assert run.returncode == 0, run.stderr
        return dict(line.split(" ", 1) for line in run.stdout.splitlines())

    ca, jump_user, root = effective("ca"), effective("jump"), effective("root")
    command = load("configure-nodes.py").JUMP_ACCESS
    for user in (ca, jump_user):
        assert user["authorizedkeyscommand"] == f"{command} %u %t %k"
        assert user["authorizedkeyscommanduser"] == "nobody"
    assert root["authorizedkeyscommand"] == "none"
    # No keys file for the two users, whatever the site's older drop-in says; root keeps its own.
    assert ca["authorizedkeysfile"] == jump_user["authorizedkeysfile"] == "none"
    assert root["authorizedkeysfile"] == (
        ".ssh/authorized_keys /etc/carrel-jump/%u" if legacy else ".ssh/authorized_keys .ssh/authorized_keys2"
    )
    for user in (ca, jump_user, root):
        assert user["allowtcpforwarding"] == "local"
        assert user["clientaliveinterval"] == "37"
    assert root["authorizedkeyscommanduser"] == "none"
    assert root["permitrootlogin"] == "forced-commands-only"


OLD = "/etc/ssh/x.conf: line 3: Bad configuration option: PerSourcePenaltyExemptList\n"
OLD_END = "/etc/ssh/x.conf: terminating, 1 bad configuration options\n"


def test_the_older_sshd_skip_needs_the_exact_directive_and_no_other_error():
    with pytest.raises(pytest.skip.Exception):
        skip_if_older_sshd(OLD + OLD_END)
    # A longer name, another error line, or another rejected directive is a failure.
    for stderr in (
        OLD.replace("ExemptList", "ExemptLists") + OLD_END,
        OLD + "/etc/ssh/x.conf: line 4: Bad yes/no argument: maybe\n" + OLD_END,
        OLD + "/etc/ssh/x.conf: line 5: Bad configuration option: Typo\n" + OLD_END,
    ):
        skip_if_older_sshd(stderr)
