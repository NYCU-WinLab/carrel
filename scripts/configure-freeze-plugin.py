"""Provision the PVE API token that the freeze plugin uses on this node (#720).

Run as root on every node that runs the plugin. The token holds what the
plugin checks for in its Probe (plugins/freeze/pve.go), and nothing else:

- on /vms: VM.Audit, VM.Backup, VM.Allocate and VM.Config.Options, to back a
  machine up, note the backup, remove the machine and restore it;
- on the backup storage: Datastore.Audit, Datastore.AllocateSpace and
  Datastore.Allocate, to write, read and remove backups, and to read the
  storage's configuration;
- on the guest storage, when it differs: Datastore.AllocateSpace, to restore;
- on /nodes/<this node>: Sys.Audit, to read its tasks;
- on /sdn/zones/tenants and /sdn/zones/private: SDN.Use, which PVE checks on
  each NIC a token restores.

Its secret lives in /etc/pve/priv, which the cluster shares and only root can
read, so every node uses the same token; each node adds its own /nodes ACL
and its guest storage's, noted beside the secret. Two runs never overlap: each takes
a cluster lock, a directory made in /etc/pve that pmxcfs makes atomically on every
node, and waits for it up to 90 seconds. A run stops after 60 seconds with the lock,
and a lock left by a run that died is removed after two minutes when the next run
asks for it, as PVE's own cfs_lock does.
A rerun keeps exactly the ACLs some node's run noted, and an administrator's
NoAccess, and removes every other ACL of the token; --remove takes the token
and all of them away, on every node. A token that expires is replaced.
The script writes this node's environment file for the plugin, root's and
mode 0600, with the site's name from /etc/carrel/site.json, which every
backup note carries, and copies the cluster CA where the plugin's dynamic
user can read it. The token is never printed.
"""

import argparse
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

SECRET = Path("/etc/pve/priv/carrel-freeze.json")
# Which storages each node uses, shared like the secret: a rerun keeps
# exactly the ACLs some node needs.
NODES = Path("/etc/pve/priv/carrel-freeze-nodes.json")
LOCAL = Path("/etc/pve/local")
CLUSTER_CA = Path("/etc/pve/pve-root-ca.pem")
# A directory in the cluster file system is a lock every node sees: mkdir
# either makes it or fails. pmxcfs removes one older than two minutes only
# when a contender asks, with utime(lock, (0, 0)).
LOCK = Path("/etc/pve/priv/lock/carrel-freeze")
LOCK_WAIT = 90
# A run holding the lock stops well before pmxcfs lets another take it, as
# PVE's cfs_lock does with 60 seconds.
LOCK_HOLD = 60
SITE = Path("/etc/carrel/site.json")
PLUGIN_ENV = Path("/etc/carrel/plugins")
ENV = PLUGIN_ENV / "freeze.env"
CA = PLUGIN_ENV / "freeze-ca.pem"
TOKEN = "carrel-freeze"
TOKEN_ID = "root@pam!" + TOKEN
# One role per path: each path needs a different set of privileges.
ROLES = {
    "CarrelFreezeVM": "VM.Audit VM.Backup VM.Allocate VM.Config.Options",
    "CarrelFreezeBackup": "Datastore.Audit Datastore.AllocateSpace Datastore.Allocate",
    "CarrelFreezeGuest": "Datastore.AllocateSpace",
    "CarrelFreezeNode": "Sys.Audit",
    "CarrelFreezeSDN": "SDN.Use",
}
# A thaw restores into this pool. PVE checks VM.Allocate on /vms/<vmid> or on
# /pool/<pool> for a restore that names one, never Pool.Allocate, so the token
# gets no grant on the pool here; the plugin sends the pool only when its env
# names it, which this script writes after it makes sure the pool exists.
POOL = "carrel-tenants"
SDN_ZONES = ("tenants", "private")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
# A PVE storage id, as plugins/freeze and node-agent.py read one.
STORAGE = re.compile(r"[a-z][a-z0-9_.-]{0,62}")


@contextlib.contextmanager
def cluster_lock():
    LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    deadline = time.monotonic() + LOCK_WAIT
    while True:
        try:
            LOCK.mkdir(mode=0o700)
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise SystemExit(f"Another run holds {LOCK}; wait for it, then run this again")
            # Ask pmxcfs to drop the lock if it expired: a run that died leaves it.
            with contextlib.suppress(OSError):
                os.utime(LOCK, (0, 0))
            time.sleep(1)

    def expired(signum, frame):
        raise SystemExit(
            f"This run held {LOCK} for {LOCK_HOLD} seconds and stopped; check the token's ACLs and run it again"
        )

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(LOCK_HOLD)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
        try:
            LOCK.rmdir()
        except OSError as e:
            print(f"Could not release {LOCK} ({e}); the next run takes it after two minutes", file=sys.stderr)


def pveum(*args, optional=False):
    result = subprocess.run(["pveum", *args], text=True, capture_output=True, check=not optional)
    return result.stdout


def listed(*args):
    return json.loads(pveum(*args, "--output-format", "json"))


def node_name():
    # /etc/pve/local links to nodes/<name>: the PVE node name, which can
    # differ from the host name.
    name = os.readlink(LOCAL).rstrip("/").rsplit("/", 1)[-1]
    if not NAME.fullmatch(name):
        raise SystemExit("Unexpected PVE node name in /etc/pve/local")
    return name


def site_name():
    # Every backup note names the site, so another site freezing into the
    # same datastore is never swept: the site file's own name.
    try:
        name = json.loads(SITE.read_text()).get("site")
    except (OSError, ValueError, AttributeError):
        name = None
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", name):
        raise SystemExit(f'{SITE} names no site; set "site" there first')
    return name


def pvesh_storages():
    out = subprocess.run(["pvesh", "get", "/storage", "--output-format", "json"], text=True, capture_output=True,
                         check=True).stdout
    return {s["storage"] for s in json.loads(out)}


def ensure_pool():
    """Create the tenant pool when pvesh does not list it, so a restore naming it succeeds."""
    out = subprocess.run(["pvesh", "get", "/pools", "--output-format", "json"], text=True, capture_output=True,
                         check=True).stdout
    if not any(p.get("poolid") == POOL for p in json.loads(out or "[]")):
        subprocess.run(["pvesh", "create", "/pools", "--poolid", POOL], check=True)


def storage(value, what, known):
    if not STORAGE.fullmatch(value):
        raise SystemExit(f"Unexpected {what} storage name: {value!r}")
    # A typo would grant the token a storage nobody uses and leave it without the real one.
    if value not in known:
        raise SystemExit(f"The cluster has no storage {value!r} ({what})")
    return value


def acls(node, backup, guest, former=()):
    out = {
        "/vms": "CarrelFreezeVM",
        f"/storage/{backup}": "CarrelFreezeBackup",
        f"/nodes/{node}": "CarrelFreezeNode",
    }
    if guest != backup:
        out[f"/storage/{guest}"] = "CarrelFreezeGuest"
    # A storage the site froze to before: its machines still thaw from it.
    # CarrelFreezeBackup holds every privilege of CarrelFreezeGuest, so it
    # replaces that role where the guest storage once held the backups.
    for f in former:
        if f != backup:
            out[f"/storage/{f}"] = "CarrelFreezeBackup"
    for zone in SDN_ZONES:
        out[f"/sdn/zones/{zone}"] = "CarrelFreezeSDN"
    return out


def formers(entry):
    """A node entry's former backup storages; anything but a list of storage ids counts as none."""
    former = entry.get("former")
    if not isinstance(former, list):
        return []
    return [f for f in former if isinstance(f, str) and STORAGE.fullmatch(f)]


def nodes_file():
    if not NODES.exists():
        return {}
    # A file that does not parse would drop every other node's ACLs: stop instead.
    try:
        nodes = json.loads(NODES.read_text())
    except (OSError, ValueError):
        nodes = None
    if not isinstance(nodes, dict):
        raise SystemExit(f"{NODES} does not parse; fix or remove it, then run this on every node")
    return nodes


def needed(nodes):
    """Every ACL some node's run asked for, as (path, role) pairs."""
    out = set()
    for name, n in nodes.items():
        if NAME.fullmatch(name) and isinstance(n, dict):
            backup, guest = n.get("backup"), n.get("guest")
            former = formers(n)
            if isinstance(backup, str) and isinstance(guest, str) and STORAGE.fullmatch(backup) and STORAGE.fullmatch(guest):
                out |= set(acls(name, backup, guest, former).items())
    return out


def write(path, text, mode):
    # A new file of this mode before a byte is written: a .tmp left behind, or
    # a link put in its place, is never written through.
    pending = path.with_name(path.name + ".tmp")
    pending.unlink(missing_ok=True)
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(pending, path)
    except BaseException:
        pending.unlink(missing_ok=True)
        raise


def remove():
    for a in listed("acl", "list"):
        if a.get("ugid") == TOKEN_ID:
            pveum("acl", "delete", a["path"], "--tokens", TOKEN_ID, "--roles", a["roleid"], optional=True)
    pveum("user", "token", "remove", "root@pam", TOKEN, optional=True)
    for role in ROLES:
        pveum("role", "delete", role, optional=True)
    for path in (SECRET, NODES, ENV, CA):
        path.unlink(missing_ok=True)
        path.with_name(path.name + ".tmp").unlink(missing_ok=True)
    if (
        any(t["tokenid"] == TOKEN for t in listed("user", "token", "list", "root@pam"))
        or any(r["roleid"] in ROLES for r in listed("role", "list"))
        or any(a.get("ugid") == TOKEN_ID for a in listed("acl", "list"))
    ):
        raise SystemExit("Freeze token cleanup incomplete; run --remove again")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--backup-storage", help="the PVE storage that keeps the backups, such as a PBS store"
    )
    parser.add_argument("--guest-storage", help="the PVE storage a thawed machine's disks go to")
    parser.add_argument(
        "--forget-backup-storage",
        action="append",
        help="a former backup storage of this node that no frozen machine is on any more; "
        "may repeat. Each node keeps its own list: run it on every node",
    )
    parser.add_argument(
        "--remove", action="store_true", help="remove the token, its roles and ACLs on every node, and this node's files"
    )
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run on a PVE node as root")
    if not args.remove and (not args.backup_storage or not args.guest_storage):
        raise SystemExit("--backup-storage and --guest-storage are required")
    with cluster_lock():
        if args.remove:
            remove()
            print(json.dumps({"freeze_token": "removed"}))
        else:
            provision(args)


def provision(args):
    known = pvesh_storages()
    backup, guest = storage(args.backup_storage, "backup", known), storage(args.guest_storage, "guest", known)
    node, site = node_name(), site_name()
    token = next((t for t in listed("user", "token", "list", "root@pam") if t["tokenid"] == TOKEN), None)
    token_exists = token is not None
    if SECRET.exists() and token_exists:
        state = "preserved"
        # Without privilege separation a token holds all of root@pam's
        # privileges, whatever its ACLs say.
        if str(token.get("privsep")) != "1":
            pveum("user", "token", "modify", "root@pam", TOKEN, "--privsep", "1")
            state = "preserved, separated"
    if not (SECRET.exists() and token_exists) or str(token.get("expire") or 0) != "0":
        # A token without its file has a secret nobody can read again, and an
        # expiring one's secret must not live on: replace it.
        if token_exists:
            pveum("user", "token", "remove", "root@pam", TOKEN)
        token = json.loads(
            pveum(
                "user",
                "token",
                "add",
                "root@pam",
                TOKEN,
                "--privsep",
                "1",
                "--expire",
                "0",
                "--output-format",
                "json",
            )
        )
        write(
            SECRET,
            json.dumps({"token_id": TOKEN_ID, "authorization": f"PVEAPIToken={TOKEN_ID}={token['value']}"}),
            0o600,
        )
        state = "created"
    ensure_pool()
    have = {r["roleid"] for r in listed("role", "list")}
    for role, privs in ROLES.items():
        pveum("role", "modify" if role in have else "add", role, "--privs", privs)
    nodes = nodes_file()
    # The backup storage this node used before stays readable: machines
    # frozen there thaw from there. --forget-backup-storage drops one once
    # no frozen machine is on it.
    # A node with no entry yet (new, or renamed) takes what the other nodes used.
    entries = [nodes[node]] if isinstance(nodes.get(node), dict) else [n for n in nodes.values() if isinstance(n, dict)]
    former = []
    for before in entries:
        former += formers(before)
        if isinstance(before.get("backup"), str) and STORAGE.fullmatch(before["backup"]) and before["backup"] != backup:
            former.append(before["backup"])
    forget = set(args.forget_backup_storage or [])
    # A typo, or the current storage, must not pass silently (#1263).
    if unknown := sorted(forget - (set(former) - {backup})):
        raise SystemExit(f"Not a former backup storage of this node: {', '.join(unknown)}")
    former = sorted({f for f in former if f != backup and f not in forget})
    want = acls(node, backup, guest, former)
    nodes[node] = {"backup": backup, "guest": guest, **({"former": former} if former else {})}
    write(NODES, json.dumps(nodes, sort_keys=True), 0o600)
    keep = needed(nodes)
    for a in listed("acl", "list"):
        # An administrator's NoAccess on a guest or path stays: it denies what /vms grants.
        if a.get("ugid") == TOKEN_ID and a.get("roleid") != "NoAccess" and (a.get("path"), a.get("roleid")) not in keep:
            pveum("acl", "delete", a["path"], "--tokens", TOKEN_ID, "--roles", a["roleid"])
    for path, role in sorted(keep):
        pveum("acl", "modify", path, "--tokens", TOKEN_ID, "--roles", role)
    authorization = json.loads(SECRET.read_text())["authorization"]
    PLUGIN_ENV.mkdir(mode=0o755, parents=True, exist_ok=True)
    # The plugin's dynamic user reads the CA in it, whatever root's umask.
    os.chmod(PLUGIN_ENV, 0o755)
    write(
        ENV,
        "".join(
            f'{k}="{v}"\n'
            for k, v in (
                ("CARREL_PVE_URL", "https://localhost:8006"),
                ("CARREL_PVE_NODE", node),
                ("CARREL_PVE_CA", str(CA)),
                ("CARREL_PVE_TOKEN", authorization),
                ("CARREL_BACKUP_STORAGE", backup),
                ("CARREL_FORMER_BACKUP_STORAGES", ",".join(former)),
                ("CARREL_GUEST_STORAGE", guest),
                ("CARREL_SITE", site),
                ("CARREL_TENANT_POOL", POOL),
            )
        ),
        0o600,
    )
    pending = CA.with_name(CA.name + ".tmp")
    shutil.copyfile(CLUSTER_CA, pending)
    os.chmod(pending, 0o644)
    os.replace(pending, CA)
    print(json.dumps({"freeze_token": state, "node": node, "env": str(ENV), "ca": str(CA), "roles": want}))


if __name__ == "__main__":
    main()
