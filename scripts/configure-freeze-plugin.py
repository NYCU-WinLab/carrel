"""Provision the PVE API token that the freeze plugin uses on this node (#720).

Run as root on every node that runs the plugin. The token holds what the
plugin checks for in its Probe (plugins/freeze/pve.go), and nothing else:

- on /vms: VM.Audit, VM.Backup, VM.Allocate and VM.Config.Options, to back a
  machine up, note the backup, remove the machine and restore it;
- on the backup storage: Datastore.Audit, Datastore.AllocateSpace and
  Datastore.Allocate, to write, read and remove backups;
- on the guest storage, when it differs: Datastore.AllocateSpace, to restore;
- on /nodes/<this node>: Sys.Audit, to read its tasks;
- on /sdn/zones/tenants and /sdn/zones/private: SDN.Use, which PVE checks on
  each NIC a token restores.

Its secret lives in /etc/pve/priv, which the cluster shares and only root can
read, so every node uses the same token; each node adds its own /nodes ACL
and its guest storage's. Run it on one node at a time. A rerun removes any
other ACL of the token, but keeps the freeze roles' ACLs on other nodes and
storages; --remove takes the token and all of them away, on every node.
The script writes this node's environment file for the plugin, root's and
mode 0600, with the site's name from /etc/carrel/site.json, which every
backup note carries, and copies the cluster CA where the plugin's dynamic
user can read it. The token is never printed.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

SECRET = Path("/etc/pve/priv/carrel-freeze.json")
LOCAL = Path("/etc/pve/local")
CLUSTER_CA = Path("/etc/pve/pve-root-ca.pem")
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
SDN_ZONES = ("tenants", "private")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
# A PVE storage id, as plugins/freeze and node-agent.py read one.
STORAGE = re.compile(r"[a-z][a-z0-9_.-]{0,62}")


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


def storage(value, what, known):
    if not STORAGE.fullmatch(value):
        raise SystemExit(f"Unexpected {what} storage name: {value!r}")
    # A typo would grant the token a storage nobody uses and leave it without the real one.
    if value not in known:
        raise SystemExit(f"The cluster has no storage {value!r} ({what})")
    return value


def acls(node, backup, guest):
    out = {
        "/vms": "CarrelFreezeVM",
        f"/storage/{backup}": "CarrelFreezeBackup",
        f"/nodes/{node}": "CarrelFreezeNode",
    }
    if guest != backup:
        out[f"/storage/{guest}"] = "CarrelFreezeGuest"
    for zone in SDN_ZONES:
        out[f"/sdn/zones/{zone}"] = "CarrelFreezeSDN"
    return out


def kept(acl, want):
    """Whether a rerun keeps an ACL of the token: this run's, or a freeze role's
    on another node or storage, which that node's run added."""
    path, role = acl.get("path", ""), acl.get("roleid")
    if want.get(path) == role:
        return True
    parts = path.split("/")
    if len(parts) != 3 or parts[0] or not NAME.fullmatch(parts[2]):
        return False
    return (parts[1], role) in (("nodes", "CarrelFreezeNode"), ("storage", "CarrelFreezeGuest"),
                                ("storage", "CarrelFreezeBackup"))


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
    for path in (SECRET, ENV, CA):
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
        "--remove", action="store_true", help="remove the token, its roles and this node's files"
    )
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run on a PVE node as root")
    if args.remove:
        remove()
        print(json.dumps({"freeze_token": "removed"}))
        return
    if not args.backup_storage or not args.guest_storage:
        raise SystemExit("--backup-storage and --guest-storage are required")
    known = pvesh_storages()
    backup, guest = storage(args.backup_storage, "backup", known), storage(args.guest_storage, "guest", known)
    node, site = node_name(), site_name()
    token = next((t for t in listed("user", "token", "list", "root@pam") if t["tokenid"] == TOKEN), None)
    token_exists = token is not None
    if SECRET.exists() and token_exists:
        state = "preserved"
        # Without privilege separation a token holds all of root@pam's
        # privileges, whatever its ACLs say.
        if str(token.get("privsep")) != "1" or str(token.get("expire", 0)) != "0":
            pveum("user", "token", "modify", "root@pam", TOKEN, "--privsep", "1", "--expire", "0")
            state = "preserved, separated"
    else:
        # A token without its file has a secret nobody can read again: replace it.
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
    have = {r["roleid"] for r in listed("role", "list")}
    for role, privs in ROLES.items():
        pveum("role", "modify" if role in have else "add", role, "--privs", privs)
    want = acls(node, backup, guest)
    for a in listed("acl", "list"):
        if a.get("ugid") == TOKEN_ID and not kept(a, want):
            pveum("acl", "delete", a["path"], "--tokens", TOKEN_ID, "--roles", a["roleid"])
    for path, role in want.items():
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
                ("CARREL_GUEST_STORAGE", guest),
                ("CARREL_SITE", site),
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
