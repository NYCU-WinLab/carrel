#!/usr/bin/env python3
"""Build key-free templates from vendor images. Never changes an existing template."""

import argparse
import fcntl
import hashlib
import json
import re
import subprocess
import urllib.request
from pathlib import Path


def run(*args):
    return subprocess.run([str(a) for a in args], check=True, text=True, capture_output=True).stdout.strip()


def node_storage():
    # Guest storage id from node.json (PLAN 8.2).
    storage = json.loads(Path("/etc/carrel/node.json").read_text()).get("storage")
    if not isinstance(storage, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", storage):
        raise SystemExit("Invalid storage id in node.json")
    return storage


# Same pins as CT_TEMPLATES in node-agent.py (tests/test_storage.py checks).
CT_TEMPLATES = {
    "debian-13": ("debian-13-standard_13.6-1_amd64.tar.zst", "4c0c27ca6ceab5ef0b84db57825a00f26157ef1854bafe97297813e1cbe8ecb8cc9c453cab6b3b0efe1ba193a50c47ece1e41d950e411b8730b835b71e9e754b"),
    "ubuntu-24.04": ("ubuntu-24.04-standard_24.04-2_amd64.tar.zst", "45c2978e6b97fe292ada95fe06834276015e5739a594db4de2fdfd830fa0c37942e8ae118fc1e32ffd9154b3f9378b592738b668ea3957db41f2907b86f219de"),
}

def ct_template_file(name, digest, site):
    """Make sure a pinned CT template is on the site's template storage (issue #92).

    pveam checks the signed index; the pin also holds when a file is already
    there, since on shared storage every node uses that one copy.
    """
    storage = site.get("content_storage", {}).get("vztmpl", "local")
    path = Path(run("pvesm", "path", f"{storage}:vztmpl/{name}"))
    if not path.exists():
        run("pveam", "download", storage, name)
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha512").hexdigest() != digest:
            raise SystemExit(f"CT template checksum mismatch: {path}")
    return f"{storage}:vztmpl/{name}"


PVE = Path("/etc/pve")


TEMPLATE_IDS = range(9010, 10000)
# One builder at a time, install.sh's run or a direct one: a retry must not
# remove a VM another run is finishing (#1277 review).
LOCK = Path("/run/carrel/build-templates.lock")


def current(text):
    """The VM's current settings: a conf's lines before its first snapshot section."""
    out = {}
    for line in text.splitlines():
        if line.startswith("["):
            break
        key, sep, value = line.partition(": ")
        if sep:
            out[key] = value
    return out


def state(text, name, storage):
    """finished: a template of the image whose disk is a base volume on storage;
    unfinished: a VM this script began for the image and did not finish;
    else None. Only the current settings count, not a snapshot's."""
    cfg = current(text)
    if cfg.get("name") != f"carrel-template-{name}" or cfg.get("tags") != "carrel-template":
        return None
    if cfg.get("template") == "1" and cfg.get("scsi0", "").startswith(f"{storage}:base-"):
        return "finished"
    if cfg.get("template") == "1" and ":base-" in cfg.get("scsi0", ""):
        return None  # a finished template on another storage stays as it is
    if cfg.get("template") == "1":
        # qm template writes this before the disk becomes a base volume, and
        # a PVE worker may still finish it: never removed here (#1303 review).
        return "converting"
    return "unfinished"


def template_vmid(name, storage):
    """The VMID for a prepared template when --vmid-base is not given (#1253).

    The template this node already has for the image on storage, so a rerun
    repairs; else an import of it that stopped part way, which build()
    replaces (#1277); else the first VMID from 9010 that no node uses.
    """
    # VMs and containers share one VMID space.
    used = {int(conf.stem) for kind in ("qemu-server", "lxc") for conf in (PVE / "nodes").glob(f"*/{kind}/*.conf")}
    mine = {}
    for conf in (PVE / "qemu-server").glob("*.conf"):
        if conf.stem.isdigit() and int(conf.stem) in TEMPLATE_IDS:
            mine[int(conf.stem)] = state(conf.read_text(), name, storage)
    for want in ("finished", "unfinished"):
        for vmid in sorted(mine):
            if mine[vmid] == want:
                return vmid
    return next(vmid for vmid in TEMPLATE_IDS if vmid not in used)


def build(vmid, name, path, storage):
    # VMIDs are unique across the cluster, and a linked clone works only on the
    # node that holds its template: look at every node, build only on this one.
    confs = [c for c in (PVE / "nodes").glob(f"*/qemu-server/{vmid}.conf")]
    local = PVE / "qemu-server" / f"{vmid}.conf"
    if confs and not local.exists():
        raise RuntimeError("Refusing a template VMID used on another node")
    if local.exists():
        found = state(local.read_text(), name, storage) if vmid in TEMPLATE_IDS else None
        if found == "finished":
            return
        if found == "converting":
            raise RuntimeError(
                f"Template {vmid} has template: 1 but no base disk yet; wait for its qm template task, "
                f"or remove it with qm destroy {vmid} once no task runs, and run this again"
            )
        if found != "unfinished":
            raise RuntimeError("Refusing occupied template VMID")
        run("qm", "destroy", vmid, "--purge", "1", "--destroy-unreferenced-disks", "1")
    info = json.loads(run("qemu-img", "info", "--output=json", path))
    if info.get("backing-filename") or info.get("data-file"):
        raise RuntimeError("External image data refused")
    run(
        "qm",
        "create",
        vmid,
        "--name",
        "carrel-template-" + name,
        "--memory",
        "2048",
        "--cores",
        "2",
        "--cpu",
        "x86-64-v3",
        "--scsihw",
        "virtio-scsi-single",
        "--serial0",
        "socket",
        "--vga",
        "serial0",
        "--agent",
        "enabled=1",
        "--tags",
        "carrel-template",
    )
    run("qm", "set", vmid, "--scsi0", f"{storage}:0,import-from={path},discard=on,ssd=1,iothread=1")
    run("qm", "resize", vmid, "scsi0", "10G")
    run("qm", "set", vmid, "--ide2", f"{storage}:cloudinit", "--boot", "order=scsi0")
    run("qm", "template", vmid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-dir", type=Path)
    parser.add_argument("--vmid-base", type=int,
                        help="First template VMID, such as this node's block of 20 from PLAN 6.1; "
                        "without it, each image reuses its template or takes the first free VMID from 9010")
    parser.add_argument("--storage", help="Guest storage id; defaults to node.json")
    parser.add_argument("--image", action="append", choices=["debian-13-minimal", "debian-13", "ubuntu-24.04"],
                        help="Prepared image to import; repeat for several. Defaults to both development images.")
    args = parser.parse_args()
    storage = args.storage or node_storage()
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", storage):
        parser.error("invalid storage id")
    if args.prepared_dir:
        images = args.image or ["debian-13", "ubuntu-24.04"]
        if len(set(images)) != len(images) or (
            args.vmid_base is not None and not 9010 <= args.vmid_base <= 10000 - len(images)
        ):
            parser.error("use unique images and fresh template IDs from 9010 through 9999")
        candidates = {}
        LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = LOCK.open("w")
        fcntl.flock(lock, fcntl.LOCK_EX)
        for offset, image in enumerate(images):
            manifest = json.loads((args.prepared_dir / (image + ".json")).read_text())
            path = args.prepared_dir / (image + ".qcow2")
            if manifest["image"] != image or manifest.get("prepared") is not True:
                raise RuntimeError("expected a prepared image manifest")
            if image == "debian-13-minimal" and manifest.get("environment") != "minimal":
                raise RuntimeError("expected a minimal environment manifest")
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != manifest["sha256"]:
                    raise RuntimeError("prepared image digest mismatch")
            name = image + "-" + manifest["sha256"][:12]
            vmid = template_vmid(name, storage) if args.vmid_base is None else args.vmid_base + offset
            build(vmid, name, path, storage)
            candidates[image] = {"vmid": vmid, "prepared": True, **manifest}
        # Activation is separate so administrators can retain the previous generation.
        (args.prepared_dir / "templates.json").write_text(json.dumps(candidates, indent=2) + "\n")
        print(json.dumps(candidates))
        return
    cache = Path("/var/lib/carrel/bootstrap")
    cache.mkdir(parents=True, exist_ok=True)
    debian = cache / "debian-13-genericcloud-amd64-20260914-2601.qcow2"
    if not debian.exists():
        urllib.request.urlretrieve(
            "https://cloud.debian.org/images/cloud/trixie/20260914-2601/" + debian.name, debian
        )
    with debian.open("rb") as f:
        assert (
            hashlib.file_digest(f, "sha512").hexdigest()
            == "95e110dfcdbd0ed8a82a75ed9579802f9950cabf51a810dcc6388e81bc778188713878b9f28d583a0ea602fbf48b35996ae9ad37f584166d8fbd6489df248f53"
        )
    build(9000, "debian-13", debian, storage)
    base = "https://cloud-images.ubuntu.com/releases/noble/release/"
    ubuntu = cache / "ubuntu-24.04-server-cloudimg-amd64.img"
    sums = urllib.request.urlopen(base + "SHA256SUMS", timeout=20).read().decode()
    expected = next(
        line.split()[0] for line in sums.splitlines() if line.split()[-1].lstrip("*") == ubuntu.name
    )
    if not ubuntu.exists():
        urllib.request.urlretrieve(base + ubuntu.name, ubuntu)
    with ubuntu.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == expected
    build(9001, "ubuntu-24.04", ubuntu, storage)
    site = json.loads(Path("/etc/carrel/site.json").read_text())
    for name, digest in CT_TEMPLATES.values():
        ct_template_file(name, digest, site)
    print(json.dumps({"vm_templates": [9000, 9001], "ubuntu_sha256": expected}))


if __name__ == "__main__":
    main()
