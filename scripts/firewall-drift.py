#!/usr/bin/env python3
"""Fail when the firewall files on this exit node differ from what this release renders.

deploy-go.py stages and runs this after the upgrade. It changes nothing: it renders the
nft files that install-network.py and bootstrap-platform.py write, from the site file,
and compares them with the files on disk. A difference means the release brings a
firewall change that has not been applied (a new public port, an MSS clamp, the infra
forward chain, CT 102's firewall). The message names the command that applies it.
"""

import importlib.util
import json
import socket
import sys
from pathlib import Path

SITE = Path("/etc/carrel/site.json")
HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def differences(site, node, network, bootstrap, root=Path("/")):
    """Pairs (path, fix) for each rendered file that differs from the one on disk.

    `root` is the filesystem the files are read from; only tests change it."""
    found = []

    def compare(path, wanted, fix):
        target = root / str(path).lstrip("/")
        have = target.read_text() if target.is_file() else None
        if have != wanted:
            found.append((str(path), fix))

    layout = network.site_layout(node, site)
    compare("/etc/carrel/tenant-host.nft", network.rendered_tenant_host(layout), "install-network.py")
    if layout.get("public"):
        compare("/etc/carrel/public.nft", network.public_nft(layout["public"]["interface"], layout["public"]["address"]),
                "install-network.py")
    # bootstrap-platform.py builds the infra firewall on the first exit node only.
    if site.get("exit_nodes") and node == site["exit_nodes"][0]:
        compare("/etc/carrel/infra.nft", bootstrap.infra_nft(site, node), "bootstrap-platform.py --firewall")
        if site.get("ssh_jump"):
            compare("/etc/pve/firewall/102.fw", bootstrap.JUMP_FIREWALL, "bootstrap-platform.py --firewall")
    return found


def main():
    site = json.loads(SITE.read_text())
    node = socket.gethostname().split(".")[0]
    found = differences(site, node, load("install-network.py"), load("bootstrap-platform.py"))
    for path, fix in found:
        print(f"{path} differs from what this release renders: run {fix} on {node}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
