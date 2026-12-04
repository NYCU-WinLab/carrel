#!/usr/bin/env python3
"""Bootstrap owned infrastructure only. Run locally on a PVE 9 node as root.

Run on the first exit node of the site file, which holds CT 100 and CT 101.
Never touches tenant disks.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

# The gateway's Caddy: Debian's package gives the unit and the user; the
# official release (older ones reject stream_close_delay) is the binary.
CADDY_VERSION = "2.11.4"
CADDY_SHA512 = "8220d1f013b6f27510247b2360c9e0ca9f018feebd82515f07635318b34ff9777ccc8fd0b6e6f2486ce3a33fe389fbb7db12d05baa474f4587509fb4f5ebf1c9"
CADDY_UNIT = """[Service]
ExecStart=
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
Restart=on-failure
RestartSec=3
"""


def run(*args, capture=False):
    p = subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE if capture else None)
    return p.stdout.strip() if capture else None


def write(path, data, mode=0o644):
    p = Path(path)
    if p.exists() and p.read_text() == data:
        return False
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data)
    p.chmod(mode)
    return True


# Same pin as CT_TEMPLATES["debian-13"] in node-agent.py (tests/test_storage.py checks).
DEBIAN_CT = ("debian-13-standard_13.6-1_amd64.tar.zst", "4c0c27ca6ceab5ef0b84db57825a00f26157ef1854bafe97297813e1cbe8ecb8cc9c453cab6b3b0efe1ba193a50c47ece1e41d950e411b8730b835b71e9e754b")

def ct_template_file(name, digest, site):
    """Make sure a pinned CT template is on the site's template storage (issue #92).

    pveam checks the signed index; the pin also holds when a file is already
    there, since on shared storage every node uses that one copy.
    """
    storage = site.get("content_storage", {}).get("vztmpl", "local")
    path = Path(run("pvesm", "path", f"{storage}:vztmpl/{name}", capture=True))
    if not path.exists():
        run("pveam", "download", storage, name)
    with path.open("rb") as f:
        if hashlib.file_digest(f, "sha512").hexdigest() != digest:
            raise SystemExit(f"CT template checksum mismatch: {path}")
    return f"{storage}:vztmpl/{name}"


def infra_mtu(vmid, bridge):
    if not (bridge == "vmbr98" or bridge.startswith("t")):
        return
    if "status: running" not in run("pct", "status", str(vmid), capture=True):
        print(f"CT {vmid} is not running: start it and rerun to set its MTU", file=sys.stderr)
        return
    # ifupdown2 in the CT resets a NIC without an mtu line to 1500 at every
    # boot, over the 1450 that pct sets: write it where it stays.
    run("pct", "exec", str(vmid), "--", "sh", "-c",
        "grep -q '^\\s*mtu 1450' /etc/network/interfaces"
        " || sed -i '/^iface eth0 inet static/a\\\tmtu 1450' /etc/network/interfaces")
    run("pct", "exec", str(vmid), "--", "ip", "link", "set", "eth0", "mtu", "1450")


def ct(vmid, name, ip, bridge, gateway, memory, key, storage, template, disk=12, nameserver="1.1.1.1", firewall=False):
    config = Path(f"/etc/pve/lxc/{vmid}.conf")
    if config.exists():
        if f"hostname: {name}\n" not in config.read_text() or "carrel-infra" not in config.read_text():
            raise RuntimeError(f"refusing existing unowned CT {vmid}")
        # A rerun repairs CTs made before this, or a create cut short after start.
        infra_mtu(vmid, bridge)
        return
    run(
        "pct",
        "create",
        str(vmid),
        template,
        "--hostname",
        name,
        "--unprivileged",
        "1",
        "--features",
        "nesting=1",
        "--cores",
        "2",
        "--memory",
        str(memory),
        "--swap",
        "0",
        "--rootfs",
        f"{storage}:{disk}",
        "--onboot",
        "1",
        "--startup",
        "order=2,up=5",
        "--tags",
        "carrel-infra",
        "--net0",
        # The infra bridge runs at the tenant MTU; a 1500-byte CT NIC there
        # drops large replies to clients that reach it directly (PLAN 15.15).
        f"name=eth0,bridge={bridge},ip={ip}/24,gw={gateway},type=veth"
        + (",mtu=1450" if bridge == "vmbr98" or bridge.startswith("t") else "")
        + (",firewall=1" if firewall else ""),
        "--nameserver",
        nameserver,
        "--ssh-public-keys",
        key,
    )
    run("pct", "start", str(vmid))
    infra_mtu(vmid, bridge)
    run("pct", "exec", str(vmid), "--", "mkdir", "-p", "/etc/systemd/system/systemd-journald.service.d")
    fix = Path("/tmp/carrel-journald.conf")
    fix.write_text("[Service]\nImportCredential=\n")
    run("pct", "push", str(vmid), str(fix), "/etc/systemd/system/systemd-journald.service.d/carrel.conf")
    run("pct", "exec", str(vmid), "--", "systemctl", "daemon-reload")
    run("pct", "exec", str(vmid), "--", "systemctl", "reset-failed", "systemd-journald")
    run("pct", "exec", str(vmid), "--", "systemctl", "restart", "systemd-journald")


SITE = Path("/etc/carrel/site.json")


def check_node_macs(config):
    """A node's optional underlay MAC must be lowercase aa:bb:cc:dd:ee:ff."""
    for n in config["nodes"]:
        mac = n.get("mac")
        if "mac" in n and not (isinstance(mac, str) and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac)):
            raise SystemExit(f"node {n['name']} has an invalid mac {mac!r}: use lowercase aa:bb:cc:dd:ee:ff")


def underlay(config, node):
    # Same rule as install-network.py (PLAN 6.3): VXLAN and BGP from the other
    # site nodes on the underlay interface only; dropped everywhere else.
    check_node_macs(config)
    addresses = {n["name"]: str(ipaddress.IPv4Address(n["address"])) for n in config["nodes"]}
    peers = [a for n, a in addresses.items() if n != node]
    macs = {addresses[n["name"]]: n["mac"] for n in config["nodes"] if "mac" in n and n["name"] != node}
    if node not in addresses:
        peers = []
    if peers and macs and any(p not in macs for p in peers):
        print("warning: not every peer has a mac in the site file; "
              "underlay accept rules match the address only", file=sys.stderr)
    rules = []
    for match in ("udp dport 4789", "tcp dport 179") if peers else ():
        if all(p in macs for p in peers):
            rules += [f'iifname "{config["underlay_interface"]}" ether saddr {macs[p]} ip saddr {p} '
                      f"ip daddr {addresses[node]} {match} accept" for p in peers]
        else:
            rules.append(f'iifname "{config["underlay_interface"]}" ip saddr {{ {", ".join(peers)} }} '
                         f"ip daddr {addresses[node]} {match} accept")
    return rules + ["udp dport 4789 counter drop", "tcp dport 179 counter drop"]


def peer_ssh(config, node):
    # PLAN 15.15 gap 5: the control plane reaches the other nodes' adapters
    # over SSH on their management addresses (masqueraded as this node).
    peers = [str(ipaddress.IPv4Address(n["address"])) for n in config["nodes"] if n["name"] != node]
    return [f'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr {{ {", ".join(peers)} }} tcp dport 22 accept'] if peers else []


def import_sources(config):
    """The control plane reads and drives machine_import's sources (PLAN 10.6)
    through their Proxmox API, which the private-range drop below would take.
    Only the hosts the site file lists under import_sources, on their API port
    (8006 unless "address:port"). Remove them once the imports are done."""
    rules = []
    for entry in config.get("import_sources", []):
        host, _, port = str(entry).partition(":")
        address = ipaddress.IPv4Address(host)
        port = int(port or 8006)
        if not 1 <= port <= 65535:
            raise SystemExit(f"import_sources: bad port in {entry!r}")
        rules.append(f'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr {address} tcp dport {port} accept')
    return rules


# What the infra firewall drops from CT 100 (infra_nft below).
INFRA_DROPPED = [ipaddress.IPv4Network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")]


def backup_target(config):
    """The control plane sends its nightly backup over SSH to the site file's
    backup_target (scripts/backup-target.py); one in a range the infra
    firewall drops needs the same opening as an import source."""
    entry = config.get("backup_target")
    if not entry:
        return []
    address = ipaddress.IPv4Address(entry["address"])
    port = entry.get("port", 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise SystemExit(f"backup_target: bad port {port!r}")
    if not any(address in network for network in INFRA_DROPPED):
        return []
    return [f'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr {address} tcp dport {port} accept']


def peer_agent(config, node):
    # The other nodes' carrel-agent reaches the agent listener over the underlay,
    # routed (not masqueraded) so the control plane sees each node's own address.
    peers = [str(ipaddress.IPv4Address(n["address"])) for n in config["nodes"] if n["name"] != node]
    rule = (f'iifname "{config["underlay_interface"]}" oifname "vmbr98" ip saddr {{ {", ".join(peers)} }} '
            "ip daddr 10.200.0.3 tcp dport 8443 accept")
    return [rule] if peers else []


def has_caddy(vmid):
    """Whether the CT holds the Caddy that gateway-sync.py looks for."""
    code = subprocess.run(["pct", "exec", str(vmid), "--", "test", "-e", "/usr/local/bin/caddy"], check=False).returncode
    if code not in (0, 1):
        # test exits 1 for a missing file; anything else means the command did not run.
        raise SystemExit(f"Could not check CT {vmid} for Caddy: pct exec exited {code}")
    return code == 0


def caddy(vmid):
    """Install the pinned official Caddy in the gateway CT."""
    with tempfile.TemporaryDirectory() as temp:
        url = f"https://github.com/caddyserver/caddy/releases/download/v{CADDY_VERSION}/caddy_{CADDY_VERSION}_linux_amd64.tar.gz"
        archive = Path(temp) / "caddy.tar.gz"
        archive.write_bytes(urllib.request.urlopen(url, timeout=60).read())
        if hashlib.sha512(archive.read_bytes()).hexdigest() != CADDY_SHA512:
            raise SystemExit("Caddy checksum mismatch")
        binary, unit = Path(temp) / "caddy", Path(temp) / "carrel.conf"
        with tarfile.open(archive) as tar:
            binary.write_bytes(tar.extractfile("caddy").read())
        unit.write_text(CADDY_UNIT)
        # Push beside the target and rename over it: writing the running binary
        # in place fails with "Text file busy" on a rerun.
        run("pct", "push", str(vmid), str(binary), "/usr/local/bin/caddy.carrel-next", "--perms", "755")
        run("pct", "exec", str(vmid), "--", "mv", "-f", "/usr/local/bin/caddy.carrel-next", "/usr/local/bin/caddy")
        run("pct", "exec", str(vmid), "--", "mkdir", "-p", "/etc/systemd/system/caddy.service.d")
        run("pct", "push", str(vmid), str(unit), "/etc/systemd/system/caddy.service.d/carrel.conf", "--perms", "644")
    run("pct", "exec", str(vmid), "--", "systemctl", "daemon-reload")
    # The Debian package already started its older Caddy, which rejects a
    # reload from the pinned binary's config: start the pinned one now.
    # Enabled too: an operator who ran `systemctl disable --now caddy` to
    # drop the gateway gets it back across a reboot (#1006).
    run("pct", "exec", str(vmid), "--", "systemctl", "enable", "caddy")
    run("pct", "exec", str(vmid), "--", "systemctl", "restart", "caddy")
    run("pct", "exec", str(vmid), "--", "/usr/local/bin/caddy", "version")


JUMP_SSHD = """# Managed by carrel (issue #98). The jump user forwards to port 22 of the
# machines its key may open (per-key permitopen) and gets no session.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin forced-commands-only
AuthorizedKeysFile .ssh/authorized_keys /etc/carrel-jump/%u
PermitTTY no
X11Forwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
GatewayPorts no
AllowTcpForwarding local
LogLevel VERBOSE
MaxStartups 10:30:100
LoginGraceTime 20
"""


# CT 102's own firewall (issue #98): even with sshd broken into, it keeps
# its address (ipfilter) and reaches only SSH of tenant machines, DNS and
# package mirrors.
JUMP_FIREWALL = """[OPTIONS]
enable: 1
ipfilter: 1
macfilter: 1
dhcp: 0
ndp: 0
radv: 0
policy_in: DROP
policy_out: DROP

[IPSET ipfilter-net0]
10.200.0.4

[IPSET tenant-gateways]
TENANT_GATEWAYS

[RULES]
IN ACCEPT -p tcp -dport 22
OUT ACCEPT -dest 10.200.0.2 -p udp -dport 53
OUT ACCEPT -dest 10.200.0.2 -p tcp -dport 53
# The control plane's login check (#1394): only this one port of CT 100, before the drop.
OUT ACCEPT -dest 10.200.0.3 -p tcp -dport 8080
# Not the infra network, the fetch network or any tenant network's gateway
# (the node itself, issue #125), on any port.
OUT DROP -dest 10.200.0.0/24
OUT DROP -dest 10.200.255.0/24
OUT DROP -dest +guest/tenant-gateways
# Tenant machines: SSH (issue #98) and the declared ports of machines without
# SSH (issue #94); sshd's permitopen and each guest's firewall decide which.
OUT ACCEPT -dest 10.200.0.0/16 -p tcp
# Private sites' machines (PLAN 8.4, #1102), 10.1 to 10.99 without 10.10:
# SSH only, which is all the exit node's carrel_site table admits from here.
OUT ACCEPT -dest 10.1.0.0/16 -p tcp -dport 22
OUT ACCEPT -dest 10.2.0.0/15 -p tcp -dport 22
OUT ACCEPT -dest 10.4.0.0/14 -p tcp -dport 22
OUT ACCEPT -dest 10.8.0.0/15 -p tcp -dport 22
OUT ACCEPT -dest 10.11.0.0/16 -p tcp -dport 22
OUT ACCEPT -dest 10.12.0.0/14 -p tcp -dport 22
OUT ACCEPT -dest 10.16.0.0/12 -p tcp -dport 22
OUT ACCEPT -dest 10.32.0.0/11 -p tcp -dport 22
OUT ACCEPT -dest 10.64.0.0/11 -p tcp -dport 22
OUT ACCEPT -dest 10.96.0.0/14 -p tcp -dport 22
OUT DROP -dest 10.0.0.0/8
OUT DROP -dest 172.16.0.0/12
OUT DROP -dest 192.168.0.0/16
OUT DROP -dest 100.64.0.0/10
OUT ACCEPT -p tcp -dport 80
OUT ACCEPT -p tcp -dport 443
""".replace("TENANT_GATEWAYS", "\n".join(f"10.200.{n}.1" for n in range(1, 255)))


def jump_sshd(site):
    """The jump host's sshd settings. The site file's jump_exempt_sources are
    networks many members share, such as a campus NAT: one mistyped key there
    must not lock everyone out."""
    exempt = site.get("jump_exempt_sources", [])
    if not isinstance(exempt, list) or not all(isinstance(x, str) and x for x in exempt):
        raise SystemExit("jump_exempt_sources must be a list of networks")
    if not exempt:
        return JUMP_SSHD
    return JUMP_SSHD + "PerSourcePenaltyExemptList " + ",".join(exempt) + "\n"


def jump(vmid, site):
    """The SSH jump host: locked accounts, forwarding only. jump takes saved
    keys; ca takes lab certificates (configure-nodes.py also adds it)."""
    run("pct", "exec", str(vmid), "--", "sh", "-c",
        "id jump >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --home-dir /nonexistent jump; "
        "id ca >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --home-dir /nonexistent ca; "
        "install -d -m 755 /etc/carrel-jump; touch /etc/carrel-jump/jump; chmod 644 /etc/carrel-jump/jump")
    conf = Path("/tmp/carrel-jump-sshd.conf")
    conf.write_text(jump_sshd(site))
    run("pct", "push", str(vmid), str(conf), "/etc/ssh/sshd_config.d/carrel-jump.conf", "--perms", "644")
    run("pct", "exec", str(vmid), "--", "sshd", "-t")
    # Restart, not reload: ssh.socket holds port 22 (PLAN 15.15).
    run("pct", "exec", str(vmid), "--", "systemctl", "try-restart", "ssh.service")


DNS_UNIT = """[Unit]
Description=Carrel internal resolver
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/carrel-dns.conf
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
"""


def dns(vmid, config):
    """The gateway's resolver for the infra CTs and the .internal names that
    gateway-sync.py writes to /etc/carrel-hosts. B09 had it by hand (#569)."""
    upstream = config.get("infra_nameserver")
    servers = [upstream] if upstream else ["1.1.1.1", "1.0.0.1"]
    conf = "".join([
        "port=53\n", "listen-address=10.200.0.2\n", "bind-dynamic\n", "no-resolv\n",
        *[f"server={s}\n" for s in servers],
        "domain-needed\n", "bogus-priv\n", "local=/internal/\n", "addn-hosts=/etc/carrel-hosts\n",
    ])
    with tempfile.TemporaryDirectory() as temp:
        for name, text, target in [("dns.conf", conf, "/etc/carrel-dns.conf"),
                                   ("dns.service", DNS_UNIT, "/etc/systemd/system/carrel-dns.service")]:
            path = Path(temp) / name
            path.write_text(text)
            run("pct", "push", str(vmid), str(path), target, "--perms", "644")
    # gateway-sync.py replaces the hosts file; never clobber one it wrote.
    run("pct", "exec", str(vmid), "--", "sh", "-c", "test -e /etc/carrel-hosts || touch /etc/carrel-hosts")
    run("pct", "exec", str(vmid), "--", "systemctl", "daemon-reload")
    run("pct", "exec", str(vmid), "--", "systemctl", "enable", "carrel-dns")
    run("pct", "exec", str(vmid), "--", "systemctl", "restart", "carrel-dns")


def packages(vmid, role):
    run("pct", "exec", str(vmid), "--", "apt-get", "update", "-qq")
    wanted = ["ca-certificates", "curl"]
    if role == "control":
        wanted += ["openssh-client"]
    elif role == "jump":
        wanted += ["openssh-server", "python3"]
    elif role == "fetch":
        wanted += ["qemu-utils"]
    elif role == "resolver":
        wanted += ["dnsmasq-base", "python3"]
    else:
        wanted += ["caddy", "dnsmasq-base", "python3"]
    run("pct", "exec", str(vmid), "--", "apt-get", "install", "-y", *wanted)


def infra_nft(config, host):
    """The infra bridge's isolation: what CT 100, 101 and 102 may reach.

    CT 102 reaches tenant machines over TCP only, on any port: SSH, and the
    declared ports of machines without SSH (Talos, issue #125). Each guest's
    firewall admits it on exactly those ports, and sshd's permitopen decides
    which machine a key opens.
    """
    rules = """add table inet carrel_infra
flush table inet carrel_infra
table inet carrel_infra {
 chain input {
  type filter hook input priority -15; policy accept;
  iifname "vmbr98" ct state established,related accept
  iifname "vmbr98" ip saddr 10.200.0.3 tcp dport 22 accept
  iifname "vmbr98" counter drop
  # CT 102 reaches a tenant gateway (the node, 10.200.N.1) through the VRF,
  # not vmbr98: drop it here too, below its own firewall.
  iifname "xvrfp_tenants" ip saddr 10.200.0.4 counter drop
UNDERLAY
 }
 chain forward {
  type filter hook forward priority -15; policy accept;
  iifname "vmbr98" ip saddr != { 10.200.0.2, 10.200.0.3, 10.200.0.4 } counter drop
  iifname "vmbr98" ip saddr 10.200.0.4 ip daddr 10.200.0.2 meta l4proto { tcp, udp } th dport 53 accept
  iifname "vmbr98" ip saddr 10.200.0.4 ip daddr 10.200.0.3 tcp dport 8080 accept
  iifname "vmbr98" ip saddr 10.200.0.4 ip daddr { 10.200.0.0/24, 10.200.255.0/24 } drop
  iifname "vmbr98" ip saddr 10.200.0.4 ip daddr 10.200.0.0/16 meta l4proto != tcp drop
  iifname "vmbr98" meta nfproto ipv6 drop
  iifname "vmbr98" ct state established,related accept
  iifname "vmbr98" ip daddr 10.200.0.0/16 accept
  # The jump host to private sites' machines over their tunnel (PLAN 8.4, #1102): SSH only,
  # as in its own firewall; the 10/8 drop below took it on staging.
  iifname "vmbr98" ip saddr 10.200.0.4 ip daddr { 10.1.0.0/16, 10.2.0.0/15, 10.4.0.0/14, 10.8.0.0/15, 10.11.0.0/16, 10.12.0.0/14, 10.16.0.0/12, 10.32.0.0/11, 10.64.0.0/11, 10.96.0.0/14 } tcp dport 22 accept
  # The gateway to the targets of the names an admin approved for private sites' machines (#1102):
  # TCP only; carrel_site on the tunnel admits the approved address and port alone.
  iifname "vmbr98" ip saddr 10.200.0.2 ip daddr { 10.1.0.0/16, 10.2.0.0/15, 10.4.0.0/14, 10.8.0.0/15, 10.11.0.0/16, 10.12.0.0/14, 10.16.0.0/12, 10.32.0.0/11, 10.64.0.0/11, 10.96.0.0/14 } meta l4proto tcp accept
PEER_SSH
IMPORT_SOURCES
  iifname "vmbr98" ip daddr { INFRA_DROPPED } drop
  iifname "vmbr98" tcp dport 25 drop
  oifname "vmbr98" ct state established,related accept
  oifname "vmbr98" udp dport 53 ip daddr 10.200.0.2 accept
  oifname "vmbr98" tcp dport 53 ip daddr 10.200.0.2 accept
  oifname "vmbr98" ip saddr 10.200.0.0/16 ip daddr 10.200.0.3 tcp dport 8080 accept
PEER_AGENT
  oifname "vmbr98" ct status dnat ip daddr 10.200.0.2 tcp dport { 80, 443 } accept
  oifname "vmbr98" ct status dnat ip daddr 10.200.0.4 tcp dport 22 accept
  # The public pairing listener (#1147), only when the site file turns on its DNAT.
  oifname "vmbr98" ct status dnat ip daddr 10.200.0.3 tcp dport 8444 accept
  oifname "vmbr98" ip saddr 10.200.0.0/16 ip daddr 10.200.0.2 tcp dport { 80, 443 } accept
  oifname "vmbr98" counter drop
 }
 chain postrouting {
  type nat hook postrouting priority srcnat; policy accept;
  ip saddr 10.200.0.0/24 oifname "MANAGEMENT" masquerade
  # CT 100 or 101 reaching the public address lands back on vmbr98 (issue
  # #48): the answer must come back through the node.
  iifname "vmbr98" oifname "vmbr98" ct status dnat masquerade
 }
}
"""
    # The management interface, which carries the infra CTs out (issue #56).
    rules = rules.replace("MANAGEMENT", config.get("management_interface", config["underlay_interface"]))
    rules = rules.replace("UNDERLAY", "\n".join("  " + rule for rule in underlay(config, host)))
    rules = rules.replace("PEER_SSH\n", "".join("  " + rule + "\n" for rule in peer_ssh(config, host)))
    rules = rules.replace("IMPORT_SOURCES\n", "".join("  " + rule + "\n" for rule in [*import_sources(config), *backup_target(config)]))
    rules = rules.replace("INFRA_DROPPED", ", ".join(str(n) for n in INFRA_DROPPED))
    rules = rules.replace("PEER_AGENT\n", "".join("  " + rule + "\n" for rule in peer_agent(config, host)))
    return rules


def infra_firewall(config, host):
    """Write, check and load the infra bridge's isolation."""
    write("/etc/carrel/infra.nft", infra_nft(config, host))
    run("nft", "-c", "-f", "/etc/carrel/infra.nft")
    run("nft", "-f", "/etc/carrel/infra.nft")
    write(
        "/etc/systemd/system/carrel-infra-firewall.service",
        """[Unit]
Description=Carrel infrastructure isolation
After=network.target
Before=pve-guests.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/infra.nft
ExecReload=/usr/sbin/nft -f /etc/carrel/infra.nft
[Install]
WantedBy=multi-user.target
""",
    )
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "carrel-infra-firewall")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--admin-key")
    p.add_argument("--firewall", action="store_true",
                   help="Only rewrite the infra firewalls, for example after a node joins the site (issue #48)")
    a = p.parse_args()
    assert os.geteuid() == 0
    host = run("hostname", "-s", capture=True)
    config = json.loads(SITE.read_text())
    assert host == config["exit_nodes"][0], "run on the first exit node of the site file"
    if a.firewall:
        infra_firewall(config, host)
        if config.get("ssh_jump"):
            write("/etc/pve/firewall/102.fw", JUMP_FIREWALL, 0o640)  # pmxcfs takes 0640 only
        return
    if not a.admin_key:
        p.error("--admin-key is required")
    storage = config["storage"]
    run("apt-get", "update", "-qq")
    run("apt-get", "install", "-y", "dnsmasq-base")
    bridge = """# Managed by carrel infrastructure bootstrap
auto vmbr98
iface vmbr98 inet static
    address 10.200.0.1/24
    bridge-ports none
    bridge-stp off
    bridge-fd 0
    mtu 1450
"""
    if write("/etc/network/interfaces.d/carrel-infra", bridge):
        run("ifup", "vmbr98")
    infra_firewall(config, host)
    template = ct_template_file(*DEBIAN_CT, config)
    ct(100, "carrel-control", "10.200.0.3", "vmbr98", "10.200.0.1", 2048, a.admin_key, storage, template,
       nameserver=config.get("infra_nameserver", "1.1.1.1"))
    ct(101, "carrel-gateway", "10.200.0.2", "vmbr98", "10.200.0.1", 512, a.admin_key, storage, template,
       nameserver=config.get("infra_nameserver", "1.1.1.1"))
    packages(100, "control")
    if config.get("no_gateway"):
        # The tenant resolver alone (issue #991): gateway-sync.py takes the
        # hosts file only where it finds no Caddy. A gateway from an earlier
        # run is not removed here: that takes every published name down.
        if has_caddy(101):
            raise SystemExit(
                "CT 101 still has Caddy and the site file sets no_gateway: gateway-sync.py refuses the hosts "
                "alone where it finds Caddy, so the tenant resolver would stop getting new names. Remove it with "
                "`pct exec 101 -- systemctl disable --now caddy` and `pct exec 101 -- rm /usr/local/bin/caddy`, "
                "then run this again; or unset no_gateway.")
        packages(101, "resolver")
    else:
        packages(101, "gateway")
        caddy(101)
    dns(101, config)
    infra = [100, 101]
    if config.get("ssh_jump"):
        write("/etc/pve/firewall/102.fw", JUMP_FIREWALL, 0o640)  # pmxcfs takes 0640 only
        ct(102, "carrel-jump", "10.200.0.4", "vmbr98", "10.200.0.1", 512, a.admin_key, storage, template,
           nameserver="10.200.0.2", firewall=True)
        packages(102, "jump")
        jump(102, config)
        infra.append(102)
    if config.get("fetch"):
        # The fetch container (PLAN 7.8) on the fetch network t255, which the
        # node adapter creates on its first reconcile with fetch enabled.
        ct(103, "carrel-fetch", "10.200.255.10", "t255", "10.200.255.1", 1024, a.admin_key, storage, template,
           disk=64, nameserver="10.200.0.2", firewall=True)
        packages(103, "fetch")
        run("pct", "exec", "103", "--", "sh", "-c",
            "id carrel-fetch >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin carrel-fetch; "
            "install -d -m 700 -o carrel-fetch -g carrel-fetch /var/lib/carrel-fetch")
        infra.append(103)
    print(json.dumps({"node": host, "infra_cts": infra}))


if __name__ == "__main__":
    main()
