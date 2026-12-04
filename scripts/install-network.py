#!/usr/bin/env python3
"""Configure the SDN baseline on one node.

The site file (/etc/carrel/site.json, from sites/<site>/cluster.json) gives the
EVPN and VXLAN peers, the exit nodes and the underlay filter for every node.
"""

import argparse
import ipaddress
import json
import re
import socket
import subprocess
import sys
from pathlib import Path

# Tenant vnets are t001, t002, ... (node-agent's f"t{n:03d}") and guest taps are tap*.
# nft has no character classes, so "t" plus a digit is spelled out; a bare "t*" would
# also drop host interfaces such as tailscale0.
# 1450 (tenant and infra MTU) minus 40 bytes of IPv4 and TCP headers.
TENANT_MSS = 1410
# The private-site tunnels' MTU (node-agent.py VPN_MTU) less 40.
SITE_MSS = 1380
TENANT_IFACES = ", ".join([f'"t{d}*"' for d in range(10)] + ['"tap*"'])
# IPv6 (issue #142, PLAN 6.13) rides a WireGuard tunnel at its MTU (1420 at
# most): the clamp is that MTU minus 60 bytes of IPv6 and TCP headers.
V6_HEADERS = 60
# Where forwarded IPv6 may enter or leave: the tenant VRF and its links only.
# Nothing else on a node (management, tailscale0, other bridges) is routed.
TENANT_V6_IFACES = ", ".join(
    [f'"t{d}*"' for d in range(10)]
    + ['"tap*"', '"veth*"', '"vxlan_t*"', '"vrf_tenants"', '"vrfbr_tenants"', '"vrfvx_tenants"', '"xvrf*"', '"wg-v6"']
)


def site_ipv6(site):
    """The site's IPv6 block (issue #142), checked, or None when the site has none.

    {"prefix": "2a14:7581:880::/44", "tenants": "2a14:7581:880::/48", "peer":
    {"endpoint": "198.51.100.7:51820", "public_key": "..."}, "mtu": 1420}. The
    routed site block is a /32 to a /48; the tenant pool ("tenants", by default
    the block's first /48) gives each tenant a block 12 bits longer.
    """
    block = site.get("ipv6")
    if block is None:
        return None
    prefix = ipaddress.IPv6Network(block["prefix"])
    if not 32 <= prefix.prefixlen <= 48 or not prefix.is_global:
        raise SystemExit("ipv6.prefix must be a global /32 to /48")
    tenants = ipaddress.IPv6Network(block["tenants"]) if block.get("tenants") else next(prefix.subnets(new_prefix=48))
    if not tenants.subnet_of(prefix) or tenants.prefixlen > 52:
        raise SystemExit("ipv6.tenants must be a /52 or shorter inside ipv6.prefix")
    host, _, port = str(block["peer"]["endpoint"]).rpartition(":")
    ipaddress.IPv4Address(host)
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise SystemExit("ipv6.peer.endpoint must be IPv4:port")
    if not re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=", str(block["peer"]["public_key"])):
        raise SystemExit("ipv6.peer.public_key is not a WireGuard key")
    mtu = block.get("mtu", 1420)
    if type(mtu) is not int or not 1280 <= mtu <= 1420:
        raise SystemExit("ipv6.mtu must be 1280 to 1420")
    return {"prefix": str(prefix), "tenants": str(tenants), "endpoint": f"{host}:{port}", "public_key": block["peer"]["public_key"], "mtu": mtu}

# A private site has no CT 101: each node resolves for its own guests at
# their gateways (#1115), so names keep resolving while the link to the lab
# is down. The .internal names come from node-agent (PRIVATE_HOSTS), in the
# format gateway-sync.py writes for CT 101; the rest goes to the node's own
# resolvers. Only the tenant vnets (t001...) are listened on, never the
# uplink or tailscale0.
PRIVATE_HOSTS = "/var/lib/carrel/private-hosts"
RESOLVER_CONF = "/etc/carrel/resolver.conf"
VRF_BRIDGE_SYSCTL = Path("/etc/sysctl.d/92-carrel-vrf-bridge.conf")
# Proxmox's /usr/lib/sysctl.d/pve-firewall.conf sets all.rp_filter = 2. It
# sorts after 91-carrel-tenants.conf, so every boot undid carrel's 0. A file
# of the same name in /etc replaces it (sysctl.d(5)): the whole file, so a
# key Proxmox adds there later is replaced too.
PVE_FIREWALL_SYSCTL = Path("/etc/sysctl.d/pve-firewall.conf")


def private_resolver_conf():
    return "".join(
        [
            "port=53\n",
            "bind-dynamic\n",
            *[f"interface=t{d}*\n" for d in range(10)],
            "domain-needed\n",
            "bogus-priv\n",
            "local=/internal/\n",
            f"addn-hosts={PRIVATE_HOSTS}\n",
        ]
    )


RESOLVER_UNIT = f"""[Unit]
Description=Carrel tenant resolver of a private site
After=network-online.target carrel-tenant-host.service
Wants=network-online.target
StartLimitIntervalSec=0
[Service]
# Inside the tenant VRF: from outside it, dnsmasq cannot bind the guests'
# gateway addresses (10.O.N.1), which live only in the VRF. Until the SDN
# makes vrf_tenants, the start fails and is retried.
ExecStart=/usr/bin/ip vrf exec vrf_tenants /usr/sbin/dnsmasq --keep-in-foreground --conf-file={RESOLVER_CONF}
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
"""


def private_snat_nft(uplink):
    """A private site's egress (#1113): every node masquerades its own tenants'
    traffic out of its own uplink. Only what leaves the tenant VRF through the
    SDN exit (xvrf_tenants) to the uplink: the tunnel to the lab (wg-lab, in
    the VRF) and the node's own traffic are never rewritten."""
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", uplink):
        raise SystemExit(f"invalid uplink interface {uplink!r}")
    return f"""add table ip carrel_snat
flush table ip carrel_snat
table ip carrel_snat {{
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  iifname "xvrf_tenants" oifname "{uplink}" counter masquerade
 }}
}}
"""


def entry_snat_nft(uplink, networks):
    """A lab site with no public address (#1252): each exit node sends the
    tenants out of its own uplink, masqueraded to the node's address. The
    infra containers already leave that way (bootstrap-platform's infra
    table). Nothing comes in this way: node-agent's private entry admits only
    HTTPS and the jump host. networks are the uplink's own prefixes: the
    hosts there are the operator's, and a tenant masqueraded to the node's
    address must not reach them, whatever range they use."""
    if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", uplink):
        raise SystemExit(f"invalid uplink interface {uplink!r}")
    nets = ", ".join(str(n) for n in ipaddress.collapse_addresses(ipaddress.IPv4Network(n) for n in networks))
    drop = f'\n  iifname "xvrf_tenants" ip daddr {{ {nets} }} counter drop' if nets else ""
    return f"""add table ip carrel_snat
flush table ip carrel_snat
table ip carrel_snat {{
 chain forward {{
  type filter hook forward priority -30; policy accept;{drop}
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  iifname "xvrf_tenants" oifname "{uplink}" counter masquerade
 }}
}}
"""


def underlay_rules(interface, address, peers, peer_macs=None):
    # PLAN 6.3: VXLAN and BGP only on the underlay interface, to this node's own
    # address, from another node. With no peers both stay dropped everywhere.
    # When every peer has a known MAC, accept one rule per peer on MAC and
    # address together (needs the peers on this interface's L2 segment). If any
    # peer lacks one, keep the address-only rule so a working cluster stays up.
    peer_macs = peer_macs or {}
    rules = []
    if peers:
        if peer_macs and any(p not in peer_macs for p in peers):
            print("warning: not every peer has a mac in the site file; "
                  "underlay accept rules match the address only", file=sys.stderr)
        for match in ("udp dport 4789", "tcp dport 179"):
            if all(p in peer_macs for p in peers):
                for peer in peers:
                    rules.append(f'iifname "{interface}" ether saddr {peer_macs[peer]} ip saddr {peer} '
                                 f"ip daddr {address} {match} accept")
            else:
                sources = ", ".join(peers)
                rules.append(f'iifname "{interface}" ip saddr {{ {sources} }} ip daddr {address} {match} accept')
    return rules + ["udp dport 4789 counter drop", "tcp dport 179 counter drop"]


# A private site's node is its guests' gateway for what the lab's infra CTs
# give a lab guest (#1113, #1115): the readiness relay (carrel-agent, tcp
# 8080, #1099) and the tenant resolver (53). Answers to the node's own
# connections into the VRF (node-agent's probe_ssh) come back too.
PRIVATE_NODE_INPUT = [
    f'iifname {{ {TENANT_IFACES}, "vrf_tenants" }} ct direction reply ct state established accept',
    f'iifname {{ {TENANT_IFACES}, "vrf_tenants" }} tcp dport 8080 accept',
    f'iifname {{ {TENANT_IFACES}, "vrf_tenants" }} meta l4proto {{ tcp, udp }} th dport 53 accept',
]


def tenant_host_nft(underlay, ipv6=False, mtu6=1420, private=False):
    rules = "\n".join("  " + rule for rule in underlay)
    own = "".join(f"  {r}\n" for r in PRIVATE_NODE_INPUT) if private else ""
    # Neighbour discovery between a guest and its anycast gateway: the drops
    # below would take it, and IPv6 has no ARP to fall back on.
    nd = (
        f"  iifname {{ {TENANT_IFACES}, \"vrf_tenants\" }} icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} ip6 hoplimit 255 accept\n"
        if ipv6 else ""
    )
    forward6 = (
        f"  tcp flags syn / syn,rst meta nfproto ipv6 tcp option maxseg size > {mtu6 - V6_HEADERS} tcp option maxseg size set {mtu6 - V6_HEADERS}\n"
        f"  meta nfproto ipv6 iifname != {{ {TENANT_V6_IFACES} }} counter drop\n"
        f"  meta nfproto ipv6 oifname != {{ {TENANT_V6_IFACES} }} counter drop\n"
        if ipv6 else ""
    )
    return f"""add table inet carrel_tenant_host
flush table inet carrel_tenant_host
table inet carrel_tenant_host {{
 chain input {{
  type filter hook input priority -25; policy accept;
  iifname "vmbr98" ip saddr {{ 10.200.0.2, 10.200.0.3 }} accept
  # Answers to the node's own connections, such as its public address
  # forwarded to a tenant port (issue #48); nothing new from tenants.
  ip saddr 10.200.0.0/16 ct direction reply ct state established accept
  ip saddr 10.200.0.0/16 counter drop
{nd}{own}  iifname {{ {TENANT_IFACES} }} counter drop
  iifname "vrf_tenants" counter drop
{rules}
 }}
 chain forward {{
  type filter hook forward priority mangle; policy accept;
  # Tenant and infra links run at 1450 (VXLAN). A guest NIC that comes up at
  # 1500 (ifupdown2 in a CT, Docker in a VM) advertises MSS 1460 and its
  # peers' full segments are dropped: clamp every forwarded SYN, both ways.
  tcp flags syn / syn,rst tcp option maxseg size > {TENANT_MSS} tcp option maxseg size set {TENANT_MSS}
  # The private-site tunnels run at 1420, and a lab guest gets no ICMP
  # back from the far end of one: clamp lower there (staging run, #568).
  oifname {{ "wg-sites", "wg-lab" }} tcp flags syn / syn,rst tcp option maxseg size > {SITE_MSS} tcp option maxseg size set {SITE_MSS}
{forward6} }}
}}
"""


PUBLIC_MARK = "0x60"
PUBLIC_TABLE = 160


def public_nft(interface, address):
    """Host protection and return routing for the public address on the exit node.

    Nothing on the public interface reaches the host itself except replies and
    ping: SSH, 8006 and every other host port stay off the internet. Only
    connections that DNAT sends to a tenant or the infra gateway are forwarded.
    Connections that arrive here carry a mark, and only their replies get the
    routing mark: the arriving packets must still reach local addresses, which
    the l3mdev rule order puts after the policy rules.
    """
    return f"""add table inet carrel_public
flush table inet carrel_public
table inet carrel_public {{
 chain prerouting {{
  type filter hook prerouting priority mangle; policy accept;
  iifname "{interface}" ct state new ct mark set {PUBLIC_MARK}
  ct mark {PUBLIC_MARK} ct direction reply meta mark set {PUBLIC_MARK}
 }}
 chain input {{
  type filter hook input priority -30; policy accept;
  iifname "{interface}" ct state established,related accept
  iifname "{interface}" meta nfproto ipv4 icmp type echo-request limit rate 10/second accept
  # The tenants' client VPN endpoints (PLAN 6.11): WireGuard on 31000 + N.
  iifname "{interface}" udp dport 31001-31254 accept
  # The private sites' tunnel (PLAN 8.4): WireGuard on 31300 (node-agent SITE_PORT).
  iifname "{interface}" udp dport 31300 accept
  iifname "{interface}" counter drop
 }}
 chain forward {{
  type filter hook forward priority -30; policy accept;
  iifname "{interface}" ip saddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }} counter drop
  iifname "{interface}" ct state established,related accept
  iifname "{interface}" ct status dnat accept
  iifname "{interface}" counter drop
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  oifname "{interface}" ip saddr 10.200.0.0/16 snat to {address}
 }}
}}
"""


def public_rules(address):
    return [
        # The node's own connections to its public address that the output
        # hook sends to carrel's networks (issue #48): main, not the uplink.
        (f"from {address} to 10.200.0.0/16 lookup main priority 1599"),
        (f"fwmark {PUBLIC_MARK} lookup {PUBLIC_TABLE} priority 1600"),
        (f"from {address} lookup {PUBLIC_TABLE} priority 1601"),
        # Tenant egress leaves the VRF into main on xvrf_tenants and goes out the
        # public address (carrel_public SNATs it); carrel's own networks stay on
        # main. Local addresses come first: ARP from the VRF for 10.255.255.1
        # is answered only if that lookup finds a local route, and the local
        # table sits after these rules (l3mdev order).
        ("iif xvrf_tenants lookup local priority 1602"),
        ("iif xvrf_tenants to 10.200.0.0/16 lookup main priority 1603"),
        (f"iif xvrf_tenants lookup {PUBLIC_TABLE} priority 1604"),
        # Replies of the SSH jump host (CT 102, issue #98). Its Proxmox firewall
        # sets the conntrack mark to its VMID, so the fwmark rule misses them.
        (f"from 10.200.0.4 ipproto tcp sport 22 lookup {PUBLIC_TABLE} priority 1605"),
    ]


def public_interface(interface, cidr, gateway, address):
    network = ipaddress.IPv4Interface(cidr).network
    rules = public_rules(address)
    up = [f"    post-up ip route replace {network} dev {interface} table {PUBLIC_TABLE}",
          f"    post-up ip route replace default via {gateway} dev {interface} table {PUBLIC_TABLE}"]
    up += [f"    post-up ip rule del {r} 2>/dev/null; ip rule add {r}" for r in rules]
    down = [f"    pre-down ip rule del {r} 2>/dev/null || true" for r in rules]
    return "\n".join([
        "# Managed by carrel install-network.py: the site's public address (PLAN 15.15).",
        f"auto {interface}",
        f"iface {interface} inet static",
        f"    address {cidr}",
        # Never bring the address up without its protection.
        "    pre-up nft list table inet carrel_public > /dev/null",
        f"    post-up echo 1 > /proc/sys/net/ipv6/conf/{interface}/disable_ipv6",
        *up,
        *down,
    ]) + "\n"


# A site public address in these ranges would become a tenant entry above the
# protected-host drops. Global addresses and 198.18.0.0/15 (staging) stay allowed.
NOT_PUBLIC = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
              "172.16.0.0/12", "192.168.0.0/16")


def local_content(site, content):
    """What the "local" storage must hold: cloud-init snippets always, and with
    the fetch container (PLAN 7.8) the ISOs and imported images of every kind
    the site file does not send elsewhere (content_storage, issue #92).
    Proxmox makes a kind's folder, such as import/, only once it is enabled.
    """
    wanted = set(content) | {"snippets"}
    if site.get("fetch"):
        kinds = site.get("content_storage", {})
        wanted |= {kind for kind in ("iso", "import") if kinds.get(kind, "local") == "local"}
    return wanted


def fetch_storages(site):
    """The storages a site with imports keeps ISOs and imported images on.

    PLAN 7.8: carrel never copies an image between nodes, so a site with
    more than one node must keep both kinds on a storage every node mounts.
    """
    if not site.get("fetch"):
        return []
    kinds = site.get("content_storage", {})
    names = sorted({kinds.get(kind, "local") for kind in ("iso", "import")})
    if len(site["nodes"]) > 1 and "local" in names:
        raise SystemExit(
            "A site with imports (fetch) and more than one node keeps ISOs and imported images on shared "
            "storage: set content_storage iso and import to a storage every node mounts (PLAN 7.8)"
        )
    return [name for name in names if name != "local"]


MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def node_macs(site):
    """Map node name to its optional underlay MAC (lowercase aa:bb:cc:dd:ee:ff)."""
    macs = {}
    for n in site["nodes"]:
        if "mac" in n:
            if not isinstance(n["mac"], str) or not MAC.fullmatch(n["mac"]):
                raise SystemExit(f"node {n['name']} has an invalid mac {n['mac']!r}: use lowercase aa:bb:cc:dd:ee:ff")
            macs[n["name"]] = n["mac"]
    return macs


def site_layout(node, site):
    """Return this node's address, the other nodes' addresses and the exit nodes."""
    addresses = {n["name"]: str(ipaddress.IPv4Address(n["address"])) for n in site["nodes"]}
    if node not in addresses:
        raise SystemExit(f"{node} is not in the site file")
    macs = node_macs(site)
    private = site.get("private", False)
    if type(private) is not bool:
        raise SystemExit("private in the site file must be true or false")
    if private:
        # A private site has no exit nodes and no public address (CT 100 and CT 101 are not installed).
        # Present at all, even empty: a private site file never names them.
        # No IPv6 for private sites yet (PLAN 8.4, decided 2026-11-30).
        if any(k in site for k in ("exit_nodes", "public", "public_entries", "ipv6")):
            raise SystemExit("a private site must not set exit_nodes, public, public_entries or ipv6")
        exits, cidr = [], None
        protected = [a + "/32" for a in addresses.values()]
        entries = []
    else:
        exits = site["exit_nodes"]
        if not exits or any(e not in addresses for e in exits):
            raise SystemExit("exit nodes must be site nodes")
    uplink = site.get("uplink_interface")
    if uplink is not None and (type(uplink) is not str or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", uplink)):
        raise SystemExit("uplink_interface must be an interface name")
    if not private and "public" not in site:
        # A lab site with no public address (#1252): reached only on the
        # first exit node's underlay address, inside the operator's network.
        if any(k in site for k in ("public_entries", "ipv6")):
            raise SystemExit("a site without public must not set public_entries or ipv6")
        cidr = None
        protected = [a + "/32" for a in addresses.values()]
        # No entry: the guest firewall opens only a public address to
        # tenants, and the underlay stays closed to them.
        entries = []
    elif not private:
        cidr = ipaddress.IPv4Interface(site["public"]["address"])
        if any(cidr.ip in ipaddress.IPv4Network(n) for n in NOT_PUBLIC):
            raise SystemExit(f"public.address {cidr.ip} is in a private, tenant, loopback or link-local range")
        public = str(cidr.ip) + "/32"
        protected = [a + "/32" for a in addresses.values()] + [public]
        entries = [{"address": public, "port": 443}]
    protected += [str(ipaddress.IPv4Network(p)) for p in site.get("protected_addresses", [])]
    # Another protected host's public HTTPS (such as the lab host's gateway): the
    # internet reaches it, so tenants may too. Its other ports stay dropped.
    for entry in site.get("public_entries", []):
        network = ipaddress.IPv4Network(entry["address"])
        address = str(network)
        if address not in protected or network.prefixlen != 32 or not network.network_address.is_global:
            raise SystemExit(f"public entry {entry['address']} is not a protected public host")
        port = entry["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise SystemExit(f"public entry {entry['address']} has an invalid port")
        entries.append({"address": address, "port": port})
    return {"address": addresses[node], "peers": [a for n, a in addresses.items() if n != node],
            "peer_macs": {addresses[n]: m for n, m in macs.items() if n != node},
            "all": list(addresses.values()), "exit_nodes": exits, "interface": site["underlay_interface"],
            # The SDN's exit nodes: the lab's, or on a private site every node
            # for itself, so each sends its own tenants out of its own uplink
            # (#1113) and none of them depends on another (#1114).
            "sdn_exits": list(addresses) if private else exits, "private": private,
            "uplink": uplink if private or cidr is None else None,
            # Each exit node of a site without public sends egress out of
            # its own uplink (#1252), as a private site's nodes do.
            "entry_snat": not private and cidr is None and node in exits,
            "no_public": not private and cidr is None,
            "protected": protected, "entries": entries,
            # The first exit node holds the public address and terminates ingress.
            "public": {"interface": f'{site["underlay_interface"]}.{int(site["public"]["vlan"])}',
                       "cidr": str(cidr), "address": str(cidr.ip),
                       "gateway": str(ipaddress.IPv4Address(site["public"]["gateway"]))}
            if cidr is not None and node == exits[0] else None,
            "ipv6": site_ipv6(site)}


def rendered_tenant_host(layout):
    """The tenant-host table text for this node's layout, as install writes it."""
    return tenant_host_nft(underlay_rules(layout["interface"], layout["address"], layout["peers"], layout["peer_macs"]),
                           ipv6=bool(layout["ipv6"]), mtu6=layout["ipv6"]["mtu"] if layout["ipv6"] else 1420,
                           private=layout["private"])


def check_underlay(interface, address, node):
    found = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", interface))
    if not any(a.get("local") == address for i in found for a in i.get("addr_info", [])):
        raise SystemExit(f"{address} is not on {interface}: this is not {node} of this site")


def mark(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()


def run(*args):
    p = subprocess.run(args, check=True, text=True, capture_output=True)
    return p.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, default=Path("/etc/carrel/site.json"),
                        help="Site file shared by every node (sites/<site>/cluster.json)")
    args = parser.parse_args()
    node = socket.gethostname().split(".")[0]
    site = json.loads(args.site.read_text())
    layout = site_layout(node, site)
    if layout["no_public"] and Path("/etc/network/interfaces.d/carrel-public").exists():
        # Its VLAN, routing rules and bound addresses would outlive it, and
        # tenant egress would keep leaving through them (#1252).
        raise SystemExit("this node held the site's public address: a site cannot drop public in place; reinstall the node")
    address = layout["address"]
    # Checked before anything changes: a file every node needs that only one
    # node holds fails each machine placed elsewhere (#569 M10).
    for name in fetch_storages(site):
        storage = json.loads(run("pvesh", "get", f"/storage/{name}", "--output-format", "json"))
        if len(site["nodes"]) > 1 and not storage.get("shared"):
            raise SystemExit(f"storage {name} holds ISOs or imports but is not shared")
    # The hostname alone could match another machine, such as an older host
    # with the same name (issue #48): the site's address must be here.
    check_underlay(layout["interface"], address, node)
    peers = ",".join(layout.get("all", [address]))
    exits = ",".join(layout["sdn_exits"])
    # PVE's SDN regeneration hook requires dnsmasq@.service; carrel's private
    # network DHCP also runs dnsmasq, in its own namespace.
    run("systemctl", "mask", "dnsmasq.service")
    # A blank host has none of these (#569): PVE's EVPN controller needs frr
    # and frr-pythontools, the nftables firewall below is proxmox-firewall,
    # and the service host's flows need conntrack (#242).
    run("apt-get", "install", "-y", "dnsmasq", "wireguard-tools", "frr", "frr-pythontools",
        "proxmox-firewall", "conntrack")
    run("systemctl", "enable", "--now", "frr")
    # A change made before a failed run is still owed its apply (issue #48):
    # the marker survives the failure, and the rerun applies.
    pending = Path("/var/lib/carrel/sdn-pending")
    sdn_changed = pending.exists()
    zone_exit_args = ["--exitnodes", exits, "--exitnodes-local-routing", "1"] if exits else []
    for path, key, ident, args in [
        ("controllers", "controller", "carrel", ["--type", "evpn", "--asn", str(site.get("evpn_asn", 65009)), "--peers", peers]),
        (
            "zones",
            "zone",
            "tenants",
            [
                "--type",
                "evpn",
                "--controller",
                "carrel",
                "--vrf-vxlan",
                str(site.get("vrf_vxlan", 99999)),
                "--mtu",
                "1450",
                *zone_exit_args,
                "--advertise-subnets",
                "1",
            ],
        ),
        ("zones", "zone", "private", ["--type", "vxlan", "--peers", peers, "--mtu", "1450"]),
    ]:
        objects = json.loads(run("pvesh", "get", "/cluster/sdn/" + path, "--output-format", "json"))
        current = next((x for x in objects if x[key] == ident), None)
        if current is None:
            mark(pending)
            run("pvesh", "create", "/cluster/sdn/" + path, "--" + key, ident, *args)
            sdn_changed = True
        else:
            # Joining a node changes peers and exit nodes; keep the rest as created.
            wanted = {"peers": peers} if "--peers" in args else {}
            if "--exitnodes" in args:
                wanted["exitnodes"] = exits
            stale = [f for f, v in wanted.items() if ",".join(sorted(str(current.get(f, "")).split(","))) != ",".join(sorted(v.split(",")))]
            if stale:
                mark(pending)
                run("pvesh", "set", f"/cluster/sdn/{path}/{ident}", *[x for f in stale for x in ("--" + f, wanted[f])])
                sdn_changed = True
    Path("/etc/carrel").mkdir(exist_ok=True)
    Path("/var/lib/carrel").mkdir(exist_ok=True)
    # Keep keys this installer does not own, such as storage.
    node_config = Path("/etc/carrel/node.json")
    config = json.loads(node_config.read_text()) if node_config.exists() else {}
    config.update(
        {
            "protected_addresses": layout["protected"],
            # The public HTTPS entry (PLAN 6.4 hairpin): carrel and lab sites live there.
            "public_entries": layout["entries"],
        }
    )
    node_config.write_text(json.dumps(config))
    # A separate owned table, never a flush of Proxmox/staging/edge rules.
    Path("/etc/carrel/tenant-host.nft").write_text(rendered_tenant_host(layout))
    if layout["private"] or layout["entry_snat"]:
        # The uplink is the site file's, else the interface of the default route.
        uplink = layout["uplink"] or json.loads(run("ip", "-j", "route", "show", "default"))[0]["dev"]
        if layout["private"]:
            snat = private_snat_nft(uplink)
        else:
            # The uplink's networks and the underlay's, which may be another interface.
            networks = [str(ipaddress.IPv4Interface(f'{a["local"]}/{a["prefixlen"]}').network)
                        for dev in sorted({uplink, layout["interface"]})
                        for i in json.loads(run("ip", "-j", "-4", "address", "show", "dev", dev))
                        for a in i.get("addr_info", [])]
            snat = entry_snat_nft(uplink, networks)
        Path("/etc/carrel/snat.nft").write_text(snat)
        run("nft", "-c", "-f", "/etc/carrel/snat.nft")
        run("nft", "-f", "/etc/carrel/snat.nft")
        Path("/etc/systemd/system/carrel-snat.service").write_text("""[Unit]
Description=Carrel private site egress
After=network.target
Before=pve-guests.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/snat.nft
ExecReload=/usr/sbin/nft -f /etc/carrel/snat.nft
[Install]
WantedBy=multi-user.target
""")
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "carrel-snat")
    if layout["private"]:
        Path(RESOLVER_CONF).write_text(private_resolver_conf())
        Path(PRIVATE_HOSTS).touch()
        run("dnsmasq", "--test", f"--conf-file={RESOLVER_CONF}")
        Path("/etc/systemd/system/carrel-resolver.service").write_text(RESOLVER_UNIT)
    public = layout.get("public")
    if public:
        # Load the protection before the address exists, at boot and now.
        Path("/etc/carrel/public.nft").write_text(public_nft(public["interface"], public["address"]))
        run("nft", "-c", "-f", "/etc/carrel/public.nft")
        run("nft", "-f", "/etc/carrel/public.nft")
        Path("/etc/systemd/system/carrel-public.service").write_text("""[Unit]
Description=Carrel public address protection
DefaultDependencies=no
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/public.nft
ExecReload=/usr/sbin/nft -f /etc/carrel/public.nft
[Install]
WantedBy=multi-user.target
""")
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "carrel-public")
        Path("/etc/network/interfaces.d/carrel-public").write_text(
            public_interface(public["interface"], public["cidr"], public["gateway"], public["address"])
        )
        run("ifup", public["interface"])
        # ifup skips post-up on an interface already up: a rule added since
        # the last boot is applied here too.
        for rule in public_rules(public["address"]):
            # Only a missing one: deleting a present rule would leave a gap.
            priority = rule.rsplit(" ", 1)[1]
            subprocess.run(["sh", "-c", f"ip rule list priority {priority} | grep -q . || ip rule add {rule}"], check=True)
    # IPv6 forwarding is global in Linux. It is never in sysctl.d, which runs
    # before any firewall at boot: carrel-tenant-host turns it on only after
    # carrel_tenant_host, which limits it to the tenant VRF, has loaded, and
    # a failed load leaves it off.
    forward6 = ("ExecStartPost=/usr/sbin/sysctl -w net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.forwarding=1\n"
                if layout["ipv6"] else "")
    # Marks that this installer may have turned IPv6 forwarding on. Written
    # before the unit that can turn it on, and kept until forwarding is off
    # again, so an interrupted run or removal is finished by the rerun.
    forward6_mark = Path("/etc/carrel/ipv6-forwarding")
    if layout["ipv6"]:
        mark(forward6_mark)
    Path("/etc/systemd/system/carrel-tenant-host.service").write_text(f"""[Unit]
Description=Carrel tenant host and underlay protection
After=network.target
Before=pve-guests.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/tenant-host.nft
{forward6}ExecReload=/usr/sbin/nft -f /etc/carrel/tenant-host.nft
[Install]
WantedBy=multi-user.target
""")
    if layout["ipv6"]:
        run("nft", "-c", "-f", "/etc/carrel/tenant-host.nft")
        run("nft", "-f", "/etc/carrel/tenant-host.nft")
        run("sysctl", "-w", "net.ipv6.conf.all.forwarding=1", "net.ipv6.conf.default.forwarding=1")
    elif forward6_mark.exists():
        # The site dropped its ipv6 block: forwarding off before the IPv6 rules go.
        run("sysctl", "-w", "net.ipv6.conf.all.forwarding=0", "net.ipv6.conf.default.forwarding=0")
        forward6_mark.unlink()
    Path("/etc/sysctl.d/91-carrel-tenants.conf").write_text(
        "net.ipv4.ip_forward=1\nnet.ipv4.udp_l3mdev_accept=1\nnet.ipv4.conf.default.rp_filter=0\n"
        # The resolver and the readiness relay take TCP from the tenant VRF
        # on a private node; carrel_tenant_host limits what (#1115).
        + ("net.ipv4.tcp_l3mdev_accept=1\n" if layout["private"] else "")
    )
    PVE_FIREWALL_SYSCTL.write_text(
        "# Written by carrel: replaces Proxmox's all.rp_filter = 2, see install-network.py\n"
        "net.ipv4.conf.all.rp_filter=0\n"
    )
    # An exit node sends ICMP errors to a lab guest on another node from the
    # anycast gateway address (10.200.N.1), which that node holds too, so it
    # drops them as martians: path MTU discovery to a site breaks (#1202).
    # Only the L3VNI VXLAN port sits on vrfbr_tenants, so only underlay peers
    # reach it; a host that can forge a peer there could already inject any
    # tenant frame (PLAN 6.3).
    # systemd-sysctl applies these keys whenever the bridge appears.
    VRF_BRIDGE_SYSCTL.write_text(
        "net.ipv4.conf.vrfbr_tenants.rp_filter=0\nnet.ipv4.conf.vrfbr_tenants.accept_local=1\n"
    )
    Path("/etc/network/if-up.d/carrel-vrf").write_text(
        '#!/bin/sh\n[ "$IFACE" = xvrfp_tenants ] || exit 0\nip route replace vrf vrf_tenants default via 10.255.255.1 dev xvrfp_tenants\n'
    )
    Path("/etc/network/if-up.d/carrel-vrf").chmod(0o755)
    Path("/etc/systemd/system/carrel-conntrack.service").write_text("""[Unit]
Description=Carrel cross-VRF connection tracking
After=network.target
Before=pve-guests.service
ConditionPathExists=/etc/carrel/conntrack.nft
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/conntrack.nft
[Install]
WantedBy=multi-user.target
""")
    run("sysctl", "-p", "/etc/sysctl.d/91-carrel-tenants.conf", str(PVE_FIREWALL_SYSCTL))
    firewall = Path("/etc/pve/firewall/cluster.fw")
    if not firewall.exists():
        firewall.write_text("[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\npolicy_out: ACCEPT\n")
    run("pvesh", "set", f"/nodes/{node}/firewall/options", "--nftables", "1")
    run("systemctl", "daemon-reload")
    run("nft", "-c", "-f", "/etc/carrel/tenant-host.nft")
    if sdn_changed:
        run("pvesh", "set", "/cluster/sdn")
        pending.unlink(missing_ok=True)
    if Path("/proc/sys/net/ipv4/conf/vrfbr_tenants").exists():
        run("sysctl", "-p", str(VRF_BRIDGE_SYSCTL))
    run(
        "systemctl",
        "enable",
        "--now",
        "proxmox-firewall",
        "carrel-tenant-host",
        "carrel-conntrack",
    )
    # enable --now leaves an already active oneshot unit with its old rules.
    run("systemctl", "reload", "carrel-tenant-host")
    if layout["private"]:
        # After carrel_tenant_host, which admits the guests' queries (#1113).
        run("systemctl", "enable", "carrel-resolver")
        run("systemctl", "restart", "carrel-resolver")
    storage = json.loads(run("pvesh", "get", "/storage/local", "--output-format", "json"))
    content = set(storage["content"].split(","))
    wanted = local_content(site, content)
    if wanted != content:
        run("pvesm", "set", "local", "--content", ",".join(sorted(wanted)))
    print(json.dumps({"node": node, "zones": ["tenants", "private"], "firewall": "nftables",
                      "peers": layout["peers"], "exit_nodes": layout["exit_nodes"],
                      "public": (public or {}).get("cidr")}))


if __name__ == "__main__":
    main()
