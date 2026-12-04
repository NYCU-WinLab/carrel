"""The site frag-needed rules on real WireGuard, in network namespaces (#1348).

The node's `site_nft` table is loaded into a gateway namespace that holds a real
`wg-sites` interface with one WireGuard peer per site (AllowedIPs as on an exit
node), a lab namespace behind it and an edge namespace that does the public
DNAT and SNAT to SITE_ENTRY. Forged and genuine ICMP fragmentation-needed
packets are sent with raw sockets and the receiving namespace reports what
arrived.

Needs root or passwordless sudo, `ip`, `wg` and `nft` on Linux; skipped
otherwise. Not modelled: the tenant VRF and conntrack zones of a real node.
"""

import importlib.util
import os
import shutil
import socket
import struct
import subprocess
import sys
import textwrap
import time
import uuid
from pathlib import Path

import pytest

ROOT = [] if os.geteuid() == 0 else ["sudo", "-n"]
SBIN = os.environ.get("PATH", "") + ":/usr/sbin:/sbin"
NFT = shutil.which("nft", path=SBIN) or "nft"


def _usable():
    if sys.platform != "linux" or not all(shutil.which(t, path=SBIN) for t in ("ip", "wg", "nft")):
        return False
    try:
        return (
            subprocess.run(
                [*ROOT, "ip", "netns", "add", f"carrel-probe-{os.getpid()}"],
                capture_output=True,
                check=False,
            ).returncode
            == 0
            and subprocess.run(
                [*ROOT, "ip", "netns", "delete", f"carrel-probe-{os.getpid()}"],
                capture_output=True,
                check=False,
            ).returncode
            == 0
        )
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not _usable(), reason="needs root or sudo with ip, wg and nft")

TENANT_A, TENANT_B = 3, 4  # sites 11 and 12
LAB_HOST = "10.200.3.20"  # tenant 3's machine, a DNAT target of site 11
JUMP = "10.200.0.4"
ENTRY = "10.200.0.5"  # SITE_ENTRY
SITE_A_HOST, SITE_A_ENTRY = "10.11.3.5", "10.11.3.10"
SITE_B_HOST = "10.12.4.5"
CLIENT, PUB, ROUTER = "198.51.100.9", "198.51.100.1", "198.51.100.254"
SNIFF = textwrap.dedent(
    """
    import socket, sys, time
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(0.2)
    print("ready", flush=True)
    end = time.time() + float(sys.argv[1])
    while time.time() < end:
        try:
            data, (src, _) = s.recvfrom(2048)
        except socket.timeout:
            continue
        ihl = (data[0] & 15) * 4
        if data[ihl] == 3 and data[ihl + 1] == 4:
            print("frag-needed from", src, flush=True)
    """
)


def run(*cmd, ns=None, check=True):
    argv = [*ROOT, *(["ip", "netns", "exec", ns] if ns else []), *cmd]
    done = subprocess.run(argv, capture_output=True, text=True, check=False)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {done.stderr.strip()}")
    return done


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ip_header(src, dst, proto, payload_len):
    head = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + payload_len,
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:]


def frag_needed(src, dst, flow_src, flow_dst, sport, dport):
    """An ICMP fragmentation-needed from src to dst about a TCP packet
    flow_src:sport -> flow_dst:dport, the packet that was too big."""
    inner = ip_header(flow_src, flow_dst, 6, 8) + struct.pack("!HHI", sport, dport, 1)
    icmp = struct.pack("!BBHHH", 3, 4, 0, 0, 1280) + inner
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    return ip_header(src, dst, 1, len(icmp)) + icmp


SEND = textwrap.dedent(
    """
    import socket, sys
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(bytes.fromhex(sys.argv[1]), (sys.argv[2], 0))
    """
)

HOLD = textwrap.dedent(
    """
    import socket, sys
    s = socket.socket()
    s.bind((sys.argv[1], 0))
    s.connect((sys.argv[2], int(sys.argv[3])))
    print(s.getsockname()[1], flush=True)
    sys.stdin.read()
    """
)

LISTEN = textwrap.dedent(
    """
    import socket, sys
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[1], int(sys.argv[2])))
    s.listen()
    print("ready", flush=True)
    conns = []
    while True:
        conns.append(s.accept()[0])
    """
)


def spawn(ns, code, *args):
    argv = [*ROOT, "ip", "netns", "exec", ns, sys.executable, "-I", "-c", code, *args]
    return subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )


def sniff(ns, seconds=2):
    p = spawn(ns, SNIFF, str(seconds))
    first = p.stdout.readline().strip()
    assert first == "ready", first + p.stdout.read()
    return p


def heard(p):
    out, _ = p.communicate(timeout=15)
    return out.count("frag-needed")


def send(ns, packet):
    run(sys.executable, "-I", "-c", SEND, packet.hex(), socket.inet_ntoa(packet[16:20]), ns=ns)


def load_node_agent():
    path = Path(__file__).parents[1] / "scripts" / "node-agent.py"
    spec = importlib.util.spec_from_file_location("node_agent_netns", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Net:
    def __init__(self):
        self.tag = uuid.uuid4().hex[:6]
        self.names = {n: f"c{self.tag}{n}" for n in ("gw", "lab", "sa", "sb", "edge", "pub")}
        self.procs = []

    def ns(self, name):
        return self.names[name]

    def sh(self, name, cmd):
        run("sh", "-ec", cmd, ns=self.ns(name))

    def link(self, a, b, addr_a, addr_b, tag):
        va, vb = f"{tag}{self.tag}a", f"{tag}{self.tag}b"
        run("ip", "link", "add", va, "type", "veth", "peer", "name", vb)
        for name, dev, addr in ((a, va, addr_a), (b, vb, addr_b)):
            run("ip", "link", "set", dev, "netns", self.ns(name))
            self.sh(name, f"ip addr add {addr} dev {dev}; ip link set {dev} up")
        return va, vb

    def build(self, rules):
        for ns in self.names.values():
            run("ip", "netns", "add", ns)
            run(
                "sh",
                "-c",
                "ip link set lo up; sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0",
                ns=ns,
            )
        self.link("gw", "lab", "10.200.255.1/30", "10.200.255.2/30", "l")
        self.sh(
            "lab",
            f"ip addr add {LAB_HOST}/32 dev lo; ip addr add {JUMP}/32 dev lo; ip addr add {ENTRY}/32 dev lo; ip route add default via 10.200.255.1",
        )
        self.sh("gw", f"ip route add {LAB_HOST}/32 via 10.200.255.2; ip route add {JUMP}/32 via 10.200.255.2")
        self.link("gw", "edge", "10.200.254.2/30", "10.200.254.1/30", "e")
        self.sh("gw", "ip route add 10.200.0.5/32 via 10.200.254.1")
        self.link("edge", "pub", f"{PUB}/24", f"{CLIENT}/24", "p")
        self.sh("pub", f"ip route add default via {PUB}")
        self.sh("edge", "ip route add 10.11.3.0/24 via 10.200.254.2")
        # The exit node's public rule (ports_nft): a public flow to a site
        # machine takes SITE_ENTRY as its source.
        subprocess.run(
            [*ROOT, "ip", "netns", "exec", self.ns("edge"), NFT, "-f", "-"],
            input=f"""table ip nat {{
 chain pre {{ type nat hook prerouting priority dstnat; ip daddr {PUB} tcp dport 8022 dnat to {SITE_A_ENTRY}:80; }}
 chain post {{ type nat hook postrouting priority srcnat; ct status dnat ip daddr 10.11.3.0/24 snat to {ENTRY}; }}
}}
""",
            text=True,
            check=True,
        )
        # Underlay and WireGuard: one gateway interface, one peer per site.
        keys = {}
        for who in ("gw", "sa", "sb"):
            private = run("wg", "genkey").stdout.strip()
            public = subprocess.run(
                ["wg", "pubkey"], input=private, capture_output=True, text=True, check=True
            ).stdout.strip()
            keys[who] = (private, public)
        for i, (site, octet, third, host_addrs) in enumerate(
            (("sa", 11, 3, (SITE_A_HOST, SITE_A_ENTRY)), ("sb", 12, 4, (SITE_B_HOST,))), start=1
        ):
            self.link("gw", site, f"172.31.{i}.1/30", f"172.31.{i}.2/30", f"u{i}")
            self.sh(
                site,
                f"ip link add wg0 type wireguard; printf %s {keys[site][0]} | wg set wg0 private-key /dev/stdin"
                f" peer {keys['gw'][1]} allowed-ips 10.200.0.0/16 endpoint 172.31.{i}.1:31300 persistent-keepalive 1;"
                f"ip addr add 10.{octet}.{third}.1/24 dev wg0; ip link set wg0 up mtu 1380; ip route add 10.200.0.0/16 dev wg0;"
                + "".join(f"ip addr add {a}/32 dev lo;" for a in host_addrs),
            )
        peers = " ".join(
            f"peer {keys[s][1]} allowed-ips 10.{o}.{t}.0/24"
            for s, o, t in (("sa", 11, TENANT_A), ("sb", 12, TENANT_B))
        )
        # The table loads before the interface comes up, as on a node.
        self.sh("gw", "ip link add wg-sites type wireguard")
        subprocess.run(
            [*ROOT, "ip", "netns", "exec", self.ns("gw"), NFT, "-f", "-"], input=rules, text=True, check=True
        )
        self.sh(
            "gw",
            f"printf %s {keys['gw'][0]} | wg set wg-sites private-key /dev/stdin; wg set wg-sites listen-port 31300 {peers};"
            "ip addr add 10.200.0.1/32 dev wg-sites; ip link set wg-sites up mtu 1380;"
            "ip route add 10.11.3.0/24 dev wg-sites; ip route add 10.12.4.0/24 dev wg-sites",
        )
        # Wait for both handshakes (the site table drops a ping).
        for _ in range(40):
            shaken = run("wg", "show", "wg-sites", "latest-handshakes", ns=self.ns("gw")).stdout.split()[1::2]
            if len(shaken) == 2 and all(t != "0" for t in shaken):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("a site tunnel did not come up")

    def close(self):
        for p in self.procs:
            try:
                p.stdin.close()
            except OSError:
                pass
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for ns in self.names.values():
            run("ip", "netns", "delete", ns, check=False)

    def keep(self, ns, code, *args):
        p = spawn(self.ns(ns), code, *args)
        self.procs.append(p)
        return p


@pytest.fixture(scope="module")
def net():
    module = load_node_agent()
    star = [
        {
            "octet": 11,
            "tenant_n": TENANT_A,
            "network_access": "tenant",
            "dnat": [{"ip": LAB_HOST, "proto": "tcp", "port": 8080}],
            "entries": [{"ip": SITE_A_ENTRY, "proto": "tcp", "port": 80, "source": module.SITE_ENTRY}],
        },
        {"octet": 12, "tenant_n": TENANT_B, "network_access": "tenant"},
    ]
    assert module.SITE_ENTRY == ENTRY and module.SITE_JUMP == JUMP
    n = Net()
    try:
        n.build(module.site_nft(star))
        yield n
    finally:
        n.close()


def lab_flow(net):
    """Site 11's machine opens a TCP flow to its owner's lab machine."""
    listener = net.keep("lab", LISTEN, LAB_HOST, "8080")
    assert listener.stdout.readline().strip() == "ready"
    holder = net.keep("sa", HOLD, SITE_A_HOST, LAB_HOST, "8080")
    return int(holder.stdout.readline())


def test_a_site_cannot_send_with_another_sites_source(net):
    # Item 1 of #1348: the outer `ip saddr {own}` binding leans on WireGuard
    # AllowedIPs. Site 12 sends with site 11's address on the real interface:
    # the gateway drops it before netfilter, so nothing reaches the lab.
    probe = sniff(net.ns("lab"))
    send(net.ns("sb"), frag_needed(SITE_A_HOST, LAB_HOST, SITE_A_HOST, LAB_HOST, 1, 8080))
    assert heard(probe) == 0


def test_forged_frag_needed_naming_another_sites_flow_is_dropped(net):
    # Item 3 of #1348: two sites on one wg-sites; site 12 forges a
    # frag-needed, with its own source, naming site 11's flow into the lab.
    port = lab_flow(net)
    # Control: site 11 itself may send one about its own flow.
    probe = sniff(net.ns("lab"))
    send(net.ns("sa"), frag_needed(SITE_A_HOST, LAB_HOST, LAB_HOST, SITE_A_HOST, 8080, port))
    assert heard(probe) == 1
    probe = sniff(net.ns("lab"))
    send(net.ns("sb"), frag_needed(SITE_B_HOST, LAB_HOST, LAB_HOST, SITE_A_HOST, 8080, port))
    assert heard(probe) == 0


def test_frag_needed_for_a_public_entry_flow_reaches_the_site(net):
    # Item 2 of #1348: a flow from the public internet to a site machine takes
    # SITE_ENTRY as its source on the exit node. A router on the public path
    # sends the error to the exit node, which translates it and forwards it
    # into the site; the egress rule must still pass it.
    server = net.keep("sa", LISTEN, SITE_A_ENTRY, "80")
    assert server.stdout.readline().strip() == "ready"
    holder = net.keep("pub", HOLD, CLIENT, PUB, "8022")
    port = int(holder.stdout.readline())
    # The server's reply was too big for the router's link: it tells the
    # exit node's public address, naming the packet the server sent.
    probe = sniff(net.ns("sa"))
    send(net.ns("pub"), frag_needed(ROUTER, PUB, PUB, CLIENT, 8022, port))
    assert heard(probe) == 1
