#!/usr/bin/env python3
"""Root node adapter, exposed only as an SSH forced command.

One bounded JSON request on stdin; no shell, arbitrary paths, guest exec or PVE
passthrough operations. Only tagged carrel tenant VMIDs may be changed. The
control plane owns authorization and quotas; this boundary owns host integrity.
"""

import contextlib
import errno
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

STATE = Path("/var/lib/carrel")
NODE = socket.gethostname().split(".")[0]
CONFIG = Path("/etc/carrel/node.json")
STORAGE_CONFIG = Path("/etc/pve/storage.cfg")
PVE_NODES = Path("/etc/pve/nodes")
SITE = Path("/etc/carrel/site.json")
# Cluster-wide and root-only: every node reads the same token (configure-reader.py).
READER = Path("/etc/pve/priv/carrel-reader.json")
PVE_CA = "/etc/pve/pve-root-ca.pem"
# Platform CT templates (PLAN 7.1), pinned to the sha512 in Proxmox's signed
# appliance index. On a shared storage one rewritten file would reach every
# new CT of every node, so each use checks it.
CT_TEMPLATES = {
    "debian-13": ("debian-13-standard_13.6-1_amd64.tar.zst", "4c0c27ca6ceab5ef0b84db57825a00f26157ef1854bafe97297813e1cbe8ecb8cc9c453cab6b3b0efe1ba193a50c47ece1e41d950e411b8730b835b71e9e754b"),
    "ubuntu-24.04": ("ubuntu-24.04-standard_24.04-2_amd64.tar.zst", "45c2978e6b97fe292ada95fe06834276015e5739a594db4de2fdfd830fa0c37942e8ae118fc1e32ffd9154b3f9378b592738b668ea3957db41f2907b86f219de"),
}


def storage_id():
    # One guest storage id per site (PLAN 8.2), a ZFS pool or an LVM thin pool.
    value = json.loads(CONFIG.read_text()).get("storage")
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", value):
        raise ValueError("invalid storage id")
    return value


def storage_entry(storage, text=None):
    # Parse storage.cfg directly: pvesh would load every PVE module.
    found = None
    for line in (STORAGE_CONFIG.read_text() if text is None else text).splitlines():
        if line and not line[0].isspace():
            if found is not None:
                break
            kind, _, name = line.partition(":")
            if name.strip() == storage:
                found = {"type": kind.strip()}
        elif found is not None and line.strip():
            key, value = (line.split(None, 1) + [""])[:2]
            found[key] = value.strip()
    return found


# The kinds of storage a site may keep guests on (#993): a ZFS pool, or an
# LVM thin pool, which the Proxmox installer makes on a disk without ZFS.
GUEST_STORAGE_TYPES = ("zfspool", "lvmthin")


def storage_definition(storage, text=None):
    found = storage_entry(storage, text)
    if found is None or found["type"] not in GUEST_STORAGE_TYPES:
        raise ValueError("guest storage must be a ZFS pool or an LVM thin pool")
    return found


def thin_metadata_fraction(definition):
    # A thin pool stops writing to every disk once its metadata is full, well
    # before its data is: admission reads both (capacity.go).
    pool = json.loads(run("lvs", "--reportformat", "json", "-o", "metadata_percent",
                          f"{definition['vgname']}/{definition['thinpool']}", timeout=30))
    # LVM leaves the field blank when it cannot read the pool's status: an
    # unknown reading counts as full, so admission stops growth until it returns.
    # The second value says whether the reading is real, so the control plane
    # can tell an unreadable pool from a full one.
    try:
        percent = float(pool["report"][0]["lv"][0]["metadata_percent"])
    except (KeyError, IndexError, TypeError, ValueError):
        return 1.0, False
    if 0 <= percent <= 100:
        return percent / 100, True
    return 1.0, False


def thin_snapshots(definition):
    # Proxmox lists vm- and base- volumes but not the snap_ LVs of a thin
    # pool, so a snapshot made outside Carrel is in no count (#1026). The
    # control plane counts the ones it has no record of.
    out = json.loads(run("lvs", "--reportformat", "json", "--units", "b", "--nosuffix",
                         "-o", "lv_name,lv_size", "-S", f"pool_lv={definition['thinpool']}",
                         definition["vgname"], timeout=30))
    found = []
    for lv in out["report"][0]["lv"]:
        match = re.fullmatch(r"snap_(?:vm|base)-([0-9]+)-disk-[0-9]+_(.+)", lv["lv_name"])
        if match:
            found.append({"vmid": int(match[1]), "name": match[2], "bytes": int(float(lv["lv_size"]))})
    return found


def unmeasured_usage(machines):
    # Thin snapshots share blocks with their disk, and only a dump of the
    # pool's metadata tells which are a snapshot's alone. Without a sample
    # the snapshot quota counts each snapshot at the size of its disk.
    now = time.time()
    return [{"tenant_n": n, "sampled_at": now, "available": False,
             "retained_snapshot_bytes": 0, "unique_total_bytes": 0,
             "accounting": "lvmthin_unmeasured"} for n in sorted({m["tenant_n"] for m in machines})]


class StorageUnavailable(RuntimeError):
    pass


def content_storage(kind):
    # The site file names one storage per file kind (issue #92), "local" when
    # it names none; B09 keeps them once per site on its shared NFS storage.
    value = (json.loads(SITE.read_text()) if SITE.exists() else {}).get("content_storage", {}).get(kind, "local")
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", value):
        raise ValueError("invalid content storage id")
    return value


def ct_template(image):
    name, digest = CT_TEMPLATES[image]
    storage = content_storage("vztmpl")
    entry = storage_entry(storage)
    if entry is None or entry["type"] not in ("dir", "nfs", "cifs") or "path" not in entry:
        raise ValueError("CT template storage must be a directory storage")
    # A hard NFS mount waits for its server forever: read in a child with a
    # deadline, before anything is created.
    try:
        found = run("sha512sum", Path(entry["path"]) / "template" / "cache" / name, timeout=60).split()[0]
    except (CommandFailure, subprocess.TimeoutExpired) as e:
        raise StorageUnavailable(f"CT template {name} missing or {storage} unreachable") from e
    if found != digest:
        raise ValueError("CT template checksum mismatch")
    return f"{storage}:vztmpl/{name}"


_reader = None


def pve_get(resource, **params):
    """Read the local PVE API over HTTPS with the read-only token.

    One connection per adapter run; a pvesh start costs about a second per read.
    Writes stay with pvesh as root. Never fall back after a read failure: stale
    or ACL-filtered inventories must not authorize allocations.
    """
    global _reader
    if _reader is None:
        context = ssl.create_default_context(cafile=PVE_CA)
        # The PVE root CA has no keyUsage extension, which strict X.509 rejects.
        # The chain and the node name are still verified.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        connection = http.client.HTTPSConnection(NODE, 8006, context=context, timeout=60)
        _reader = connection, json.loads(READER.read_text())["authorization"]
    connection, authorization = _reader
    query = "?" + urllib.parse.urlencode(params) if params else ""
    for retry in (False, True):
        try:
            connection.request("GET", "/api2/json" + resource + query, headers={"Authorization": authorization})
            response = connection.getresponse()
            body = response.read(16 << 20)
            break
        except ConnectionError:
            # pveproxy closes a connection idle for 5 s, as it is after a slow
            # write. A GET is safe to send again; close() makes the next one reconnect.
            connection.close()
            if retry:
                raise
    if response.status != 200:
        raise CommandFailure(f"PVE GET returned HTTP {response.status}")
    data = json.loads(body).get("data")
    if data is None:
        raise CommandFailure("missing PVE observation")
    return data


RELEASE = Path("/usr/local/lib/carrel/release.json")


def programs_info():
    """The release these node programs came from, and this file's own digest (#555)."""
    try:
        release = json.loads(RELEASE.read_text())
    except (OSError, ValueError):
        release = {}
    if not isinstance(release, dict):
        release = {}
    digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    # A copy cut off between this file and the record leaves new programs
    # under an old record; the digest shows it.
    recorded = release.get("sha256") if isinstance(release.get("sha256"), dict) else {}
    return {"version": release.get("version"), "node_agent_sha256": digest,
            "intact": recorded.get("node-agent.py") == digest}


def service_states():
    """The state of the Proxmox services a node needs to report guests and enforce rules (#879).

    A unit that failed on a dependency at boot stays failed after the dependency
    is started by hand, and pvesh then answers "unknown" for every guest."""
    units = ["pve-cluster", "pvestatd", "pve-firewall"]
    if Path("/etc/pve/corosync.conf").exists():
        units.append("corosync")
    states = {}
    for unit in units + ["proxmox-firewall"]:
        try:
            if unit == "proxmox-firewall":
                # Only the nftables backend runs it; a node without it is not wrong.
                enabled = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True, timeout=10, check=False)
                if enabled.stdout.strip() != "enabled":
                    continue
            p = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=10, check=False)
            states[unit] = p.stdout.strip() or "unknown"
        except (OSError, subprocess.SubprocessError):
            states[unit] = "unknown"
    return states


def inventory_read(storage):
    # The token sees every volume only with Datastore.Allocate on the storage;
    # PVEAuditor alone silently omits volumes. Refuse incomplete authority.
    path = "/storage/" + storage
    authority = pve_get("/access/permissions", path=path).get(path, {})
    if authority.get("Datastore.Audit") != 1 or authority.get("Datastore.Allocate") != 1:
        raise RuntimeError("storage inventory authority is incomplete")
    # An ACL-filtered /cluster/resources would list fewer guests, and a sweep
    # reads a missing guest as gone. Refuse a token that cannot audit every VM.
    if pve_get("/access/permissions", path="/vms").get("/vms", {}).get("VM.Audit") != 1:
        raise RuntimeError("guest inventory authority is incomplete")
    return {
        "volumes": pve_get(f"/nodes/{NODE}{path}/content"),
        "resources": pve_get("/cluster/resources"),
        "storage": pve_get(f"/nodes/{NODE}{path}/status"),
        "status": pve_get(f"/nodes/{NODE}/status"),
        "services": service_states(),
    }


def report_base(m):
    """Where a guest of a private site reports: its own gateway, where the
    site's agent relays it (#1099). A lab guest keeps the control plane."""
    base = m.get("report_base")
    if base is None:
        return {}
    if not isinstance(base, str) or not re.fullmatch(r"http://10\.([1-9]|[1-9][0-9])\.([1-9][0-9]?|1[0-9][0-9]|2[0-4][0-9]|25[0-4])\.1:8080", base):
        raise ValueError("invalid report base")
    return {"report_base": base}


def owner_site_prefixes(state, n):
    """The /24s of tenant n's private sites that admit its lab /24, from the
    lab state's site_peers. A malformed entry is skipped, never trusted."""
    lab = f"10.200.{n}.0/24"
    out = []
    for p in state.get("site_peers") or []:
        if not isinstance(p, dict) or p.get("owner_lab_prefix") != lab or p.get("network_access") != "tenant":
            continue
        try:
            net = ipaddress.IPv4Network(p.get("prefix"))
        except (ValueError, TypeError):
            continue
        if net.prefixlen == 24 and net.subnet_of(ipaddress.IPv4Network("10.0.0.0/8")) and not net.subnet_of(
            ipaddress.IPv4Network("10.200.0.0/16")
        ):
            out.append(str(net))
    return sorted(set(out))


def probe_ssh(m):
    """Whether a guest's SSH answers, dialed from this node inside the tenant
    VRF: a private site's guests are behind its owner's NAT (#1099)."""
    if not isinstance(m, dict):
        raise TypeError("invalid machine")
    integer(m.get("vmid"), 10000, 99999)
    ip = ipaddress.IPv4Address(m.get("ip"))
    if ip not in ipaddress.IPv4Network("10.0.0.0/8") or ip in ipaddress.IPv4Network("10.200.0.0/16"):
        raise ValueError("invalid address")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"vrf_tenants")
            s.settimeout(3)
            s.connect((str(ip), 22))
            return {"open": s.recv(4).startswith(b"SSH-")}
    except OSError:
        return {"open": False}


def vmids_present(vmids):
    # A per-VM ACL can hide a guest from /cluster/resources while the parent-path
    # VM.Audit check passes. /etc/pve is cluster-wide and not ACL-filtered.
    if not isinstance(vmids, list) or len(vmids) > 1000:
        raise ValueError("invalid VMIDs")
    wanted = {integer(v, 10000, 99999) for v in vmids}
    # An unmounted pmxcfs or an unreadable directory must fail, not read as "absent".
    if not (PVE_NODES / NODE).is_dir():
        raise RuntimeError(f"{PVE_NODES / NODE} is not readable")
    # A guest migrating between nodes can be renamed after one directory was
    # scanned and before the next, so it reads as absent in a single pass. Scan
    # twice: a guest seen in either pass is present.
    found = set()
    for _ in range(2):
        with os.scandir(PVE_NODES) as nodes:
            for node in nodes:
                if node.is_dir():
                    with os.scandir(node.path) as kinds:
                        for kind in kinds:
                            if kind.is_dir():
                                found.update(int(n[:-5]) for n in os.listdir(kind.path) if n.endswith(".conf") and n[:-5].isdigit())
    return sorted(wanted & found)


def topology_read():
    vnets = pve_get("/cluster/sdn/vnets")
    subnets = {
        v["vnet"]: pve_get(f"/cluster/sdn/vnets/{v['vnet']}/subnets")
        for v in vnets
        if re.fullmatch(r"t[0-9]{3}", v["vnet"])
    }
    return vnets, subnets


def vip_addresses(m, state):
    # Virtual addresses this machine may hold (issue #96): only .251 to .254
    # of its own tenant network, so no grant can claim another machine's.
    n = m["tenant_n"]
    out = []
    for vip in state.get("vips", []):
        if m["vmid"] not in vip["vmids"]:
            continue
        address = ipaddress.IPv4Address(vip["address"])
        if vip["tenant_n"] != n or address not in ipaddress.IPv4Network(f"10.200.{n}.0/24") or not 251 <= int(address) % 256 <= 254:
            raise ValueError("invalid virtual address")
        out.append(str(address))
    return sorted(out)


def targets(grant, m, state):
    """Whether a public port or domain reaches this machine: it names the
    machine, or a virtual address this machine may hold (issue #146), so
    every holder admits it at the address that moves."""
    if grant.get("vip"):
        return any(
            v["id"] == grant["vip"] and v["tenant_n"] == m["tenant_n"] == grant["tenant_n"] and m["vmid"] in v["vmids"]
            for v in state.get("vips", [])
        )
    return grant["vmid"] == m["vmid"]


def site_public_address():
    """The site's public IPv4 address from site.json.

    None when the file, the key or a well-formed string address is missing:
    a bad site.json grants no exemption and never stops the firewall.
    """
    try:
        public = site().get("public") if SITE.exists() else None
        address = public.get("address") if isinstance(public, dict) else None
        return ipaddress.IPv4Interface(address).ip if isinstance(address, str) else None
    except (OSError, ValueError):
        return None


def guest_firewall(m, state, config):
    # These rules cover net0 only: experiment NICs run with firewall=0, so a
    # restricted machine's private NICs stay unfiltered (issue #75).
    machine(m)
    n = m["tenant_n"]
    base = tenant_base()
    gateway = f"{base}.{n}.1"
    v6 = site_ipv6()
    address6 = machine_ipv6(m, v6)
    # A lab guest resolves at CT 101 and reports to the control plane; a
    # private site's guest does both at its gateway, the node (#1185).
    infra = (
        [
            "OUT ACCEPT -dest 10.200.0.2 -p udp -dport 53",
            "OUT ACCEPT -dest 10.200.0.2 -p tcp -dport 53",
            "OUT ACCEPT -dest 10.200.0.3 -p tcp -dport 8080",
        ]
        if base == "10.200"
        else [
            f"OUT ACCEPT -dest {gateway} -p udp -dport 53",
            f"OUT ACCEPT -dest {gateway} -p tcp -dport 53",
            f"OUT ACCEPT -dest {gateway} -p tcp -dport 8080",
        ]
    )
    rules = [
        "[OPTIONS]",
        "enable: 1",
        "ipfilter: 1",
        "macfilter: 1",
        # Guests use static addresses from cloud-init or pct; no DHCP server answers.
        "dhcp: 0",
        # Neighbour discovery only for a machine with IPv6 (issue #142). Its
        # chain runs before the rules below, and it never lets a guest send
        # router advertisements (radv: 0).
        "ndp: 1" if address6 else "ndp: 0",
        "radv: 0",
        "policy_in: DROP",
        "policy_out: ACCEPT",
        "",
        "[IPSET ipfilter-net0]",
        m["ip"],
        *vip_addresses(m, state),
        "0.0.0.0",
        # The nftables firewall adds no link-local address to an explicit set:
        # the guest's own fe80 address (neighbour discovery) and :: (its
        # duplicate address check) go in by hand.
        *([address6, "fe80::/64", "::"] if address6 else []),
        "",
    ]
    binding = next((b for b in public_bindings(state, config.get("protected_addresses", [])) if b[1]["vmid"] == m["vmid"]), None)
    if binding:
        rules += ["[IPSET internet]", *INTERNET_IPSET, ""]
    rules += [
        "[RULES]",
        *([] if address6 else ["OUT DROP -dest ::/0", "IN DROP -source ::/0"]),
        "OUT DROP -source 0.0.0.0",
        # Path MTU discovery for the guest's own sends. proxmox-firewall's
        # allow-icmp chain accepts this today; the rule keeps it if that changes.
        "IN ACCEPT -p icmp -icmp-type fragmentation-needed",
        *infra,
    ]
    for peer in state["peers"]:
        # Peering is a grant by the destination owner, scoped to one port.
        src = str(ipaddress.IPv4Network(peer["source"], strict=False))
        dst = str(ipaddress.IPv4Address(peer["target"]))
        port = integer(peer["port"], 1, 65535)
        proto = peer.get("proto", "tcp")
        if proto not in ("tcp", "udp"):
            raise ValueError("invalid peer protocol")
        if ipaddress.ip_address(m["ip"]) in ipaddress.ip_network(src):
            rules.append(f"OUT ACCEPT -dest {dst} -p {proto} -dport {port}")
        if dst == m["ip"]:
            rules.append(f"IN ACCEPT -source {src} -p {proto} -dport {port}")
    rules += [
        f"OUT DROP -dest {gateway}",
        f"OUT ACCEPT -dest {base}.{n}.0/24",
    ]
    if m.get("network_access", "tenant") == "tenant":
        rules.append(f"IN ACCEPT -source {base}.{n}.0/24")
        # The tenant's VPN clients count as its network (PLAN 6.11).
        rules.append(f"IN ACCEPT -source 10.201.{n}.0/24")
        if base != "10.200":
            # The owner's lab machines, over the site's tunnel (PLAN 8.4),
            # both ways: the 10/8 drop below would take the way out.
            rules.append(f"IN ACCEPT -source 10.200.{n}.0/24")
            rules.append(f"OUT ACCEPT -dest 10.200.{n}.0/24")
        else:
            # The other way: a lab machine to its owner's private sites,
            # whose /24s the exit node routes over wg-sites (staging run, #568).
            for prefix in owner_site_prefixes(state, n):
                rules.append(f"IN ACCEPT -source {prefix}")
                rules.append(f"OUT ACCEPT -dest {prefix}")
    if address6:
        # Rules without an address apply to IPv6 too; these are the IPv6 twins
        # of the tenant and private-range rules (PLAN 6.13).
        own = v6_net(v6["tenants"], n)
        rules += [f"OUT DROP -dest {own.network_address + 1}", f"OUT ACCEPT -dest {own}"]
        if m.get("network_access", "tenant") == "tenant":
            rules.append(f"IN ACCEPT -source {own}")
        rules += [f"OUT DROP -dest {block}" for block in (v6["prefix"], "fc00::/7", "fe80::/10", "ff00::/8", "::1/128")]
        # The rest of the site block is other tenants: nothing from there,
        # whatever the port rules below open (they have no address, so they
        # apply to IPv6 too and open the machine's granted ports to the internet).
        rules.append(f"IN DROP -source {v6['prefix']}")
        if m.get("public_ssh") is not False:
            # From the internet: SSH, like a public address's default (issue #91).
            rules.append("IN ACCEPT -source ::/0 -p tcp -dport 22")
        # Ping from the internet, as RFC 4890 4.3.1 recommends.
        rules.append("IN ACCEPT -source ::/0 -p ipv6-icmp -icmp-type echo-request")
    # Public entry points on protected hosts (the public HTTPS gateway): the internet can
    # already reach them, so tenants may too. Management ports on the same host stay dropped.
    for entry in config.get("public_entries", []):
        dest = ipaddress.ip_network(entry["address"], strict=False)
        # Only a protected public host (issue #28): an entry for a private
        # range would open it above the drops below.
        protected = [ipaddress.ip_network(a, strict=False) for a in config["protected_addresses"]]
        # The site's own public address is the installer's choice and may sit
        # in a non-global range, such as staging's 198.18.0.0/15 (PLAN 10.5).
        routable = dest.network_address.is_global or dest.network_address == site_public_address()
        if dest.version != 4 or dest.prefixlen != 32 or not routable or not any(p.version == 4 and dest.subnet_of(p) for p in protected):
            raise ValueError(f"public entry {entry['address']} is not a protected public address")
        port = integer(entry["port"], 1, 65535)
        rules.append(f"OUT ACCEPT -dest {dest} -p tcp -dport {port}")
    for dest in sorted({str(ipaddress.ip_network(e["address"], strict=False)) for e in config.get("public_entries", [])}):
        # Every tenant's public ports are public (issue #28): tenants reach
        # them by the public address too, like anyone on the internet.
        for proto in ("tcp", "udp"):
            rules.append(f"OUT ACCEPT -dest {dest} -p {proto} -dport {TENANT_PORTS}")
        # Special ports are public too (PLAN 6.10).
        for g in state["ports"]:
            public = integer(g["public_port"], 1, 65535)
            if g.get("special") and grantable(public) and g["proto"] in ("tcp", "udp"):
                rules.append(f"OUT ACCEPT -dest {dest} -p {g['proto']} -dport {public}")
    for block in [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "224.0.0.0/4",
        *config["protected_addresses"],
    ]:
        rules.append(f"OUT DROP -dest {ipaddress.ip_network(block, strict=False)}")
    rules += ["OUT DROP -p tcp -dport 25"]
    for grant in state["ports"]:
        if targets(grant, m, state):
            port = integer(grant["port"], 1, 65535)
            proto = grant["proto"]
            if proto not in ("tcp", "udp"):
                raise ValueError("invalid protocol")
            if base != "10.200":
                # Through the tunnel, from the exit node's entry address (#1102).
                rules.append(f"IN ACCEPT -source {SITE_ENTRY} -p {proto} -dport {port}")
            else:
                # The exit node DNATs only, so the client's address arrives.
                rules.append(f"IN ACCEPT -p {proto} -dport {port}")
    if binding:
        # The internet reaches a machine with a public address on the ports
        # its owner chose, or on all of them (issue #91).
        if binding[2] == ["all"]:
            rules.append("IN ACCEPT -source +internet")
        else:
            rules += [f"IN ACCEPT -source +internet -p {proto} -dport {port}" for proto, port in binding[2]]
    for domain in state.get("domains", []):
        if targets(domain, m, state):
            port = integer(domain["target_port"], 1, 65535)
            rules.append(f"IN ACCEPT -source 10.200.0.2 -p tcp -dport {port}")
            if domain.get("delegated"):
                # The control plane asks the target before the gateway
                # obtains a certificate for a delegated name (PLAN 6.10).
                rules.append(f"IN ACCEPT -source 10.200.0.3 -p tcp -dport {port}")
    # Reachability probes only, from the authenticated control plane, and
    # the jump host forwarding members to their machines (issue #98): SSH,
    # or the declared ports of a machine without it (issue #94).
    for port in [integer(p, 1, 65535) for p in m.get("service_ports") or []] or [22]:
        rules.append(f"IN ACCEPT -source 10.200.0.3 -p tcp -dport {port}")
        rules.append(f"IN ACCEPT -source 10.200.0.4 -p tcp -dport {port}")
        if base != "10.200":
            # A private site's node probes its guests from their gateway (#1099).
            rules.append(f"IN ACCEPT -source {gateway} -p tcp -dport {port}")
    return "\n".join(rules) + "\n"


class CommandFailure(RuntimeError):
    pass


def run(*args, timeout=180, input=None):
    p = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout, input=input, check=False)
    if p.returncode:
        raise CommandFailure(f"{args[0]} {args[1]} failed: {p.stderr[-1200:]}")
    return p.stdout.strip()


def api(method, path, **kwargs):
    # Writes only; reads use pve_get.
    args = ["pvesh", method, path, "--output-format", "json"]
    for key, value in kwargs.items():
        args += ["--" + key.replace("_", "-"), str(value)]
    # Below the control plane's 300 s bound on a reconcile, so the node never
    # outlives the request that holds its lock.
    text = run(*args, timeout=240)
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # SDN reload emits progress before its final JSON task id.
        if path == "/cluster/sdn" and method == "set":
            return json.loads(text.splitlines()[-1])
        raise


# One site-wide PVE pool for every tenant guest. Tenant isolation stays with
# tags and VMID ranges; the pool is the single /pool/<name> path to grant on.
TENANT_POOL = "carrel-tenants"
TENANT_VMIDS = range(10100, 35500)


def ensure_pool():
    """Create the tenant pool when pvesh does not list it. Idempotent."""
    pools = json.loads(run("pvesh", "get", "/pools", "--output-format", "json") or "[]")
    if any(p.get("poolid") == TENANT_POOL for p in pools):
        return False
    run("pvesh", "create", "/pools", "--poolid", TENANT_POOL)
    return True


def pool_add(vmid):
    """Add one tenant guest to the pool; a guest already in it is a no-op."""
    if type(vmid) is not int or vmid not in TENANT_VMIDS:
        raise ValueError(f"vmid {vmid!r} is outside the tenant range 10100-35499")
    ensure_pool()
    pool = json.loads(run("pvesh", "get", f"/pools/{TENANT_POOL}", "--output-format", "json") or "{}")
    if any(m.get("vmid") == vmid for m in pool.get("members", [])):
        return False
    run("pvesh", "set", f"/pools/{TENANT_POOL}", "--vms", vmid)
    return True


def pool_adopt():
    """Add this node's existing tenant guests to the pool. Idempotent, add-only.

    A tenant guest is one tagged `carrel` and `tenant-N` whose VMID is in the
    tenant range. Infra guests (CT 100 and 101) and untagged guests never match.
    """
    ensure_pool()
    pool = json.loads(run("pvesh", "get", f"/pools/{TENANT_POOL}", "--output-format", "json") or "{}")
    pooled = {m.get("vmid") for m in pool.get("members", [])}
    moved = []
    for kind in ("qemu", "lxc"):
        for g in pve_get(f"/nodes/{NODE}/{kind}"):
            vmid = g.get("vmid")
            tags = str(g.get("tags", "")).split(";")
            if type(vmid) is not int or vmid not in TENANT_VMIDS or vmid in pooled:
                continue
            if "carrel" not in tags or not any(re.fullmatch(r"tenant-\d+", t) for t in tags):
                continue
            if pool_add(vmid):
                print(f"pool: added {kind} {vmid} to {TENANT_POOL}", file=sys.stderr)
                moved.append(vmid)
    return moved


def write(path, data, mode=0o640):
    p = Path(path)
    if p.exists() and p.read_text() == data:
        return False
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(data)
    tmp.chmod(mode)
    os.replace(tmp, p)
    return True


def integer(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError(f"integer must be between {lo} and {hi}")
    return value


def label(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", value):
        raise ValueError("invalid label")
    return value


def machine(m):
    n = integer(m["tenant_n"], 1, 254)
    vmid = integer(m["vmid"], 10000 + n * 100, 10099 + n * 100)
    integer(m["host"], 10, 109)
    label(m["name"])
    if m["kind"] not in ("vm", "ct"):
        raise ValueError("invalid machine kind")
    expected = f"{tenant_base()}.{n}.{m['host']}"
    if m["ip"] != expected:
        raise ValueError("address does not match tenant")
    if not re.fullmatch(r"02:ca:[0-9a-f:]{11}", m["mac"]):
        raise ValueError("invalid MAC")
    return vmid


def disk_volume(m, allow_provisioning=False):
    """The root disk's Proxmox volume, `<storage>:<volume>`, for NetBox (issue #175)."""
    cfg = owned(m, allow_provisioning)
    volume = cfg.get("scsi0" if m["kind"] == "vm" else "rootfs", "").split(",")[0]
    return {"disk_volume": volume} if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]*:[a-zA-Z0-9_./-]+", volume) else {}


def provision_marker(m):
    return "carrel-provision-" + hashlib.sha256(str(m.get("readiness_token", m["name"])).encode()).hexdigest()


def branch_source(m):
    """The VMID of a branch's parent, once it checks: a carrel VM of the same
    tenant on this node, still the machine carrel named (its marker)."""
    branch = m["branch_of"]
    source = integer(branch["vmid"], 100, 999999999)
    if not (PVE_NODES / NODE / "qemu-server" / f"{source}.conf").exists():
        raise ValueError("the parent database is not on this node")
    cfg = pve_get(f"/nodes/{NODE}/qemu/{source}/config")
    tags = cfg.get("tags", "").split(";")
    marker = branch.get("marker")
    if not marker or "carrel" not in tags or f"tenant-{m['tenant_n']}" not in tags or cfg.get("description", "").strip() != marker:
        raise ValueError("refusing to copy a VMID that is not the parent database")
    if not cfg.get("scsi0", "").startswith(storage_id() + ":"):
        raise ValueError("the parent's disk is not on this node's guest storage")
    return source


def owned(m, allow_provisioning=False, node=None):
    vmid = machine(m)
    kind = "qemu" if m["kind"] == "vm" else "lxc"
    cfg = pve_get(f"/nodes/{node or NODE}/{kind}/{vmid}/config")
    tags = cfg.get("tags", "").split(";")
    if "carrel" not in tags or f"tenant-{m['tenant_n']}" not in tags:
        manifest = STATE / f"create-{vmid}.json"
        if allow_provisioning and kind == "qemu" and manifest.exists():
            saved = json.loads(manifest.read_text())
            marker = provision_marker(m)
            if saved.get("marker") == marker and str(cfg.get("description", "")).strip() == marker:
                return cfg
        raise ValueError("refusing unowned VMID")
    return cfg


def tenant_config(t):
    n = integer(t["n"], 1, 254)
    label(t["slug"])
    return n, f"t{n:03d}"


def ensure(path, key, value, *, existing, **params):
    if any(x[key] == value for x in existing):
        return False
    api("create", path, **{key: value}, **params)
    existing.append({key: value, **params})
    return True



def site():
    return json.loads(SITE.read_text())


def entry_interfaces(s):
    """Where a private entry's traffic arrives: the underlay, and the uplink
    when the site file names another one (#1289)."""
    # Only a missing or null uplink is absent; any other value is checked.
    uplink = s.get("uplink_interface")
    return [s["underlay_interface"]] + ([] if uplink is None else [uplink])


def check_interfaces(ifaces):
    if any(not isinstance(i, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,15}", i) for i in ifaces):
        raise ValueError("invalid entry interface")


def mirror_url(distro):
    mirrors = site().get("apt_mirrors", {}) if SITE.exists() else {}
    url = mirrors.get(distro) if distro in ("debian", "ubuntu") else None
    if url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(/[A-Za-z0-9._/-]*)?", url):
        raise ValueError("invalid apt mirror")
    return url.rstrip("/") if url else None


def mirror_command(image):
    """The shell command that points a new guest's package sources at the
    site's mirror (apt_mirrors in the site file), or None. Debian's
    security archive stays upstream: the NYCU mirror does not carry it."""
    distro = str(image).split("-", 1)[0]
    url = mirror_url(distro)
    if not url:
        return None
    if distro == "debian":
        pattern = r"s#https?://deb\.debian\.org/debian(/?)([[:space:]]|$)#" + url + r"\1\2#g"
        files = "/etc/apt/mirrors/debian.list /etc/apt/sources.list.d/debian.sources"
    else:
        pattern = r"s#https?://(archive|security)\.ubuntu\.com/ubuntu(/?)([[:space:]]|$)#" + url + r"\2\3#g"
        files = "/etc/apt/sources.list.d/ubuntu.sources"
    return f"for f in {files}; do [ -f \"$f\" ] && sed -i -E '{pattern}' \"$f\"; done; true"


def public_ingress():
    # The first exit node holds the public address and terminates ingress (PLAN 15.15).
    # A private site has neither (PLAN 8.4).
    # A lab site without public has a private entry instead (#1252).
    s = site()
    if s.get("private") is True or "public" not in s or s["exit_nodes"][0] != NODE:
        return None
    return str(ipaddress.IPv4Interface(s["public"]["address"]).ip)


# The jump host's port on a private entry: 22 there is the node's own SSH.
PRIVATE_JUMP_PORT = 2222


def private_entry():
    """A lab site with no public address (#1252): the first exit node's
    underlay address takes HTTPS for the gateway and the jump host's SSH on
    PRIVATE_JUMP_PORT, from the operator's network only. No granted ports,
    public addresses, client VPN or site tunnel: the control plane offers none."""
    s = site() if SITE.exists() else {"private": True}
    if s.get("private") is True or "public" in s or s["exit_nodes"][0] != NODE:
        return None
    return str(ipaddress.IPv4Address(next(n["address"] for n in s["nodes"] if n["name"] == NODE)))


def public_interface():
    """The exit node's public VLAN interface, as install-network.py names it."""
    s = site()
    return f'{s["underlay_interface"]}.{int(s["public"]["vlan"])}'


# Public IP bindings (issue #91, PLAN 6.12): the exit node holds each bound
# address, DNATs it to its machine and SNATs the machine's egress to it. The
# addresses it added are kept here, so it removes only its own.
PUBLIC_IPS = Path("/etc/carrel/public-ips.json")

# Internet sources: what reaches a bound address. Private ranges never come in
# from the uplink (carrel_public drops them), and they must not open a
# restricted machine to other tenants. An ipset holds no /0, so two halves.
INTERNET_IPSET = ["0.0.0.0/1", "128.0.0.0/1", "!10.0.0.0/8", "!172.16.0.0/12", "!192.168.0.0/16", "!100.64.0.0/10"]


def public_bindings(state, protected=()):
    """The checked bindings of active tenants: [(public address, machine, ports)]."""
    if not state.get("public_ips"):
        return []
    s = site()
    if "public" not in s:
        # A private site has no lab uplink; its state carries no bindings.
        return []
    shared = ipaddress.IPv4Interface(s["public"]["address"])
    gateway = ipaddress.IPv4Address(s["public"]["gateway"])
    active = {t["n"] for t in state["tenants"] if t.get("status", "active") == "active"}
    machines = {m["vmid"]: m for m in state["machines"]}
    blocked = [ipaddress.ip_network(p, strict=False) for p in protected]
    out, seen, held = [], set(), set()
    for b in state["public_ips"]:
        n = integer(b["tenant_n"], 1, 254)
        public = ipaddress.IPv4Address(b["address"])
        network = shared.network
        if public in seen:
            raise ValueError("invalid public address binding")
        seen.add(public)
        if (public not in network or public in (network.network_address, network.broadcast_address, gateway, shared.ip)
                or any(public in p for p in blocked)):
            # A NetBox range that strays outside the public network: that
            # binding is not applied, and every other machine keeps working.
            print(f"public address {public} is not usable here; binding skipped", file=sys.stderr)
            continue
        m = machines.get(b["vmid"])
        if m is None or n not in active:
            continue
        machine(m)
        if m["tenant_n"] != n or m["vmid"] in held:
            raise ValueError("invalid public address binding")
        held.add(m["vmid"])
        out.append((str(public), m, public_ports(b["ports"])))
    return sorted(out, key=lambda x: ipaddress.IPv4Address(x[0]))


def public_ports(ports):
    """["all"] or protocol/port pairs, each once."""
    if ports == ["all"]:
        return ["all"]
    out = []
    if not isinstance(ports, list) or not 1 <= len(ports) <= 32:
        raise ValueError("invalid public address ports")
    for p in ports:
        proto, _, port = str(p).partition("/")
        if proto not in ("tcp", "udp"):
            raise ValueError("invalid public address ports")
        if not port.isdigit():
            raise ValueError("invalid public address ports")
        out.append((proto, integer(int(port), 1, 65535)))
    if len(set(out)) != len(out):
        raise ValueError("invalid public address ports")
    return out


def public_addresses(bindings):
    """Hold the bound addresses on the public interface, deprecated so the node
    never picks one as the source of its own connections, and scope link so an
    ifreload keeps them. bindings maps each
    address to its machine's address. An address that leaves, or moves to
    another machine, loses its tracked connections too: a NAT mapping outlives
    the rules that made it."""
    iface = public_interface()
    old = json.loads(PUBLIC_IPS.read_text()) if PUBLIC_IPS.exists() else {}
    if isinstance(old, list):
        old = dict.fromkeys(old, "")
    # Tracked before they are added, so an address added before a failure
    # is still removed later.
    write(PUBLIC_IPS, json.dumps(dict(sorted({**old, **bindings}.items()))))
    for a in sorted(bindings):
        # scope link: ifupdown2 purges global addresses its files do not
        # list on every ifreload, which each SDN apply runs.
        run("ip", "address", "replace", f"{ipaddress.IPv4Address(a)}/32", "dev", iface, "preferred_lft", "0", "scope", "link")
    for a in sorted(set(old) - set(bindings)):
        if a in held_addresses(iface):
            run("ip", "address", "del", f"{ipaddress.IPv4Address(a)}/32", "dev", iface)
    for a in sorted(old):
        if bindings.get(a) != old[a]:
            conntrack_flush(a)
    write(PUBLIC_IPS, json.dumps(dict(sorted(bindings.items()))))


def public_addresses_release():
    """Drop every bound public address this node holds: only the first exit
    node holds them, and exit_nodes may have changed order (#179). The
    file is the record; without one there is nothing to drop."""
    if not PUBLIC_IPS.exists():
        return
    old = json.loads(PUBLIC_IPS.read_text())
    if not old:
        return
    if "public" not in site() or not Path(f"/sys/class/net/{public_interface()}").exists():
        # The interface went with the role, or with the site's public
        # address (#1252): only the connections remain.
        for a in sorted(old):
            conntrack_flush(a)
        write(PUBLIC_IPS, "{}")
        return
    public_addresses({})


def held_addresses(iface):
    return {i["local"] for x in json.loads(run("ip", "-4", "-j", "address", "show", "dev", iface)) for i in x.get("addr_info", [])}


def conntrack_flush(address):
    """Forget the connections of a public address in every zone: those that
    arrived for it (DNAT) and those that left from it (SNAT)."""
    ipaddress.IPv4Address(address)
    for selector in ("--orig-dst", "--reply-dst"):
        p = subprocess.run(["conntrack", "-D", selector, address], capture_output=True, text=True, timeout=60, check=False)
        # conntrack exits 1 when nothing matched.
        if p.returncode and "flow entries have been deleted" not in p.stderr:
            raise CommandFailure(f"conntrack -D failed: {p.stderr[-300:]}")


# The public port blocks of tenants 1 to 254 (20000 + 10n to 20009 + 10n).
TENANT_PORTS = "20010:22549"

# The public pairing listener in CT 100 (#1147), behind "pairing_listener" in
# the site file; configure-nodes.py keeps the same port.
PAIRING_PORT = 8444

# Public ports never granted to a tenant as a special port (PLAN 6.10);
# internal/carrel/special_ports.go keeps the same list.
NEVER_PORTS = {22, 25, 53, 80, 111, 443, 3128, 8006, PAIRING_PORT}


def grantable(public):
    """A special public port: none of the site's own, no tenant block, no client VPN
    port, not the private sites' tunnel."""
    return (
        public not in NEVER_PORTS
        and not 20000 <= public <= 22549
        and not VPN_PORT_BASE <= public <= VPN_PORT_BASE + 254
        and public != SITE_PORT
    )


def ports_nft(state, address, bindings=(), jump_port=22, entry_iface=None):
    """DNAT the public address: HTTP(S) to the infra gateway, granted ports to
    machines; and each bound public address to its machine, 1:1 (issue #91).
    A private entry (#1252) puts the jump host on jump_port, and takes only
    what arrives on entry_iface: the underlay (#1284), and the uplink when
    the site names another one (#1289). entry_iface is 1 name or a list."""
    iface = public_interface() if bindings else ""
    bound = [f'iifname "{iface}" ip daddr {public} dnat to {m["ip"]}' for public, m, _ in bindings]
    rules = [f"ip daddr {address} tcp dport {{ 80, 443 }} dnat to 10.200.0.2"]
    if SITE.exists() and site().get("no_gateway"):
        # No HTTPS gateway listens in CT 101 (issue #991).
        rules = []
    if SITE.exists() and site().get("ssh_jump"):
        # The platform SSH jump host (issue #98) in CT 102.
        to = "10.200.0.4" if jump_port == 22 else "10.200.0.4:22"
        rules.append(f"ip daddr {address} tcp dport {integer(jump_port, 1, 65535)} dnat to {to}")
    if SITE.exists() and site().get("pairing_listener") and jump_port == 22:
        # A member's private site redeems its pairing token here (#1147); the
        # listener rate limits by the client address, which DNAT keeps. Not
        # on a private entry (#1252): with no site tunnel, a pairing goes nowhere.
        rules.append(f"ip daddr {address} tcp dport {PAIRING_PORT} dnat to 10.200.0.3:{PAIRING_PORT}")
    seen, entry_nets = set(), set()
    for g in state["ports"]:
        n = integer(g["tenant_n"], 1, 254)
        if g.get("special"):
            # A port granted through port_request, outside every block.
            public = integer(g["public_port"], 1, 65535)
            if not grantable(public):
                raise ValueError("special port grant on a reserved port")
        else:
            public = integer(g["public_port"], 20000 + n * 10, 20009 + n * 10)
        port = integer(g["port"], 1, 65535)
        if g["proto"] not in ("tcp", "udp") or (g["proto"], public) in seen:
            raise ValueError("invalid port grant")
        ip = ipaddress.IPv4Address(g["ip"])
        # A machine address, or a virtual address of the tenant (issue #146).
        hosts = range(251, 255) if g.get("vip") else range(10, 110)
        if g.get("site_entry"):
            # A machine of the tenant's private site (#1102): its /24 there.
            nets = [ipaddress.IPv4Network(p) for _, _, p in site_peers(state)]
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            if net not in nets or net.network_address.packed[2] != n or g.get("vip") or int(str(ip).rsplit(".", 1)[1]) not in hosts:
                raise ValueError("site entry outside the tenant's private site")
            entry_nets.add(str(net))
        elif ip not in ipaddress.IPv4Network(f"10.200.{n}.0/24") or int(str(ip).rsplit(".", 1)[1]) not in hosts:
            raise ValueError("port grant outside tenant network")
        seen.add((g["proto"], public))
        rules.append(f"ip daddr {address} {g['proto']} dport {public} dnat to {ip}:{port}")
    ifaces = [entry_iface] if isinstance(entry_iface, str) else list(entry_iface or [])
    check_interfaces(ifaces)
    ifaces = sorted(set(ifaces))
    match = f'"{ifaces[0]}"' if len(ifaces) == 1 else "{ " + ", ".join(f'"{i}"' for i in ifaces) + " }"
    arriving = [f"iifname {match} {r}" for r in rules] if ifaces else rules
    body = "\n".join("  " + r for r in bound + arriving)
    egress = "".join(f'\n  oifname "{iface}" ip saddr {m["ip"]} snat to {public}' for public, m, _ in bindings)
    if entry_nets:
        # A public flow to a private site's machine takes SITE_ENTRY as its
        # source before it enters the VRF, so the answer comes back through
        # the tunnel (#1102); carrel_site admits only that source.
        egress += f"\n  ct status dnat ip daddr {{ {', '.join(sorted(entry_nets))} }} snat to {SITE_ENTRY}"
    # The node itself reaches its public address too (issue #48): its own
    # packets take the output hook, not prerouting.
    local = "\n".join("  " + r for r in rules if not re.search(r"dnat to 10\.200\.0\.4(:22)?$", r))
    return f"""add table ip carrel_ports
flush table ip carrel_ports
table ip carrel_ports {{
 chain prerouting {{
  type nat hook prerouting priority dstnat - 5; policy accept;
{body}
 }}
 chain output {{
  type nat hook output priority dstnat - 5; policy accept;
{local}
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat - 5; policy accept;
  # A tenant reaching another tenant's public port (issue #28): the answer
  # must come back through here, so the source becomes the public address.
  ip saddr 10.200.0.0/16 ip daddr 10.200.0.0/16 ip daddr != 10.200.0.0/24 ct status dnat ct original ip daddr {address} snat to {address}
  # A machine with a public address leaves from it; this chain runs before
  # carrel_public, whose rule SNATs every other tenant to the shared address.{egress}
 }}
}}
"""


# Client VPN (issue #103, PLAN 6.11): one WireGuard interface per tenant on the
# first exit node, in the tenants' VRF. Tenant N listens on 31000 + N, below the
# ephemeral port range, and its clients take addresses from 10.201.N.0/24.
VPN_PORT_BASE = 31000
VPN_KEYS = Path("/etc/carrel/wg")
VPN_MTU = 1420
WG_KEY = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")


def vpn_clients(state):
    """The checked client peers of each active tenant: {n: [(public key, address)]}."""
    active = {t["n"] for t in state["tenants"] if t.get("status", "active") == "active"}
    out = {}
    for c in state.get("vpn_clients", []):
        # The control plane sends live clients only; a state replayed at boot
        # may hold one that expired since, which must not come back (#603).
        if c.get("state") == "deleting" or ("expires_at" in c and float(c["expires_at"]) <= time.time()):
            continue
        n = integer(c["tenant_n"], 1, 254)
        address = ipaddress.IPv4Address(c["address"])
        if address not in ipaddress.IPv4Network(f"10.201.{n}.0/24") or not 2 <= int(address) % 256 <= 254:
            raise ValueError("VPN client address outside its tenant's range")
        if not WG_KEY.fullmatch(str(c["public_key"])):
            raise ValueError("invalid VPN client public key")
        if n in active:
            out.setdefault(n, []).append((c["public_key"], str(address)))
    return out


# Private sites (issue #1109, PLAN 8.4): one WireGuard interface on the exit node
# with one peer per private site, each allowed its own /24 (10.<site>.<tenant>.0/24)
# and nothing else. No IPv6 for private sites.
SITE_DEV = "wg-sites"
SITE_PORT = 31300


def site_peers(state):
    """The checked private-site peers: [(site, public key, prefix)], sorted by site.
    A bad key, a prefix that is not a /24 of 10.1 to 10.99, or an overlapping or
    repeated prefix, key or site refuses the whole list."""
    out, seen_keys, nets = [], set(), []
    for p in state.get("site_peers", []):
        site = integer(p["site"], 1, 99)
        key = str(p["public_key"])
        if not WG_KEY.fullmatch(key):
            raise ValueError("invalid private site public key")
        try:
            net = ipaddress.IPv4Network(str(p["prefix"]))
        except ValueError:
            raise ValueError("invalid private site prefix") from None
        if net.prefixlen != 24 or net.network_address.packed[1] != site or not 1 <= net.network_address.packed[2] <= 254:
            raise ValueError("private site prefix is not a /24 of its own range")
        if key in seen_keys or any(net.overlaps(o) or s == site for s, o in nets):
            raise ValueError("private site repeats or overlaps another")
        seen_keys.add(key)
        nets.append((site, net))
        out.append((site, key, str(net)))
    return sorted(out)


def site_wg_conf(state, private_key):
    """The exit node's WireGuard config for the private sites. Pure: no file or
    command is touched; the caller holds the private key."""
    conf = f"[Interface]\nListenPort = {SITE_PORT}\nPrivateKey = {private_key}\n"
    for site, key, prefix in site_peers(state):
        conf += f"\n# site {site}\n[Peer]\nPublicKey = {key}\nAllowedIPs = {prefix}\n"
    return conf


def vpn_nft(tenants):
    """A client reaches its own tenant's network and nothing else: not another
    tenant, not the infra or fetch network, not the node, not the internet.

    Inbound is filtered in prerouting: once a packet enters the VRF, the
    forward and input hooks see vrf_tenants as its interface, not wg-tNNN.
    Outbound, the forward hook does see the wg-tNNN it leaves through."""
    ingress, egress = [], []
    for n in sorted(tenants):
        dev = f"wg-t{n:03d}"
        # The node's own gateway address is in that /24 too: not for clients.
        ingress.append(f'iifname "{dev}" ip daddr 10.200.{n}.1 counter drop')
        ingress.append(f'iifname "{dev}" ip saddr 10.201.{n}.0/24 ip daddr 10.200.{n}.0/24 accept')
        egress.append(f'oifname "{dev}" ip saddr 10.200.{n}.0/24 ip daddr 10.201.{n}.0/24 accept')
    return f"""add table inet carrel_vpn
flush table inet carrel_vpn
table inet carrel_vpn {{
 chain prerouting {{
  type filter hook prerouting priority -150; policy accept;
{chr(10).join("  " + r for r in ingress)}
  iifname "wg-t*" counter drop
 }}
 chain forward {{
  type filter hook forward priority -25; policy accept;
{chr(10).join("  " + r for r in egress)}
  oifname "wg-t*" counter drop
 }}
}}
"""


SITE_JUMP = "10.200.0.4"  # the platform SSH jump host (CT 102)


def site_nft(sites):
    """The nft table for the private-site star (PLAN 8.4). A private site is
    untrusted: its owner has root. Every site shares SITE_DEV, one WireGuard
    peer each, so a rule names the site by its /24 (10.<octet>.<tenant>.0/24,
    which AllowedIPs pins to that peer). A site reaches its owner's own lab
    10.200.N.0/24 (only when network_access is "tenant"), the jump host and the
    DNAT targets an admin approved, which are tenant lab addresses only.
    Everything else is dropped: infrastructure (10.200.0.0/24), management, VPN
    clients, service egress, the control plane, every other tenant and site.
    SITE_DEV drops by default, IPv6 included (table inet), and the table loads
    before the interface is up (as in vpn_apply).

    Each allowed flow has 2 rules: its first direction, and its replies
    (ct direction reply, same addresses and port). There is no blanket
    established or related accept: a forged ICMP error or a reply to a flow
    that never crossed SITE_DEV matches nothing, and when a grant goes away
    its rules go with it, cutting the flows it allowed. The one related
    packet let through is ICMP fragmentation-needed for an allowed flow
    (#1143), so path MTU discovery works across the tunnel. Allowed: from the
    site, its owner's lab (both ways, network_access "tenant"), the jump
    host's SSH and its DNAT targets; into the site, SSH from the jump host.

    Into the site also go the lab ports and names an admin approved for its
    machines ("entries", #1102): a port from SITE_ENTRY, a name from the
    gateway.

    sites: [{"octet": O (1-99), "tenant_n": owner's serial, "network_access":
    "tenant" | "restricted", "dnat": [{"ip", "proto", "port"}],
    "entries": [{"ip", "proto", "port", "source"}]}]. Pure: no I/O."""
    ingress, egress, seen = [], [], set()
    dev = SITE_DEV
    lab_range = ipaddress.IPv4Network("10.200.0.0/16")
    for site in sorted(sites, key=lambda s: s["octet"]):
        o = integer(site["octet"], 1, 99)
        if o == 10:
            raise ValueError("private site octet 10 is the old host's range")
        if o in seen:
            raise ValueError("private site repeats another")
        seen.add(o)
        n = integer(site["tenant_n"], 1, 254)
        own, lab = f"10.{o}.{n}.0/24", f"10.200.{n}.0/24"
        # The node's own gateway address is in the tenant /24 too: never for a site.
        ingress.append(f'iifname "{dev}" ip saddr {own} ip daddr 10.200.{n}.1 counter drop')
        # The site's SSH to the jump host, and the jump host's SSH into the site.
        ingress.append(f'iifname "{dev}" ip saddr {own} ip daddr {SITE_JUMP} tcp dport 22 accept')
        egress.append(f'oifname "{dev}" ip saddr {SITE_JUMP} tcp sport 22 ip daddr {own} ct direction reply accept')
        egress.append(f'oifname "{dev}" ip saddr {SITE_JUMP} ip daddr {own} tcp dport 22 accept')
        ingress.append(f'iifname "{dev}" ip saddr {own} tcp sport 22 ip daddr {SITE_JUMP} ct direction reply accept')
        # Required (#1146): the control plane always sends it, and a missing
        # one is never read as "tenant". A state saved before it existed is
        # migrated at boot replay (legacy_site_access).
        access = site.get("network_access")
        if access not in ("tenant", "restricted"):
            raise ValueError("a private site needs network_access tenant or restricted")
        # Each allowed flow by its first direction's addresses, for the
        # path MTU errors below.
        flows = [(own, SITE_JUMP), (SITE_JUMP, own)]
        if access == "tenant":
            ingress.append(f'iifname "{dev}" ip saddr {own} ip daddr {lab} accept')
            egress.append(f'oifname "{dev}" ip saddr {lab} ip daddr {own} accept')
            flows += [(own, lab), (lab, own)]
        for t in site.get("dnat", []):
            ip = ipaddress.IPv4Address(t["ip"])
            # The owner's own lab /24 only (#1146), never another tenant's,
            # infra (0) or fetch (255), its network, gateway or broadcast.
            if ip not in lab_range or ip.packed[2] != n or ip.packed[3] in (0, 1, 255):
                raise ValueError("a site's DNAT target is an address in its owner's lab /24 only")
            if t["proto"] not in ("tcp", "udp"):
                raise ValueError("invalid DNAT protocol")
            port = integer(t["port"], 1, 65535)
            ingress.append(f'iifname "{dev}" ip saddr {own} ip daddr {ip} {t["proto"]} dport {port} accept')
            flows.append((own, ip))
            egress.append(f'oifname "{dev}" ip saddr {ip} {t["proto"]} sport {port} ip daddr {own} ct direction reply accept')
        for t in site.get("entries", []):
            # A lab port or name an admin approved for a machine of the site
            # (#1102): the exit node gave a port's flow SITE_ENTRY as its
            # source; the gateway proxies a name's from its own address.
            source = t.get("source", SITE_ENTRY)
            if source not in (SITE_ENTRY, SITE_GATEWAY):
                raise ValueError("invalid entry source")
            ip = ipaddress.IPv4Address(t["ip"])
            if ip not in ipaddress.IPv4Network(own) or not 10 <= ip.packed[3] <= 109:
                raise ValueError("a site's entry target is a machine of that site only")
            if t["proto"] not in ("tcp", "udp"):
                raise ValueError("invalid entry protocol")
            port = integer(t["port"], 1, 65535)
            egress.append(f'oifname "{dev}" ip saddr {source} ip daddr {ip} {t["proto"]} dport {port} accept')
            ingress.append(f'iifname "{dev}" ip saddr {ip} {t["proto"]} sport {port} ip daddr {source} ct direction reply accept')
            flows.append((source, ip))
        # Fragmentation needed for a packet of an allowed flow, either way
        # (#1143, RFC 1191): related to that flow by conntrack, whose first
        # direction must be one this site was allowed. No blanket related
        # accept: any other ICMP error still drops.
        # The outer addresses are bound too: every site shares SITE_DEV, so
        # an error into the lab must come from this site's /24 and go to the
        # flow's lab end, and one into the site the other way round. Else a
        # site could forge an error naming another site's flow.
        frag = "icmp type destination-unreachable icmp code frag-needed ct state related"
        for src, dst in dict.fromkeys(flows):
            lab_end = dst if src == own else src
            ingress.append(f'iifname "{dev}" ip saddr {own} ip daddr {lab_end} {frag} ct original ip saddr {src} ct original ip daddr {dst} accept')
            egress.append(f'oifname "{dev}" ip saddr {lab_end} ip daddr {own} {frag} ct original ip saddr {src} ct original ip daddr {dst} accept')
    return f"""add table inet carrel_site
flush table inet carrel_site
table inet carrel_site {{
 chain prerouting {{
  type filter hook prerouting priority -150; policy accept;
  iifname "{dev}" ct state invalid counter drop
{"".join("  " + r + chr(10) for r in ingress)}  iifname "{dev}" counter drop
 }}
 chain forward {{
  type filter hook forward priority -25; policy accept;
  oifname "{dev}" ct state invalid counter drop
{"".join("  " + r + chr(10) for r in egress)}  oifname "{dev}" counter drop
 }}
}}
"""


# The source the exit node gives a public flow to a private site (#1102),
# whose guests answer by their owner's uplink otherwise. No host holds it.
SITE_ENTRY = "10.200.0.5"
SITE_GATEWAY = "10.200.0.2"  # the platform HTTPS gateway (CT 101)


def site_entries(state, peers):
    """The approved lab entries into each private site, by its /24: the
    state's port grants marked site_entry, from SITE_ENTRY, and its domains
    marked site_entry, from the gateway (#1102), whose address is a machine
    of its tenant in a site that has a peer here. Another one is refused,
    failing the reconcile."""
    out = {}
    nets = [ipaddress.IPv4Network(prefix) for _, _, prefix in peers]

    def add(g, source, proto, port):
        ip = ipaddress.IPv4Address(g["ip"])
        net = next((n for n in nets if ip in n), None)
        if net is None or net.network_address.packed[2] != integer(g["tenant_n"], 1, 254):
            raise ValueError("a site entry outside its tenant's private site")
        out.setdefault(str(net), []).append({"ip": str(ip), "proto": proto, "port": integer(port, 1, 65535), "source": source})

    for g in state.get("ports", []):
        if g.get("site_entry"):
            add(g, SITE_ENTRY, g["proto"], g["port"])
    for d in state.get("domains", []):
        if d.get("site_entry"):
            add(d, SITE_GATEWAY, "tcp", d["target_port"])
    return out


SITE_NFT = "/etc/carrel/sites.nft"
SITE_KEY = VPN_KEYS / "sites.key"
NET = Path("/sys/class/net")


def sites(state):
    """Bring the private-site star (PLAN 8.4, #1111) to the desired peers on an
    exit node: the nft table first, then the interface, its peers and one route
    per site /24 in the tenant VRF. Returns the exit node's public key and port,
    which a site's install needs. A failure stays here, as in vpn()."""
    if not public_ingress():
        return {}
    try:
        return site_apply(state)
    except Exception as e:  # noqa: BLE001 - reported to the control plane
        return {"error": f"{type(e).__name__}: {e}"[:300]}


def site_apply(state):
    try:
        peers = site_peers(state)
        access = {integer(p["site"], 1, 99): p.get("network_access") for p in state.get("site_peers", [])}
        entries = site_entries(state, peers)
        star = [
            {"octet": o, "tenant_n": int(prefix.split(".")[2]), "network_access": access.get(o), "entries": entries.get(prefix, [])}
            for o, _, prefix in peers
        ]
        rules = site_nft(star)
    except ValueError:
        # A refused star must not leave the running one in force: a site the
        # update removed would keep its peer and lab rules. Drop everything on
        # SITE_DEV until a good state arrives, then report the refusal.
        write(SITE_NFT, site_nft([]))
        run("nft", "-f", SITE_NFT)
        raise
    # The filter goes first, so the interface is never up without it; with no
    # site it still drops everything on SITE_DEV.
    write(SITE_NFT, rules)
    run("nft", "-c", "-f", SITE_NFT)
    run("nft", "-f", SITE_NFT)
    dev = SITE_DEV
    if not peers:
        site_main_routes(set())
        if (NET / dev).exists():
            run("ip", "link", "del", dev)
        (VPN_KEYS / f"{dev}.conf").unlink(missing_ok=True)
        return {}
    if not shutil.which("wg"):
        raise CommandFailure("wireguard-tools is not installed on the exit node")
    if not SITE_KEY.exists():
        VPN_KEYS.mkdir(mode=0o700, parents=True, exist_ok=True)
        private = run("wg", "genkey")
        with os.fdopen(os.open(SITE_KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(private + "\n")
    private = SITE_KEY.read_text().strip()
    if not (NET / dev).exists():
        run("ip", "link", "add", dev, "type", "wireguard")
    run("ip", "link", "set", dev, "master", "vrf_tenants", "mtu", str(VPN_MTU))
    conf = VPN_KEYS / f"{dev}.conf"
    write(conf, site_wg_conf(state, private), 0o600)
    run("wg", "syncconf", dev, conf)
    run("ip", "link", "set", dev, "up")
    wanted = {prefix for _, _, prefix in peers}
    for prefix in sorted(wanted):
        run("ip", "route", "replace", prefix, "dev", dev, "vrf", "vrf_tenants")
    # A site that left keeps no route: its /24 goes nowhere.
    for r in json.loads(run("ip", "-j", "route", "show", "vrf", "vrf_tenants", "dev", dev) or "[]"):
        if r.get("dst") not in wanted:
            run("ip", "route", "del", str(r.get("dst")), "dev", dev, "vrf", "vrf_tenants")
    site_main_routes(wanted)
    return {"public_key": run("wg", "pubkey", input=private), "port": SITE_PORT}


SITE_PROTO = 97  # the main-table routes site_main_routes owns


def site_main_routes(wanted):
    """The main table's way into the VRF for each site /24, as PVE's SDN
    makes for the lab /24s: the jump host (on vmbr98, in the main table)
    reaches a private machine only through it. Only routes with this
    protocol number are ever removed."""
    if not (NET / "xvrf_tenants").exists():
        return
    site_rules(wanted)
    for prefix in sorted(wanted):
        run("ip", "route", "replace", prefix, "via", "10.255.255.2", "dev", "xvrf_tenants", "proto", str(SITE_PROTO))
    for r in json.loads(run("ip", "-j", "route", "show", "proto", str(SITE_PROTO)) or "[]"):
        if r.get("dst") not in wanted:
            run("ip", "route", "del", str(r.get("dst")), "proto", str(SITE_PROTO))


SITE_RULE_PRIORITY = 1598  # before the public table rules of install-network.py (1599 and up)


def site_rules(wanted):
    """`to <site prefix> lookup main` for each live site (#1211). The jump
    host's SSH replies (priority 1605) and the exit node's own connections
    (1601) would otherwise take the public table and never reach a site.
    Only rules at this priority are ever removed."""
    have = set()
    for r in json.loads(run("ip", "-j", "rule", "show", "priority", str(SITE_RULE_PRIORITY)) or "[]"):
        dst = str(r.get("dst", ""))
        if r.get("dstlen") is not None and "/" not in dst:
            dst = f"{dst}/{r['dstlen']}"
        have.add(dst)
    for prefix in sorted(wanted - have):
        run("ip", "rule", "add", "to", prefix, "lookup", "main", "priority", str(SITE_RULE_PRIORITY))
    for prefix in sorted(have - wanted):
        run("ip", "rule", "del", "to", prefix, "lookup", "main", "priority", str(SITE_RULE_PRIORITY))


LAB_DEV = "wg-lab"
SITE_OWN_KEY = VPN_KEYS / "site.key"
SITE_OWN_PUB = VPN_KEYS / "site.pub"


def private_site():
    return SITE.exists() and site().get("private") is True


SITE_PREFIX = STATE / "site-prefix"


def checked_site_prefix(prefix):
    """A private site's 10.O.0.0/16 (PLAN 8.4): O from 1 to 99, never 10."""
    net = ipaddress.IPv4Network(str(prefix))
    o = net.network_address.packed[1]
    if net.prefixlen != 16 or net.network_address.packed[0] != 10 or not 1 <= o <= 99 or o == 10:
        raise ValueError("invalid private site prefix")
    return f"10.{o}"


def tenant_base():
    """The first 2 octets of the tenant networks on this node: 10.200 in the
    lab, 10.O on a private site, whose prefix the control plane sends (#1185)."""
    if not private_site():
        return "10.200"
    if not SITE_PREFIX.exists():
        raise ValueError("this private site has no prefix yet: it is set at its first reconciliation")
    return checked_site_prefix(SITE_PREFIX.read_text().strip())


def nameserver(n):
    """The guests' resolver: the lab's CT 101, or a private site's gateway (#1115)."""
    base = tenant_base()
    return "10.200.0.2" if base == "10.200" else f"{base}.{n}.1"


def site_key():
    """The private site's WireGuard key, made once (0600), with its public half
    in site.pub, which carrel-agent reports for the exit node's peer (#1108)."""
    if not SITE_OWN_KEY.exists():
        VPN_KEYS.mkdir(mode=0o700, parents=True, exist_ok=True)
        private = run("wg", "genkey")
        with os.fdopen(os.open(SITE_OWN_KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(private + "\n")
    private = SITE_OWN_KEY.read_text().strip()
    public = run("wg", "pubkey", input=private)
    if not SITE_OWN_PUB.exists() or SITE_OWN_PUB.read_text().strip() != public:
        write(SITE_OWN_PUB, public + "\n", 0o644)
    return private


def lab_peer(state):
    """The checked lab end of a private site's tunnel, or None."""
    peer = state.get("lab_peer")
    if not peer:
        return None
    if not WG_KEY.fullmatch(str(peer["public_key"])):
        raise ValueError("invalid lab public key")
    host, _, port = str(peer["endpoint"]).rpartition(":")
    # Any address the site can route to, such as staging's 198.18.61.0/24,
    # but never one inside the tenant ranges or one that leaves no host.
    address = ipaddress.IPv4Address(host)
    if (
        address in ipaddress.IPv4Network("10.0.0.0/8")
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or not port.isdigit()
        or not 1 <= int(port) <= 65535
    ):
        raise ValueError("invalid lab endpoint")
    allowed = []
    for a in peer["allowed_ips"]:
        net = ipaddress.IPv4Network(str(a))
        # The lab's tenant /24s and the jump host only: never the infra range or the site's own.
        if not net.subnet_of(ipaddress.IPv4Network("10.200.0.0/16")) or (net.prefixlen < 24) or (
            net.network_address.packed[2] == 0 and str(net) not in ("10.200.0.4/32", f"{SITE_ENTRY}/32", f"{SITE_GATEWAY}/32")
        ):
            raise ValueError("a lab address outside the tenant lab and the jump host")
        allowed.append(str(net))
    return {"public_key": peer["public_key"], "endpoint": f"{host}:{port}", "allowed": sorted(set(allowed))}


PRIVATE_HOSTS = STATE / "private-hosts"


def private_hosts(state):
    """The .internal names of a private site's machines for its node's resolver
    (#1115), in the format gateway-sync.py writes for CT 101."""
    slugs = {}
    for t in state["tenants"]:
        n, _ = tenant_config(t)
        slugs[n] = t["slug"]
    lines = []
    for m in state.get("machines", []):
        n = integer(m["tenant_n"], 1, 254)
        if n in slugs:
            lines.append(f"{ipaddress.IPv4Address(m['ip'])} {label(m['name'])}.{slugs[n]}.internal")
    return "".join(line + "\n" for line in sorted(lines))


def resolver(state):
    """Write the names and have the resolver read them again, on a private
    site's node only. A failure stays here, as in vpn()."""
    if not private_site():
        return {}
    try:
        # Readable by dnsmasq, which reads it again after dropping root.
        if write(PRIVATE_HOSTS, private_hosts(state), 0o644):
            run("systemctl", "reload-or-restart", "carrel-resolver")
        return {}
    except Exception as e:  # noqa: BLE001 - reported to the control plane
        return {"error": f"{type(e).__name__}: {e}"[:300]}


def site_link(state):
    """A private site's end of its tunnel to the lab (#1182): wg-lab in the tenant
    VRF, one peer (the lab exit node), routes to the owner's lab and the jump
    host. Only on a private site's node. A failure stays here, as in vpn()."""
    if not private_site():
        return {}
    try:
        if not shutil.which("wg"):
            raise CommandFailure("wireguard-tools is not installed")
        private = site_key()
        peer = lab_peer(state)
        dev = LAB_DEV
        conf = VPN_KEYS / f"{dev}.conf"
        if peer is None:
            # The exit node has not reported yet: the key is ready, no link.
            if (NET / dev).exists():
                run("ip", "link", "del", dev)
            conf.unlink(missing_ok=True)
            return {}
        if not (NET / dev).exists():
            run("ip", "link", "add", dev, "type", "wireguard")
        run("ip", "link", "set", dev, "master", "vrf_tenants", "mtu", str(VPN_MTU))
        # A fixed port: wg syncconf without one picks a new port on every
        # reconcile, and the exit node then sends to a NAT mapping that is gone
        # until the next keepalive (staging run, #568).
        text = f"[Interface]\nListenPort = {SITE_PORT}\nPrivateKey = {private}\n\n[Peer]\nPublicKey = {peer['public_key']}\nEndpoint = {peer['endpoint']}\n"
        text += f"AllowedIPs = {', '.join(peer['allowed'])}\nPersistentKeepalive = 25\n"
        write(conf, text, 0o600)
        run("wg", "syncconf", dev, conf)
        run("ip", "link", "set", dev, "up")
        for a in peer["allowed"]:
            run("ip", "route", "replace", a, "dev", dev, "vrf", "vrf_tenants")
        for r in json.loads(run("ip", "-j", "route", "show", "vrf", "vrf_tenants", "dev", dev) or "[]"):
            dst = str(r.get("dst"))
            if dst not in peer["allowed"] and dst + "/32" not in peer["allowed"]:
                run("ip", "route", "del", dst, "dev", dev, "vrf", "vrf_tenants")
        return {"linked": True}
    except Exception as e:  # noqa: BLE001 - reported to the control plane
        return {"error": f"{type(e).__name__}: {e}"[:300]}


def vpn(state):
    """Bring each tenant's WireGuard interface to the desired peers; returns
    the public key and port of each, which the control plane hands to clients.
    The private keys stay in VPN_KEYS on this node. A failure here stays here:
    the rest of the reconciliation, every other tenant's included, goes on."""
    if not public_ingress():
        return {}
    try:
        return vpn_apply(vpn_clients(state))
    except Exception as e:  # noqa: BLE001 - reported to the control plane
        return {"error": f"{type(e).__name__}: {e}"[:300]}


def vpn_apply(tenants):
    # The filter goes first, so no interface is ever up without it.
    rules = vpn_nft(tenants)
    write("/etc/carrel/vpn.nft", rules)
    run("nft", "-c", "-f", "/etc/carrel/vpn.nft")
    run("nft", "-f", "/etc/carrel/vpn.nft")
    if tenants and not shutil.which("wg"):
        raise CommandFailure("wireguard-tools is not installed on the exit node")
    out = {}
    for n, peers in sorted(tenants.items()):
        dev = f"wg-t{n:03d}"
        key = VPN_KEYS / f"t{n:03d}.key"
        if not key.exists():
            VPN_KEYS.mkdir(mode=0o700, parents=True, exist_ok=True)
            # The key first, then a file created 0600: a failed genkey leaves
            # no empty key behind, and the file is never readable in between.
            private = run("wg", "genkey")
            with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(private + "\n")
        private = key.read_text().strip()
        if not Path(f"/sys/class/net/{dev}").exists():
            run("ip", "link", "add", dev, "type", "wireguard")
        run("ip", "link", "set", dev, "master", "vrf_tenants", "mtu", str(VPN_MTU))
        run("ip", "address", "replace", f"10.201.{n}.1/24", "dev", dev)
        conf = f"[Interface]\nListenPort = {VPN_PORT_BASE + n}\nPrivateKey = {private}\n"
        conf += "".join(f"\n[Peer]\nPublicKey = {k}\nAllowedIPs = {a}/32\n" for k, a in sorted(peers))
        path = VPN_KEYS / f"{dev}.conf"
        write(path, conf, 0o600)
        run("wg", "syncconf", dev, path)
        run("ip", "link", "set", dev, "up")
        out[str(n)] = {"public_key": run("wg", "pubkey", input=private), "port": VPN_PORT_BASE + n}
    # A tenant without clients, or suspended, keeps no interface.
    for link in Path("/sys/class/net").glob("wg-t*"):
        if re.fullmatch(r"wg-t\d{3}", link.name) and int(link.name[4:]) not in tenants:
            run("ip", "link", "del", link.name)
            (VPN_KEYS / f"{link.name}.conf").unlink(missing_ok=True)
    return out


# IPv6 (issue #142, PLAN 6.13): one routed site block (a /32 to a /48) over a
# WireGuard tunnel from the first exit node into the tenant VRF, no NAT. The
# tenant pool inside it (its first /48 unless "tenants" names one) gives tenant
# N a block 12 bits longer, N written in decimal digits, and its network the
# first /64 of that: with a /48 pool, 10.200.17.11 is <pool>:170::11 in
# <pool>:170::/60, and the gateway is ::1. A machine opts in (m["ipv6"]).
# No ipv6 block, nothing changes.
V6_DEV = "wg-v6"
# 31000 itself is no tenant's VPN port (31000 + N, N >= 1); grantable() keeps it.
V6_PORT = VPN_PORT_BASE
V6_FWMARK = "0x60"
# Marks the unreachable route for the site block, so removal finds it without
# the block: unused addresses fail here instead of going back into the tunnel.
V6_PROTO = 96
# ifupdown2 owns what its files declare: every SDN apply runs ifreload -a, which
# strips an address or a VRF route it was not told about (issue #336).
V6_IFACE = Path("/etc/network/interfaces.d/carrel-v6")
V6_OWNED = STATE / "ipv6-prefixes.json"  # install-network.py's PUBLIC_MARK: the tunnel leaves by the public uplink.


def site_ipv6():
    """The site's checked IPv6 block, or None."""
    if not SITE.exists():
        return None
    block = site().get("ipv6")
    if block is None:
        return None
    prefix, tenants = v6_prefixes(block)
    host, _, port = str(block["peer"]["endpoint"]).rpartition(":")
    ipaddress.IPv4Address(host)
    if not port.isdigit():
        raise ValueError("ipv6.peer.endpoint must be IPv4:port")
    integer(int(port), 1, 65535)
    if not WG_KEY.fullmatch(str(block["peer"]["public_key"])):
        raise ValueError("invalid ipv6 peer public key")
    return {"prefix": str(prefix), "tenants": str(tenants), "endpoint": f"{host}:{int(port)}",
            "public_key": block["peer"]["public_key"], "mtu": integer(block.get("mtu", VPN_MTU), 1280, VPN_MTU)}


def v6_prefixes(block):
    """The routed site block and the tenant pool inside it. The pool leaves 12
    bits for the tenant number and the rest, up to a /64, for its networks."""
    prefix = ipaddress.IPv6Network(block["prefix"])
    if not 32 <= prefix.prefixlen <= 48 or not prefix.is_global:
        raise ValueError("ipv6.prefix must be a global /32 to /48")
    tenants = ipaddress.IPv6Network(block["tenants"]) if block.get("tenants") else next(prefix.subnets(new_prefix=48))
    if not tenants.subnet_of(prefix) or tenants.prefixlen > 52:
        raise ValueError("ipv6.tenants must be a /52 or shorter inside ipv6.prefix")
    return prefix, tenants


def v6_tenant(tenants, n):
    """Tenant N's block: 12 bits after the pool spell N in decimal digits."""
    pool = ipaddress.IPv6Network(tenants)
    length = pool.prefixlen + 12
    return ipaddress.IPv6Network((int(pool.network_address) | int(str(integer(n, 1, 254)), 16) << (128 - length), length))


def v6_net(tenants, n):
    """Tenant N's network: the first /64 of its block."""
    return ipaddress.IPv6Network((v6_tenant(tenants, n).network_address, 64))


def v6_renumbered(subnets, v6, n):
    """Tenant N's IPv6 subnets left by an earlier numbering: a /64 in the site
    block, outside the tenant's own block. Anything inside its block stays
    (room for more networks), and so does anything outside the site block."""
    if not v6:
        return []
    site6 = ipaddress.IPv6Network(v6["prefix"])
    own = v6_tenant(v6["tenants"], n)
    out = []
    for x in subnets:
        cidr = str(x.get("cidr", ""))
        if ":" not in cidr:
            continue
        net = ipaddress.IPv6Network(cidr)
        if net.prefixlen == 64 and net.subnet_of(site6) and not net.subnet_of(own):
            out.append(x)
    return out


def v6_address(tenants, m):
    """A machine's address: its IPv4 host number, in decimal digits, in its tenant's /64."""
    n = m["tenant_n"]
    address = ipaddress.IPv4Address(m["ip"])
    if address not in ipaddress.IPv4Network(f"10.200.{n}.0/24") or not 2 <= int(address) % 256 <= 254:
        raise ValueError("machine address outside its tenant network")
    return v6_net(tenants, n).network_address + int(str(int(address) % 256), 16)


def link_local(mac):
    """The EUI-64 link-local address of a MAC (RFC 4291 appendix A)."""
    b = bytes.fromhex(mac.replace(":", ""))
    if len(b) != 6:
        raise ValueError("invalid MAC address")
    eui = bytes([b[0] ^ 2]) + b[1:3] + b"\xff\xfe" + b[3:]
    return str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + eui))


def nd_nft(machines):
    """Neighbour advertisements from a guest name only its own addresses.

    The IPv6 twin of the ipfilter ARP check: the firewall's ndp option checks
    the source address, not the target, so a guest could otherwise answer for
    the gateway or a neighbour and take their traffic within its tenant."""
    rules = []
    for m, address6 in machines:
        dev = f"{'tap' if m['kind'] == 'vm' else 'veth'}{machine(m)}i0"
        rules.append(f'iifname "{dev}" icmpv6 type nd-neighbor-advert icmpv6 taddr {{ {address6}, {link_local(m["mac"])} }} accept')
        rules.append(f'iifname "{dev}" icmpv6 type nd-neighbor-advert counter drop')
    body = "\n".join("  " + r for r in rules)
    return f"""add table bridge carrel_nd
flush table bridge carrel_nd
table bridge carrel_nd {{
 chain prerouting {{
  type filter hook prerouting priority -200; policy accept;
{body}
 }}
}}
"""


def v6_iface(v6):
    """The tunnel as ifupdown2 sees it, so an ifreload keeps its VRF, address and
    the site block's unreachable route. The key and peer stay with wg syncconf: a
    reload never deletes the link. The default route is v6_watchdog's alone: a
    reload must not bring back one it withdrew for a stale handshake (#350)."""
    gateway = ipaddress.IPv6Network(v6["prefix"]).network_address + 1
    return f"""# Written by the Carrel node agent: the site IPv6 tunnel (issue #142).
auto {V6_DEV}
iface {V6_DEV}
    pre-up ip link add {V6_DEV} type wireguard 2>/dev/null || true
    vrf vrf_tenants
    mtu {v6["mtu"]}
    address {gateway}/128
    post-up ip -6 route replace vrf vrf_tenants unreachable {v6["prefix"]} proto {V6_PROTO}
"""


IPV6_CONF = Path("/proc/sys/net/ipv6/conf")


def untracked_na(value):
    """RFC 9131 on the tenant bridges. Every node answers as the gateway with
    the same MAC, so a guest's reply to the exit node's solicitation lands on
    the guest's own node. With 2 that node learns the address from it, and
    EVPN gives the exit node a host route. Without it a guest that moved, or
    never spoke from its global address, is unreachable from the tunnel (#336).
    2 takes only addresses in the bridge's own subnets; carrel_nd keeps each
    guest to its own address."""
    for f in sorted(IPV6_CONF.glob("t[0-9][0-9][0-9]/accept_untracked_na")):
        if f.read_text().strip() != str(value):
            f.write_text(str(value))


ND_RULES = Path("/etc/carrel/nd.nft")


def nd_install(rules):
    # Check on a staged path: a rejected file must never become the boot file.
    staged = ND_RULES.with_name(ND_RULES.name + ".new")
    write(staged, rules)
    try:
        run("nft", "-c", "-f", staged)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    os.replace(staged, ND_RULES)
    run("nft", "-f", ND_RULES)
ND_UNIT_FILE = Path("/etc/systemd/system/carrel-nd.service")


def nd_remove():
    """No guest has IPv6 any more: the filter and its boot unit go. The rules
    file goes last, so a failed run is retried by the next reconcile."""
    # Gone already after a reboot (the unit was disabled); any other failure stops here.
    if subprocess.run(["nft", "list", "table", "bridge", "carrel_nd"], capture_output=True, check=False).returncode == 0:
        run("nft", "delete", "table", "bridge", "carrel_nd")
    if ND_UNIT_FILE.exists():
        run("systemctl", "disable", "--now", "carrel-nd")
        ND_UNIT_FILE.unlink()
        run("systemctl", "daemon-reload")
    untracked_na(0)
    ND_RULES.unlink(missing_ok=True)


ND_UNIT = """[Unit]
Description=Carrel neighbour advertisement filter
After=network.target
Before=pve-guests.service
ConditionPathExists=/etc/carrel/nd.nft
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/nd.nft
ExecStart=/bin/sh -c 'for f in /proc/sys/net/ipv6/conf/t[0-9][0-9][0-9]/accept_untracked_na; do [ -e "$$f" ] || continue; echo 2 > "$$f"; done'
[Install]
WantedBy=multi-user.target
"""


def machine_ipv6(m, v6):
    """The machine's IPv6 address when the site has IPv6 and the machine opted in, else None."""
    if not v6 or m.get("ipv6") is not True:
        return None
    return str(v6_address(v6["tenants"], m))


def v6_nft(v6, addresses):
    """Only opted-in machines are reachable through the tunnel, and only they
    leave by it; nothing with a source inside the site's own /48 comes in."""
    allowed = ", ".join(sorted(addresses))
    accept_in = f'  iifname "{V6_DEV}" ip6 daddr {{ {allowed} }} accept\n' if addresses else ""
    accept_out = f'  oifname "{V6_DEV}" ip6 saddr {{ {allowed} }} accept\n' if addresses else ""
    return f"""add table inet carrel_v6
flush table inet carrel_v6
table inet carrel_v6 {{
 chain prerouting {{
  type filter hook prerouting priority -150; policy accept;
  iifname "{V6_DEV}" ip6 saddr {v6["prefix"]} counter drop
{accept_in}  iifname "{V6_DEV}" counter drop
 }}
 chain forward {{
  type filter hook forward priority -25; policy accept;
{accept_out}  oifname "{V6_DEV}" counter drop
 }}
}}
"""


def ipv6_apply(v6, addresses):
    # The filter goes first, so the tunnel is never up without it.
    rules = v6_nft(v6, addresses)
    write("/etc/carrel/v6.nft", rules)
    run("nft", "-c", "-f", "/etc/carrel/v6.nft")
    run("nft", "-f", "/etc/carrel/v6.nft")
    if not shutil.which("wg"):
        raise CommandFailure("wireguard-tools is not installed on the exit node")
    key = VPN_KEYS / "v6.key"
    if not key.exists():
        VPN_KEYS.mkdir(mode=0o700, parents=True, exist_ok=True)
        private = run("wg", "genkey")
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(private + "\n")
    private = key.read_text().strip()
    if not Path(f"/sys/class/net/{V6_DEV}").exists():
        run("ip", "link", "add", V6_DEV, "type", "wireguard")
    run("ip", "link", "set", V6_DEV, "master", "vrf_tenants", "mtu", str(v6["mtu"]))
    # A source for the tunnel's own ICMPv6 (Packet Too Big) inside the site's prefix.
    run("ip", "-6", "address", "replace", str(ipaddress.IPv6Network(v6["prefix"]).network_address + 1) + "/128", "dev", V6_DEV)
    write(V6_IFACE, v6_iface(v6), 0o644)
    conf = (f"[Interface]\nListenPort = {V6_PORT}\nPrivateKey = {private}\nFwMark = {V6_FWMARK}\n"
            f"\n[Peer]\nPublicKey = {v6['public_key']}\nEndpoint = {v6['endpoint']}\nAllowedIPs = ::/0\n"
            # Carrel calls out and keeps the path open: the public input chain
            # then lets the answers in as an established flow.
            "PersistentKeepalive = 25\n")
    path = VPN_KEYS / f"{V6_DEV}.conf"
    write(path, conf, 0o600)
    run("wg", "syncconf", V6_DEV, path)
    run("ip", "link", "set", V6_DEV, "up")
    # Without this a withdrawn tunnel route falls through to the main table
    # instead of failing fast.
    run("ip", "-6", "route", "replace", "vrf", "vrf_tenants", *V6_UNREACHABLE)
    run("ip", "-6", "route", "replace", "vrf", "vrf_tenants", "default", "dev", V6_DEV)
    v6_unreachable(v6["prefix"])
    out = {"public_key": run("wg", "pubkey", input=private), "port": V6_PORT}
    # The route above is only kept while the tunnel is alive.
    # The vip-probe loop runs it too, without the lock: a failure here is
    # reported beside the key and port, never instead of them.
    try:
        watch = v6_watchdog()
    except Exception as e:  # noqa: BLE001 - reported to the control plane
        out["watchdog_error"] = f"{type(e).__name__}: {e}"[:300]
        return out
    if watch and watch["handshake"] is not None:
        out["handshake"] = watch["handshake"]
    return out


# A tunnel without a recent handshake black-holes IPv6: withdraw the default
# route so it fails fast, and restore it when a fresh handshake appears. Run by
# the reconcile and by the vip-probe loop, the agent's one periodic hook.
V6_STALE = 180
# Last resort in the VRF's IPv6 table, behind the tunnel route.
V6_UNREACHABLE = ("unreachable", "default", "metric", "4278198272")


def v6_watchdog(run=run, now=time.time):
    """Returns None on a node without the tunnel (nothing touched), else
    {"handshake": age in seconds or None if never, "route": whether it is installed}."""
    if not Path(f"/sys/class/net/{V6_DEV}").exists():
        return None
    def sample():
        stamps = [int(line.split()[1]) for line in run("wg", "show", V6_DEV, "latest-handshakes").splitlines() if len(line.split()) == 2]
        stamp = max(stamps, default=0)
        age = max(0, int(now()) - stamp) if stamp else None
        return age, age is not None and age <= V6_STALE

    age, fresh = sample()
    route = ["-6", "route", "show", "vrf", "vrf_tenants", "default", "dev", V6_DEV]
    present = bool(run("ip", *route))
    if fresh and not present:
        run("ip", "-6", "route", "replace", "vrf", "vrf_tenants", "default", "dev", V6_DEV)
        present = True
    elif not fresh and present:
        # The other caller may have restored the route on a new handshake since
        # the sample above: look again right before deleting a healthy route.
        age, fresh = sample()
        if fresh:
            return {"handshake": age, "route": True}
        try:
            run("ip", "-6", "route", "del", "vrf", "vrf_tenants", "default", "dev", V6_DEV)
        except CommandFailure:
            # The other caller may have withdrawn it first: only a route still there is a failure.
            if run("ip", *route):
                raise
        present = False
    return {"handshake": age, "route": present}


def v6_unreachable(prefix=None):
    """The site block's unreachable route in the tenant VRF: exactly this one, or none."""
    for line in run("ip", "-6", "route", "show", "vrf", "vrf_tenants", "proto", str(V6_PROTO)).splitlines():
        old = line.split()[1] if line.startswith("unreachable ") else None
        if old and old != prefix:
            run("ip", "-6", "route", "del", "vrf", "vrf_tenants", "unreachable", old, "proto", str(V6_PROTO))
    if prefix:
        run("ip", "-6", "route", "replace", "vrf", "vrf_tenants", "unreachable", prefix, "proto", str(V6_PROTO))


def ipv6_remove():
    """Take the tunnel and its filter away: the site has no ipv6 block, or this
    node is no longer the first exit node. Nothing to do on a node that never had them."""
    # The file first: an ifreload in between must not bring the link back.
    V6_IFACE.unlink(missing_ok=True)
    if Path(f"/sys/class/net/{V6_DEV}").exists():
        run("ip", "link", "del", V6_DEV)
    if Path("/sys/class/net/vrf_tenants").exists():
        v6_unreachable()
    if Path("/etc/carrel/v6.nft").exists():
        # Nothing loads it at boot: after a restart the table is already gone.
        subprocess.run(["nft", "delete", "table", "inet", "carrel_v6"], capture_output=True, check=False)
        Path("/etc/carrel/v6.nft").unlink()
    (VPN_KEYS / f"{V6_DEV}.conf").unlink(missing_ok=True)


def ipv6(state, v6):
    """The site tunnel on the first exit node; its public key and port for the
    peer's operator. A failure here stays here, like the client VPN's."""
    try:
        if not v6 or not public_ingress():
            ipv6_remove()
            return {}
        return ipv6_apply(v6, [a for a in (machine_ipv6(m, v6) for m in state["machines"]) if a])
    except Exception as e:  # noqa: BLE001 - reported to the control plane
        return {"error": f"{type(e).__name__}: {e}"[:300]}


def first_exit_node():
    # The first exit node reconciles before the others. It alone serves
    # private DHCP (a private network is one layer 2 segment across the
    # nodes: one DHCP server and one .1) and writes cluster-wide files.
    # A private site has no exit node: its first node does this (PLAN 8.4).
    s = site()
    if s.get("private") is True:
        return s["nodes"][0]["name"] == NODE
    return s["exit_nodes"][0] == NODE


def private_dhcp(state, serve=True):
    """Each DHCP server lives in its own unrouted namespace, never on the host LAN."""
    infra_path = Path("/etc/carrel/infra.nft")
    if infra_path.exists():
        infra = infra_path.read_text()
        reporter_rule = '  oifname "vmbr98" ip saddr 10.200.0.0/16 ip daddr 10.200.0.3 tcp dport 8080 accept\n'
        if reporter_rule not in infra:
            anchor = '  oifname "vmbr98" counter drop\n'
            if anchor not in infra:
                raise RuntimeError("unrecognized infrastructure firewall; reporter rule not installed")
            proposed = infra.replace(anchor, reporter_rule + anchor)
            write("/etc/carrel/infra.nft.next", proposed)
            run("nft", "-c", "-f", "/etc/carrel/infra.nft.next")
            write(infra_path, proposed)
            run("nft", "-f", str(infra_path))
    unit = """[Unit]
Description=Carrel isolated DHCP %i
After=network.target
[Service]
ExecStart=/usr/sbin/ip netns exec carrel-%i /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/carrel/private-%i.conf --user=root
Restart=on-failure
RestartSec=3
"""
    if write("/etc/systemd/system/carrel-private-dhcp@.service", unit):
        run("systemctl", "daemon-reload")
    wanted = {net["id"] for net in state["networks"] if net.get("mode") == "managed"} if serve else set()
    existing = {path.stem.removeprefix("private-") for path in Path("/etc/carrel").glob("private-p*.conf")}
    existing.update(path.name.removeprefix("carrel-") for path in Path("/run/netns").glob("carrel-p*"))
    existing.update(path.name.removeprefix("d") for path in Path("/sys/class/net").glob("dp*"))
    for id in sorted(existing):
        if not re.fullmatch(r"p[0-9]{5}", id) or id in wanted:
            continue
        run("systemctl", "stop", f"carrel-private-dhcp@{id}")
        # Removing a namespace also asynchronously removes its veth peer. Delete
        # the host end first to avoid racing that removal on a subsequent command.
        if Path("/sys/class/net/d" + id).exists():
            run("ip", "link", "delete", "d" + id)
        if Path("/run/netns/carrel-" + id).exists():
            run("ip", "netns", "delete", "carrel-" + id)
        Path(f"/etc/carrel/private-{id}.conf").unlink(missing_ok=True)
        (STATE / f"{id}.leases").unlink(missing_ok=True)
    for net in state["networks"]:
        n, serial = integer(net["tenant_n"], 1, 254), integer(net["serial"], 1, 99)
        id = f"p{n:03d}{serial:02d}"
        # Private bridges carry guest traffic only; the host has no IP on them.
        ipv6 = Path(f"/proc/sys/net/ipv6/conf/{id}/disable_ipv6")
        if ipv6.exists():
            ipv6.write_text("1")
        if net.get("mode") != "managed" or not serve:
            continue
        subnet = ipaddress.IPv4Network(net["cidr"])
        if subnet.prefixlen not in (24, 25) or not subnet.is_private:
            raise ValueError("invalid managed subnet")
        ns, uplink, interface = "carrel-" + id, "d" + id, "h" + id
        if not Path("/run/netns/" + ns).exists():
            run("ip", "netns", "add", ns)
        if not Path("/sys/class/net/" + uplink).exists():
            run("ip", "link", "add", uplink, "type", "veth", "peer", "name", interface)
            run("ip", "link", "set", interface, "netns", ns)
        run("ip", "link", "set", uplink, "master", id)
        run("ip", "link", "set", uplink, "mtu", 1450, "up")
        run("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
        run("ip", "netns", "exec", ns, "ip", "link", "set", interface, "mtu", 1450, "up")
        address = str(subnet.network_address + 1)
        run("ip", "netns", "exec", ns, "ip", "address", "replace", f"{address}/{subnet.prefixlen}", "dev", interface)
        conf = ["port=0", "bind-interfaces", "dhcp-authoritative", "log-dhcp", f"interface={interface}",
                f"dhcp-leasefile=/var/lib/carrel/{id}.leases", f"dhcp-range={subnet.network_address},static,{subnet.netmask},12h",
                "dhcp-option=option:router", "dhcp-option=option:dns-server", "dhcp-option=option:mtu,1450"]
        for m in state["machines"]:
            for nic in m["nics"]:
                if nic["network"] == id and nic.get("ip"):
                    ip = ipaddress.IPv4Address(nic["ip"])
                    if ip not in subnet or not re.fullmatch(r"02:cb:[0-9a-f:]{11}", nic["mac"]):
                        raise ValueError("invalid private lease")
                    conf.append(f"dhcp-host={nic['mac']},{ip},12h")
        changed = write(f"/etc/carrel/private-{id}.conf", "\n".join(conf) + "\n")
        run("dnsmasq", "--test", "--conf-file=" + f"/etc/carrel/private-{id}.conf")
        run("systemctl", "restart" if changed else "start", f"carrel-private-dhcp@{id}")
    bridges = [f'"p{integer(n["tenant_n"], 1, 254):03d}{integer(n["serial"], 1, 99):02d}"' for n in state["networks"]]
    rule = "meta ibrname { " + ", ".join(bridges) + " } drop" if bridges else ""
    nft = "add table bridge carrel_private_host\nflush table bridge carrel_private_host\n"
    nft += "table bridge carrel_private_host {\n chain input {\n type filter hook input priority -200; policy accept;\n " + rule + "\n }\n}\n"
    write("/etc/carrel/private-host.nft", nft)
    run("nft", "-c", "-f", "/etc/carrel/private-host.nft")
    run("nft", "-f", "/etc/carrel/private-host.nft")
    firewall_unit = """[Unit]
Description=Carrel private bridges cannot reach the host
After=network.target
Before=pve-guests.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/private-host.nft
[Install]
WantedBy=multi-user.target
"""
    if write("/etc/systemd/system/carrel-private-host.service", firewall_unit):
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "carrel-private-host")


def nic_value(m, nic):
    index = integer(nic["index"], 1, 7)
    network = nic["network"]
    if not re.fullmatch(f"p{m['tenant_n']:03d}[0-9]{{2}}", network):
        raise ValueError("invalid private network")
    mac = nic["mac"]
    if not re.fullmatch(r"02:c[bc]:[0-9a-f:]{11}", mac):
        raise ValueError("invalid private MAC")
    base = f"bridge={network},firewall=0"
    if m["kind"] == "vm":
        return f"virtio={mac},{base},mtu=1"
    address = f"{ipaddress.IPv4Address(nic['ip'])}/{integer(nic['prefix'], 24, 25)}" if nic.get("ip") else "manual"
    return f"name=eth{index},type=veth,hwaddr={mac},mtu=1450,ip={address},{base}"


def sdn_owed(links_missing, first, wait=30):
    """Whether this node must reload SDN for tenant links it lacks. The first
    node applies new VNets for the whole cluster, and that reload usually
    brings the links to the others too (issue #48): they wait for it and
    reload only if the links are still missing, not once per node."""
    if not links_missing():
        return False
    if first:
        return True
    for _ in range(wait):
        time.sleep(1)
        if not links_missing():
            return False
    return True


REPLAY_UNIT = """[Unit]
Description=Carrel node replay of its last desired state (issue #603)
After=pve-cluster.service networking.service
[Service]
Type=oneshot
ExecStart=/usr/local/lib/carrel/node-agent.py replay
Restart=on-failure
RestartSec=30
TimeoutStartSec=600
[Install]
WantedBy=multi-user.target
"""


PENDING = STATE / "reconcile.pending"


def legacy_site_access(state):
    """A saved state from before #1146 sends no network_access on its site
    peers; that release read the missing key as "tenant". Only boot replay
    migrates it: a live reconcile must name it."""
    peers = state.get("site_peers")
    if not isinstance(peers, list):
        return state
    return dict(state, site_peers=[dict(p, network_access="tenant") if isinstance(p, dict) and "network_access" not in p else p for p in peers])


def replay():
    """At boot, bring back what lives only in /run: private DHCP namespaces and
    VPN interfaces, from the state the last reconcile stored.

    Only this node's own part: SDN and guest firewalls are cluster-wide, and a
    node that was down may hold an older state than the cluster, so it never
    writes them here. The control plane's next reconcile does the rest."""
    saved = STATE / "desired.json"
    if not saved.exists():
        return {"replayed": False}
    if PENDING.exists():
        # A reconcile died after it began writing node files and before it saved
        # desired.json, so the stored state is older than what is on disk.
        # Exit 0 so systemd does not retry; the next reconcile redoes the work.
        return {"replayed": False, "skipped": "pending reconcile"}
    with (STATE / "node.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = legacy_site_access(json.loads(saved.read_text()))
        # Every node runs private_dhcp: it also turns IPv6 off on the private
        # bridges and cleans stale namespaces. Only the first exit node serves;
        # vpn() and ipv6() check public_ingress() themselves.
        private_dhcp(state, serve=first_exit_node())
        tunnels = vpn(state)
        star = sites(state)
        link = site_link(state)
        site6 = ipv6(state, site_ipv6())
    if "error" in tunnels:
        # Exit non-zero, so systemd tries again (Restart=on-failure).
        raise RuntimeError("VPN replay failed: " + str(tunnels["error"]))
    if "error" in site6:
        raise RuntimeError("IPv6 replay failed: " + str(site6["error"]))
    if "error" in star:
        raise RuntimeError("private site replay failed: " + str(star["error"]))
    if "error" in link:
        raise RuntimeError("lab link replay failed: " + str(link["error"]))
    return {"replayed": True, **desired_info(), "vpn_tenants": sorted(tunnels)}


def desired_info():
    """The revision of the stored state and when it was applied (#603)."""
    path = STATE / "desired-revision.json"
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {"revision": None}


def reconcile(state, first=True, revision=None):
    config = json.loads(CONFIG.read_text())
    changed = []
    # One fresh observation per reconciliation. Mutations remain serialized
    # by the node adapter's infrastructure lock.
    vnets, subnets_by_vnet = topology_read()
    v6 = site_ipv6()
    # Site file values this reconcile reads are checked before the marker: a
    # bad value must not leave reconcile.pending, which makes the boot replay
    # skip restoring DHCP (#1343).
    if SITE.exists() and not public_ingress() and private_entry():
        check_interfaces(entry_interfaces(site()))
    # From here on, node files change. Until desired.json is saved, a boot
    # replay would bring back older state, so it stays out (see replay).
    write(PENDING, "")
    if private_site():
        # Before anything uses tenant_base(); a lab state has no prefix.
        checked_site_prefix(state["site_prefix"])
        write(SITE_PREFIX, str(state["site_prefix"]) + "\n")
    pool_adopt()
    base = tenant_base()
    for t in state["tenants"]:
        n, vnet = tenant_config(t)
        if ensure(
            "/cluster/sdn/vnets", "vnet", vnet, existing=vnets, zone="tenants", tag=100000 + n, alias="carrel-" + t["slug"]
        ):
            changed.append(vnet)
        subnets = subnets_by_vnet.get(vnet, [])
        want = f"{base}.{n}.0/24"
        if private_site():
            # A site paired again gets a new 10.O (approval never hands an
            # octet out twice): the old /24 goes, so the new one can be made
            # (staging run, #568). Guests left on it were the revoked site's.
            for x in subnets:
                cidr = str(x.get("cidr", ""))
                if ":" not in cidr and cidr != want:
                    api("delete", f"/cluster/sdn/vnets/{vnet}/subnets/{x['subnet']}")
                    changed.append(f"removed-{x['subnet']}")
            subnets = [x for x in subnets if ":" in str(x.get("cidr", "")) or str(x.get("cidr", "")) == want]
        if not subnets:
            api(
                "create",
                f"/cluster/sdn/vnets/{vnet}/subnets",
                subnet=want,
                type="subnet",
                gateway=f"{base}.{n}.1",
                snat=1,
            )
            changed.append(f"subnet-{n}")
        net6 = v6_net(v6["tenants"], n) if v6 else None
        for x in v6_renumbered(subnets, v6, n):
            api("delete", f"/cluster/sdn/vnets/{vnet}/subnets/{x['subnet']}")
            changed.append(f"removed-{x['subnet']}")
        if net6 and not any(x.get("cidr") == str(net6) for x in subnets):
            # Routed, never translated: the addresses are the machines' own.
            api("create", f"/cluster/sdn/vnets/{vnet}/subnets", subnet=str(net6), type="subnet",
                gateway=str(net6.network_address + 1), snat=0)
            changed.append(f"subnet6-{n}")
    # The prefixes this node has made subnets in (V6_OWNED). Only subnets
    # inside one of them, and outside the current prefix, are taken away: a
    # site that never had an ipv6 block deletes nothing.
    owned = [ipaddress.IPv6Network(p) for p in json.loads(V6_OWNED.read_text())] if V6_OWNED.exists() else []
    if v6 and ipaddress.IPv6Network(v6["prefix"]) not in owned:
        owned.append(ipaddress.IPv6Network(v6["prefix"]))
        write(V6_OWNED, json.dumps([str(p) for p in owned]))
    stale = [p for p in owned if not (v6 and str(p) == v6["prefix"])]
    for vnet, subnets in subnets_by_vnet.items():
        for x in subnets:
            cidr = str(x.get("cidr", ""))
            # A new block can contain an old one (a /48 grown to its /44): what
            # is inside the current block stays, and the loop above renumbers it.
            current = v6 and ipaddress.IPv6Network(cidr).subnet_of(ipaddress.IPv6Network(v6["prefix"])) if ":" in cidr else False
            if ":" in cidr and not current and any(ipaddress.IPv6Network(cidr).subnet_of(p) for p in stale):
                api("delete", f"/cluster/sdn/vnets/{vnet}/subnets/{x['subnet']}")
                changed.append(f"removed-{x['subnet']}")
    if state.get("fetch"):
        # The fetch network (PLAN 6.1, N = 255): only the fetch container.
        if ensure("/cluster/sdn/vnets", "vnet", "t255", existing=vnets, zone="tenants", tag=100255, alias="carrel-fetch"):
            changed.append("t255")
        if not subnets_by_vnet.get("t255"):
            api("create", "/cluster/sdn/vnets/t255/subnets", subnet="10.200.255.0/24", type="subnet", gateway="10.200.255.1", snat=1)
            changed.append("subnet-255")
    for net in state["networks"]:
        n = integer(net["tenant_n"], 1, 254)
        k = integer(net["serial"], 1, 99)
        name = f"p{n:03d}{k:02d}"
        if ensure(
            "/cluster/sdn/vnets",
            "vnet",
            name,
            existing=vnets,
            zone="private",
            tag=200000 + n * 100 + k,
            vlanaware=1,
            alias="carrel-" + label(net["name"]),
        ):
            changed.append(name)
    # Delete only owned private networks absent from the desired database.
    wanted = {f"p{x['tenant_n']:03d}{x['serial']:02d}" for x in state["networks"]}
    for v in vnets:
        if v["zone"] == "private" and v.get("alias", "").startswith("carrel-") and v["vnet"] not in wanted:
            api("delete", f"/cluster/sdn/vnets/{v['vnet']}")
            changed.append("removed-" + v["vnet"])
    def links_missing():
        return any(not Path("/sys/class/net/" + f"t{t['n']:03d}").exists() for t in state["tenants"])

    if changed or sdn_owed(links_missing, first):
        task = api("set", "/cluster/sdn")
        if isinstance(task, str) and task.startswith("UPID:"):
            for _ in range(60):
                status = pve_get(f"/nodes/{NODE}/tasks/{urllib.parse.quote(task, safe='')}/status")
                if status["status"] == "stopped":
                    if status.get("exitstatus") != "OK":
                        raise RuntimeError("SDN reload failed")
                    break
                time.sleep(1)
            else:
                raise TimeoutError("SDN reload")
        for t in state["tenants"]:
            if not Path("/sys/class/net/" + f"t{t['n']:03d}").exists():
                raise RuntimeError(
                    "SDN reload left a missing tenant bridge; inspect the node networking task"
                )
    if stale:
        # Deleted and reloaded: forget the old prefixes.
        if v6:
            write(V6_OWNED, json.dumps([v6["prefix"]]))
        else:
            V6_OWNED.unlink()
    # Only exit nodes have the cross-VRF pair; other nodes route to them over EVPN.
    if state["tenants"] and Path("/sys/class/net/xvrfp_tenants").exists():
        # Route through the cross-VRF pair in both directions. Separate tracking
        # zones keep the outer SNAT tuple distinct from the tenant-side tuple.
        # Otherwise a SYN-ACK re-entering the VRF is INVALID in PVE's nft firewall.
        run(
            "ip",
            "route",
            "replace",
            "vrf",
            "vrf_tenants",
            "default",
            "via",
            "10.255.255.1",
            "dev",
            "xvrfp_tenants",
        )
    for t in state["tenants"]:
        # Tenant egress is not shaped: machines may use the full uplink.
        # Remove the 100 Mbit/s police filter that earlier versions installed.
        _, vnet = tenant_config(t)
        if "pref 49152" in run("tc", "filter", "show", "dev", vnet, "ingress"):
            run("tc", "filter", "del", "dev", vnet, "ingress", "pref", "49152")
    interfaces = [f"{'tap' if m['kind'] == 'vm' else 'veth'}{machine(m)}i0" for m in state["machines"]]
    # Same-tenant traffic between nodes enters through the VNet's VXLAN port;
    # it must share the guests' zone, or the reply of a cross-node connection
    # finds no entry and is dropped as invalid.
    interfaces += [f"vxlan_{tenant_config(t)[1]}" for t in state["tenants"]]
    if state.get("fetch"):
        # The fetch container and its network cross the VRF like a tenant's.
        interfaces += [f"veth{FETCH_CT}i0", "vxlan_t255"]
    # Routed tenant traffic between nodes (egress to the exit node, replies of
    # public DNAT) crosses the zone's L3VNI port; it needs the same zone.
    interfaces.append("vrfvx_tenants")
    interface_rule = (
        "iifname { " + ", ".join('"' + i + '"' for i in interfaces) + " } ct zone set 1" if interfaces else ""
    )
    v6_zone = f'\n  iifname "{V6_DEV}" ct zone set 1' if v6 and public_ingress() else ""
    # On a private site the node itself answers its guests inside the VRF
    # (the relay on 8080, the resolver, the SSH probe). Its packets leave by
    # the output hook, which the prerouting rules never see: without the
    # same zone, a guest's reply or the node's SYN-ACK misses the entry the
    # other way made, and the guest's firewall drops it as new.
    own_zone = (
        '\n chain output { type filter hook output priority -300; policy accept;\n  oifname "vrf_tenants" ct zone set 1\n }'
        if private_site()
        else ""
    )
    # The site tunnels (wg-sites on the exit node, wg-lab on a site) carry
    # routed tenant traffic like the VPN's wg-t*: their replies must meet the
    # entries in zone 1, or the jump host's SSH to a private machine dies as
    # invalid (staging run, #568).
    tracking = f"""add table bridge carrel_conntrack
flush table bridge carrel_conntrack
table bridge carrel_conntrack {{
 chain prerouting {{ type filter hook prerouting priority -300; policy accept;
  {interface_rule}
 }}
}}
add table inet carrel_conntrack
flush table inet carrel_conntrack
table inet carrel_conntrack {{
 chain prerouting {{ type filter hook prerouting priority -300; policy accept;
  iifname {{ "xvrfp_tenants", "vrf_tenants", "vrfbr_tenants" }} ct zone set 1
  iifname "wg-t*" ct zone set 1
  iifname {{ "{SITE_DEV}", "{LAB_DEV}" }} ct zone set 1{v6_zone}
 }}{own_zone}
}}
"""
    write("/etc/carrel/conntrack.nft", tracking)
    run("nft", "-c", "-f", "/etc/carrel/conntrack.nft")
    run("nft", "-f", "/etc/carrel/conntrack.nft")
    run("systemctl", "start", "carrel-conntrack")
    # Every node, as the guests' taps are local: on before any guest has ndp: 1.
    with_v6 = [(m, a) for m, a in ((m, machine_ipv6(m, v6)) for m in state["machines"]) if a]
    if not with_v6:
        if ND_RULES.exists():
            nd_remove()
    else:
        nd_install(nd_nft(with_v6))
        # After the filter: the bridges then learn only what it lets through.
        untracked_na(2)
        # And at boot, before the guests start: their firewall keeps ndp: 1.
        if write("/etc/systemd/system/carrel-nd.service", ND_UNIT):
            run("systemctl", "daemon-reload")
        run("systemctl", "enable", "carrel-nd")
    # Per-guest filtering protects routed and same-node bridged paths. Private
    # experiment NICs deliberately have firewall=0; primary NIC is mandatory.
    # The files are cluster-wide: one node writes them.
    if first_exit_node():
        for m in state["machines"]:
            write(f"/etc/pve/firewall/{m['vmid']}.fw", guest_firewall(m, state, config))
        if state.get("fetch"):
            write(f"/etc/pve/firewall/{FETCH_CT}.fw", fetch_firewall(config))
    private_dhcp(state, serve=first_exit_node())
    address = public_ingress()
    entry = None if address else private_entry()
    if not address:
        # Not the first exit node: a public address it still holds from
        # when it was answers ARP beside the current one (#179).
        public_addresses_release()
    if address or entry:
        bindings = public_bindings(state, config.get("protected_addresses", [])) if address else []
        rules = (ports_nft(state, address, bindings) if address
                 else ports_nft(dict(state, ports=[]), entry, jump_port=PRIVATE_JUMP_PORT,
                                entry_iface=entry_interfaces(site())))
        write("/etc/carrel/ports.nft.next", rules)
        run("nft", "-c", "-f", "/etc/carrel/ports.nft.next")
        write("/etc/carrel/ports.nft", rules)
        run("nft", "-f", "/etc/carrel/ports.nft")
        # The rules first: an address held without them reaches only the
        # node, whose public input drops it. A private entry holds none.
        if address:
            public_addresses({public: m["ip"] for public, m, _ in bindings})
        unit = """[Unit]
Description=Carrel public port forwarding
After=carrel-public.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/carrel/ports.nft
ExecStartPost=/usr/local/lib/carrel/node-agent.py public-ips
[Install]
WantedBy=multi-user.target
"""
        if write("/etc/systemd/system/carrel-ports.service", unit):
            run("systemctl", "daemon-reload")
            run("systemctl", "enable", "carrel-ports")
    tunnels = vpn(state)
    star = sites(state)
    link = site_link(state)
    names = resolver(state)
    site6 = ipv6(state, v6)
    write(STATE / "vips.json", json.dumps(vip_targets(state)))
    if write("/etc/systemd/system/carrel-vip-probe.service", VIP_PROBE_UNIT):
        run("systemctl", "daemon-reload")
    # Every time, so an enable that failed once is retried.
    run("systemctl", "enable", "--now", "carrel-vip-probe")
    refused = bool(star) and "error" in star
    if not refused:
        write(STATE / "desired.json", json.dumps(state, sort_keys=True))
        PENDING.unlink(missing_ok=True)
    # Refused: the node holds a deny-all site table, so the saved state stays
    # the old one and the pending marker keeps a boot replay from bringing the
    # old star back.
    if write("/etc/systemd/system/carrel-replay.service", REPLAY_UNIT):
        run("systemctl", "daemon-reload")
    # Enabled, not started: it runs at the next boot.
    run("systemctl", "enable", "carrel-replay")
    out = {"changed": changed}
    pruned = guest_sets_prune()
    if pruned:
        out["pruned_sets"] = pruned
    if tunnels:
        out["vpn"] = tunnels
    if star:
        out["sites"] = star
    if link:
        out["lab_link"] = link
    if names:
        out["resolver"] = names
    if site6:
        out["ipv6"] = site6
    # Last, so a failure above never leaves the node reporting a revision it
    # did not finish. Without a revision the old one would be stale.
    revision_file = STATE / "desired-revision.json"
    if refused:
        pass
    elif revision is not None:
        write(revision_file, json.dumps({"revision": revision, "applied_at": int(time.time())}))
    else:
        revision_file.unlink(missing_ok=True)
    return out


GUEST_SET = re.compile(r"v[46]-guest-(\d+)/.+")


def guest_sets_prune(run=run):
    """Delete the nft sets proxmox-firewall leaves behind for a guest that left this node.

    A set belongs to a guest that is here while its guest-<id>-in/out chains exist.
    nft refuses to delete a set a rule still references, so a wrong guess is harmless.
    Best effort: a failure here never fails the reconcile.
    """
    try:
        listing = json.loads(run("nft", "-j", "list", "table", "bridge", "proxmox-firewall-guests"))
    except (CommandFailure, ValueError, OSError):
        return []
    items = [x for x in listing.get("nftables", []) if isinstance(x, dict)]
    chains = {x["chain"]["name"] for x in items if "chain" in x}
    pruned = []
    for x in items:
        name = x.get("set", {}).get("name", "")
        m = GUEST_SET.fullmatch(name)
        if not m or f"guest-{m[1]}-in" in chains or f"guest-{m[1]}-out" in chains:
            continue
        try:
            run("nft", "delete", "set", "bridge", "proxmox-firewall-guests", name)
            pruned.append(name)
        except CommandFailure:
            pass
    return pruned


# Virtual addresses across nodes (issue #96). A remote EVPN neighbour entry is
# NOARP, so the kernel ignores the new holder's gratuitous ARP and FRR never
# learns the move while the old node still advertises its own entry. That
# entry stays STALE as long as nothing uses it. Probing it every second lets it
# fail within seconds of the address leaving; FRR withdraws the route and the
# new holder's next gratuitous ARP is learned (measured on B09, 2026-10-21).
VIP_PROBE_UNIT = """[Unit]
Description=Carrel virtual address probe
After=frr.service
[Service]
ExecStart=/usr/local/lib/carrel/node-agent.py vip-probe
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
"""


def vip_targets(state):
    out = []
    for vip in state.get("vips", []):
        n = integer(vip["tenant_n"], 1, 254)
        address = ipaddress.IPv4Address(vip["address"])
        if address not in ipaddress.IPv4Network(f"10.200.{n}.0/24") or not 251 <= int(address) % 256 <= 254:
            raise ValueError("invalid virtual address")
        out.append({"address": str(address), "dev": f"t{n:03d}"})
    return sorted(out, key=lambda v: v["address"])


def vip_probe_once(targets, run=run):
    probed = []
    for v in targets:
        try:
            entries = json.loads(run("ip", "-j", "neigh", "show", v["address"], "dev", v["dev"]) or "[]")
        except CommandFailure:
            # One missing bridge must not stop the others.
            print(f"vip-probe: cannot read {v['dev']}", file=sys.stderr)
            continue
        for entry in entries:
            # Only this node's own entry: remote ones are FRR's.
            if "extern_learn" in entry.get("flags", []) or "lladdr" not in entry:
                continue
            if set(entry.get("state", [])) & {"REACHABLE", "STALE", "DELAY"}:
                run("ip", "neigh", "change", v["address"], "dev", v["dev"], "lladdr", entry["lladdr"], "nud", "probe")
                probed.append(v["address"])
    return probed


def vip_probe():
    started = Path(__file__).stat().st_mtime
    ticks = 0
    while True:
        # A deploy replaces this file: run the new code.
        if Path(__file__).stat().st_mtime != started:
            os.execv(sys.executable, [sys.executable, __file__, "vip-probe"])
        try:
            path = STATE / "vips.json"
            vip_probe_once(json.loads(path.read_text()) if path.exists() else [])
        except Exception as e:  # noqa: BLE001 - the loop outlives one bad round
            print(f"vip-probe: {type(e).__name__}", file=sys.stderr)
        if ticks % 10 == 0:
            try:
                v6_watchdog()
            except Exception as e:  # noqa: BLE001 - the loop outlives one bad round
                print(f"v6-watchdog: {type(e).__name__}", file=sys.stderr)
        ticks += 1
        time.sleep(1)


def keys(values):
    if not 1 <= len(values) <= 20:
        raise ValueError("1 to 20 public keys required")
    for key in values:
        if (
            len(key) > 16000
            or "\n" in key
            or not re.fullmatch(
                r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+(?: [^\r\n]*)?", key
            )
        ):
            raise ValueError("invalid SSH public key")
    return "\n".join(values) + "\n"


# A line of a principals file: a username or a project group (machine_access).
CA_PRINCIPAL = r"[a-z0-9][a-z0-9._-]{0,63}|project:[a-z0-9][a-z0-9-]{0,62}"


# Where the helper lives in a guest. sshd runs an AuthorizedPrincipalsCommand
# only if every directory above it is root's, and an image may give /usr/local
# to its user (a tarball unpacked with its owner kept), so it goes under
# /usr/lib, which the distribution owns.
GUEST_ACCESS = "/usr/lib/carrel/guest-access.py"
# Before that it went under /usr/local/lib; a CT made then still has it there.
GUEST_ACCESS_BEFORE = "/usr/local/lib/carrel/guest-access.py"


# Replaces the file at $1 with stdin by rename, so a link there is replaced,
# not followed. set -C: the new file is made new, never opened through a link.
REPLACE_IN_PLACE = 'set -eC; t="$1.carrel-new"; rm -f "$t"; umask 022; cat > "$t"; chmod 755 "$t"; mv -f "$t" "$1"'


def guest_access_helper():
    """The login-time helper a new guest runs (scripts/guest-access.py), as installed on this node."""
    return Path("/usr/local/lib/carrel/guest-access.py").read_text()


def ca_files(m):
    """The lab SSH user CA files for a new guest: the CA key and the sshd
    drop-in. Who may log in is not written: sshd asks guest-access.py at each
    login. The drop-in is last: it is the only file that turns trust on. Empty
    when Carrel has no CA set."""
    ca = m.get("ssh_user_ca")
    if not ca:
        return []
    if not re.fullmatch(r"(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) [A-Za-z0-9+/]+={0,2}", ca):
        raise ValueError("invalid SSH user CA")
    dropin = (
        "TrustedUserCAKeys /etc/ssh/ssh_user_ca.pub\n"
        f"AuthorizedPrincipalsCommand {GUEST_ACCESS} principals %u\n"
        "AuthorizedPrincipalsCommandUser root\n"
    )
    return [
        ("/etc/ssh/ssh_user_ca.pub", ca + "\n"),
        # A template prepared by v0.36.0 has this file, pointing at the old
        # helper path, and sshd takes the first value it reads: overwrite it.
        # This also means Carrel's CA settings win over an image drop-in between
        # 40 and 50 (documented in the operator handbook).
        ("/etc/ssh/sshd_config.d/40-carrel-guest-access.conf", dropin),
        ("/etc/ssh/sshd_config.d/50-carrel-user-ca.conf", dropin),
    ]


def guest_config(m):
    """/etc/carrel/guest.json for a guest that has none yet: what the helper needs to ask Carrel."""
    return json.dumps({"vmid": m["vmid"], "token": m["readiness_token"], "health_checks": m.get("health_checks", []), **report_base(m)})


GUEST_BLOCKED_RPCS = "guest-exec,guest-exec-status,guest-file-open,guest-file-close,guest-file-read,guest-file-write,guest-file-seek,guest-file-flush,guest-set-user-password"


def vendor_data(m):
    """Carrel's vendor data for an imported VM (PLAN 10.6, #919): it replaces
    the old `cicustom`, so the guest agent keeps the same blocked commands as
    every carrel VM. It carries no user, key or network of the old cluster."""
    name = f"carrel-{m['vmid']}-vendor.json"
    data = {"write_files": [{"path": "/etc/qemu/qemu-ga.conf", "content": "[general]\nblock-rpcs=" + GUEST_BLOCKED_RPCS + "\n"}]}
    write("/var/lib/vz/snippets/" + name, "#cloud-config\n" + json.dumps(data), 0o600)
    return "vendor=local:snippets/" + name


def meta_snippet(m):
    """Pin the NoCloud instance id of a new VM (#1375). Proxmox otherwise
    derives it from a SHA-1 of the user-data. The id is `carrel-<uuid4>`,
    made once: a file already there is kept, so a retry does not change it."""
    name = f"carrel-{m['vmid']}-meta.json"
    path = SNIPPETS / name
    if not path.exists():
        write(path, "instance-id: carrel-" + str(uuid.uuid4()) + "\n", 0o600)
    return "meta=local:snippets/" + name


def cloud_init(m, *, prepared=False, environment="development", pin=False):
    name = f"carrel-{m['vmid']}-user.json"
    meta = ["," + meta_snippet(m)] if pin else []
    if m.get("service_ports"):
        # An image without SSH (issue #94): the member's own document, which
        # Talos reads as its machine config. Without one, an empty
        # cloud-config, which Talos skips and boots into maintenance mode.
        user = m.get("user_data") or "#cloud-config\n{}\n"
        if not isinstance(user, str) or len(user.encode()) > 65536:
            raise ValueError("user_data is a string of at most 64 KiB")
        write("/var/lib/vz/snippets/" + name, user, 0o600)
        return "user=local:snippets/" + name + ",network=local:snippets/" + network_file(m) + "".join(meta)
    keys(m["ssh_keys"])
    blocked = GUEST_BLOCKED_RPCS
    data = {
        "hostname": m["name"],
        "manage_etc_hosts": True,
        "users": [
            {
                "name": "user",
                "lock_passwd": True,
                "shell": "/bin/bash",
                "sudo": "ALL=(ALL) NOPASSWD:ALL",
                "ssh_authorized_keys": m["ssh_keys"],
                **({"groups": ["docker"]} if prepared and environment == "development" else {}),
            }
        ],
        "disable_root": True,
        "ssh_pwauth": False,
        "timezone": "Asia/Taipei",
        "package_update": bool(m.get("packages")) or not prepared,
        "packages": ([] if prepared else ["qemu-guest-agent", "unattended-upgrades"]) + m.get("packages", []),
        "write_files": [
            {"path": "/etc/qemu/qemu-ga.conf", "content": "[general]\nblock-rpcs=" + blocked + "\n"},
            {"path": "/etc/sysctl.d/90-carrel.conf", "content": "vm.swappiness=10\n"},
            # Written before sshd first starts, so the first login can use a certificate.
            *({"path": path, "content": content, "permissions": "0644"} for path, content in ca_files(m)),
            *([{"path": GUEST_ACCESS, "content": guest_access_helper(), "permissions": "0755"}] if ca_files(m) else []),
        ],
        "runcmd": [
            ["systemctl", "enable", "--now", "qemu-guest-agent", "fstrim.timer"],
            ["sysctl", "--system"],
            *m.get("runcmd", []),
        ],
    }
    if m.get("branch_of"):
        # A database branch boots its parent's disk: the parent's login keys
        # go, once, before cloud-init writes the branch's own.
        data["bootcmd"] = [["cloud-init-per", "instance", "carrel-branch-keys", "rm", "-f", "/home/user/.ssh/authorized_keys"]]
    if not data["packages"]:
        del data["packages"]
    distro = str(m.get("image", "")).split("-", 1)[0]
    if url := mirror_url(distro):
        # cloud-init writes the sources (Debian: its mirror lists) from this on
        # first boot. Debian's security archive stays upstream.
        security = url if distro == "ubuntu" else "https://deb.debian.org/debian-security"
        data["apt"] = {"generate_mirrorlists": True,
                       "primary": [{"arches": ["default"], "uri": url}],
                       "security": [{"arches": ["default"], "uri": security}]}
    if m.get("readiness_token"):
        private_macs = " ".join(f"02:cb:{m['tenant_n']:02x}:{m['host']-10:02x}:{i:02x}:01" for i in range(1, 8))
        reporter = Path("/usr/local/lib/carrel/guest-report.py").read_text()
        commands = "import json,subprocess\nfrom pathlib import Path\np=Path('/var/lib/carrel-bootstrap.json')\n"
        commands += "subprocess.run(['networkctl','reload'],check=True)\n"
        commands += "for interface in json.loads(subprocess.check_output(['ip','-j','link'])):\n"
        commands += " if interface.get('address','').startswith('02:cb:'):\n  subprocess.run(['networkctl','reconfigure',interface['ifname']],check=True)\n"
        commands += "for i,command in enumerate(json.loads(" + repr(json.dumps(m.get("runcmd", []))) + ")):\n"
        commands += " p.write_text(json.dumps({'state':'running','step':i}))\n result=subprocess.run(command,check=False)\n"
        commands += " if result.returncode:\n  p.write_text(json.dumps({'state':'failed','step':i}))\n  raise SystemExit(result.returncode)\n"
        commands += "p.write_text(json.dumps({'state':'complete'}))\n"
        data["write_files"] += [
            {"path": "/usr/local/lib/carrel/guest-report.py", "content": reporter, "permissions": "0755"},
            {"path": "/etc/carrel/guest.json", "content": json.dumps({"vmid": m["vmid"], "token": m["readiness_token"], "health_checks": m.get("health_checks", []), **report_base(m)}), "permissions": "0600"},
            {"path": "/usr/local/lib/carrel/bootstrap.py", "content": commands, "permissions": "0700"},
            {"path": "/etc/systemd/system/carrel-guest-report.service", "content": "[Unit]\nAfter=cloud-final.service\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /usr/local/lib/carrel/guest-report.py\n"},
            {"path": "/etc/systemd/system/carrel-guest-report.timer", "content": "[Unit]\nDescription=Carrel boot and application status\n[Timer]\nOnBootSec=1s\nOnUnitActiveSec=15s\n[Install]\nWantedBy=timers.target\n"},
            {"path": "/etc/systemd/network/20-carrel-private.network", "content": "[Match]\nMACAddress=" + private_macs + "\n[Link]\nMTUBytes=1450\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n[DHCPv4]\nUseRoutes=no\nUseDNS=no\nUseNTP=no\nUseHostname=no\n"},
        ]
        data["runcmd"] = [
            ["systemctl", "daemon-reload"],
            ["systemctl", "enable", "--now", "systemd-networkd", "carrel-guest-report.timer", "qemu-guest-agent", "fstrim.timer"],
            ["sysctl", "--system"],
            ["python3", "/usr/local/lib/carrel/bootstrap.py"],
        ]
    if m.get("swap_mb", 1024):
        data["swap"] = {
            "filename": "/swapfile",
            "size": str(integer(m.get("swap_mb", 1024), 0, 65536)) + "M",
            "maxsize": str(m.get("swap_mb", 1024)) + "M",
        }
    write("/var/lib/vz/snippets/" + name, "#cloud-config\n" + json.dumps(data), 0o600)
    return "user=local:snippets/" + name + ",network=local:snippets/" + network_file(m) + "".join(meta)


def guest_mtu(m):
    """net0's MTU: the tenant network's 1450, or the IPv6 tunnel's for an
    opted-in machine, so no send needs a Packet Too Big from the exit node:
    its PTB comes from a link-local address other nodes never route back (#336)."""
    v6 = site_ipv6()
    return v6["mtu"] if machine_ipv6(m, v6) else 1450


def ct_mtu_command(mtu):
    """net0's mtu= sizes the veth at start, but the guest's own network setup
    then resets eth0 to 1500 without an mtu line of its own (#336). PVE keeps
    the line when it rewrites the stanza at the next start."""
    mtu = integer(mtu, 1280, 1500)
    return (
        "set -e; f=/etc/network/interfaces; "
        f"if grep -q '^iface eth0 inet static' $f 2>/dev/null && ! grep -q '^[[:space:]]*mtu ' $f; then "
        f"sed -i '/^iface eth0 inet static/a\\\tmtu {mtu}' $f; fi; "
        "if [ -e /etc/systemd/network/eth0.network ]; then mkdir -p /etc/systemd/network/eth0.network.d; "
        f"printf '[Link]\\nMTUBytes={mtu}\\n' > /etc/systemd/network/eth0.network.d/carrel-mtu.conf; fi; "
        f"ip link set eth0 mtu {mtu}"
    )


def ct_ipv6(m):
    """The net0 options that give an opted-in container its IPv6 address, or nothing."""
    v6 = site_ipv6()
    address6 = machine_ipv6(m, v6)
    if not address6:
        return ""
    return f",ip6={address6}/64,gw6={v6_net(v6['tenants'], m['tenant_n']).network_address + 1}"


def network_file(m):
    network_name = f"carrel-{m['vmid']}-network.json"
    primary = {
        "match": {"macaddress": m["mac"]}, "addresses": [m["ip"] + "/24"],
        "routes": [{"to": "0.0.0.0/0", "via": f"{tenant_base()}.{m['tenant_n']}.1"}],
        "nameservers": {"addresses": [nameserver(m["tenant_n"])]}, "mtu": guest_mtu(m),
    }
    v6 = site_ipv6()
    address6 = machine_ipv6(m, v6)
    if address6:
        # Static, like IPv4: the gateway sends no router advertisements (radv: 0).
        primary["addresses"].append(address6 + "/64")
        primary["accept-ra"] = False
        primary["routes"].append({"to": "::/0", "via": str(v6_net(v6["tenants"], m["tenant_n"]).network_address + 1)})
    network = {"version": 2, "ethernets": {"primary": primary}}
    write("/var/lib/vz/snippets/" + network_name, json.dumps(network), 0o600)
    return network_name


def zfs_usage(machines, pool):
    # ZFS accounts blocks per dataset: a full clone counts every written
    # block, a linked clone made before #1371 excludes the template's blocks,
    # and usedbysnapshots counts what only snapshots hold.
    owners = {m["vmid"]: m["tenant_n"] for m in machines}
    totals = {n: {"live": 0, "snapshots": 0} for n in set(owners.values())}
    rows = run("zfs", "list", "-H", "-p", "-d", "1", "-t", "filesystem,volume",
               "-o", "name,usedbydataset,usedbysnapshots", pool)
    for row in rows.splitlines():
        name, live, snapshots = row.split("\t")
        match = re.fullmatch(r"(?:vm|subvol)-(\d+)-(?:disk-\d+|cloudinit)", name.rsplit("/", 1)[-1])
        if match and int(match[1]) in owners:
            usage = totals[owners[int(match[1])]]
            usage["live"] += int(live)
            usage["snapshots"] += int(snapshots)
    now = time.time()
    return [{"tenant_n": n, "sampled_at": now, "available": True,
             "retained_snapshot_bytes": v["snapshots"],
             "unique_total_bytes": v["live"] + v["snapshots"],
             "accounting": "zfs_usedbydataset_plus_usedbysnapshots"} for n, v in totals.items()]


def snapshot_bytes(pool):
    # What only snapshots hold on the guest storage, in bytes. The pool's
    # used space already includes it, so admission counts snapshots at this
    # size instead of the full size of each disk.
    rows = run("zfs", "list", "-H", "-p", "-d", "1", "-t", "filesystem,volume", "-o", "usedbysnapshots", pool, timeout=30)
    return sum(int(row) for row in rows.splitlines())


# One perl process asks every VM: loading the PVE modules costs 0.2 s, a
# question 2 ms. A VM without the balloon device answers with an error, and
# a monitor that does not answer costs 2 seconds, not the whole read.
GUEST_STATS = """
use PVE::QemuServer::Monitor; use JSON;
my %out;
for my $vmid (@ARGV) {
    my $stats = eval { PVE::QemuServer::Monitor::mon_cmd($vmid, 'qom-get', timeout => 2,
        path => '/machine/peripheral/balloon0', property => 'guest-stats') };
    $out{$vmid} = $stats if ref($stats) eq 'HASH';
}
print encode_json(\\%out);
"""


def guest_memory():
    """Add up what this node's running Carrel VMs need of their memory.

    A VM with the balloon device reports the memory its kernel could still
    hand out ("available": free pages and the cache it can drop). Assigned
    minus available is what the VM needs now. PVE's own figure counts the
    cache as used, so it only ever grows. The answer is one sum for the node:
    what happens inside one machine is its owner's business (PLAN 9.1).
    """
    vms = [
        v
        for v in pve_get(f"/nodes/{NODE}/qemu")
        if v.get("status") == "running" and "carrel" in str(v.get("tags", "")).split(";")
    ]
    out = {"node": NODE, "running": len(vms), "reporting": 0, "assigned_bytes": 0, "available_bytes": 0}
    if not vms:
        return out
    stats = json.loads(run("perl", "-e", GUEST_STATS, *sorted(int(v["vmid"]) for v in vms), timeout=45))
    now = time.time()
    for v in vms:
        reported = stats.get(str(v["vmid"])) or {}
        available = (reported.get("stats") or {}).get("stat-available-memory")
        assigned = int(v["maxmem"])
        # A guest without the driver never updates; an old kernel has no "available".
        if not isinstance(available, int) or not 0 <= available <= assigned or now - int(reported.get("last-update") or 0) > 120:
            continue
        out["reporting"] += 1
        out["assigned_bytes"] += assigned
        out["available_bytes"] += available
    return out


def vm_template(image):
    defaults = {"debian-13-minimal": None, "debian-13": 9000, "ubuntu-24.04": 9001}
    if image not in defaults:
        raise ValueError("image not installed")
    path = Path("/etc/carrel/templates.json")
    configured = json.loads(path.read_text()) if path.exists() else {}
    value = configured.get(image, {"vmid": defaults[image], "prepared": False})
    environment = value.get("environment", "development")
    if image == "debian-13-minimal" and (not value.get("prepared") or environment != "minimal"):
        raise ValueError("prepared Debian minimal template is not installed")
    return {"vmid": integer(value["vmid"], 9000, 9999), "prepared": value.get("prepared") is True,
            "environment": environment}


def first_firewall(m):
    """Write the guest firewall before the guest first starts.

    qm clone drops an existing <vmid>.fw (PVE copies the template's, which has
    none), so the file the reconcile before creation wrote is gone. The grants
    come from the state that reconcile saved here.
    """
    saved = STATE / "desired.json"
    state = json.loads(saved.read_text()) if saved.exists() else {}
    grants = {k: state.get(k, []) for k in ("peers", "ports", "domains", "vips")}
    write(f"/etc/pve/firewall/{m['vmid']}.fw", guest_firewall(m, grants, json.loads(CONFIG.read_text())))


def tenant_route():
    """Whether this node routes tenant traffic out: the VRF needs a default
    route through a gateway (one, or several with ECMP), not only PVE's
    unreachable placeholder. None before the first tenant creates the VRF."""
    if not Path("/sys/class/net/vrf_tenants").exists():
        return None
    try:
        routes = json.loads(run("ip", "-j", "route", "show", "vrf", "vrf_tenants", "default") or "[]")
    except CommandFailure:
        return False
    return any(r.get("gateway") or any(h.get("gateway") for h in r.get("nexthops", [])) for r in routes)


SNIPPETS = Path("/var/lib/vz/snippets")

# The only top-level keys a reset keeps. On a new instance id cloud-init
# reruns every per-instance module, so anything else (member commands,
# packages, files the owner may have changed, a second swap line in
# /etc/fstab) must not come back. An allowlist, so a creation step added
# later is dropped by default (issue #823).
RESET_KEPT = ("hostname", "manage_etc_hosts", "users", "disable_root", "ssh_pwauth", "timezone")


def reset_instance_id(vmid, reset_id):
    """The instance id a reset gives a pinned VM (#1379): derived from the
    reset ID, so a retry of the same reset gives the same id."""
    return "carrel-" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"carrel-reset:{vmid}:{reset_id}"))


def reset_write_files(extra_files):
    """The validated write_files entries a reset adds: each a dict with an
    absolute path, a string content and a permissions string like "0644"."""
    if not isinstance(extra_files, list):
        raise ValueError("extra files must be a list")  # noqa: TRY004
    out = []
    for entry in extra_files:
        if not isinstance(entry, dict) or set(entry) != {"path", "content", "permissions"}:
            raise ValueError("invalid extra file")
        path, content, perms = entry["path"], entry["content"], entry["permissions"]
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or "\0" in path
            or any(part in ("", ".", "..") for part in path[1:].split("/"))
        ):
            raise ValueError("invalid extra file path")
        if not isinstance(content, str) or len(content) > 1_000_000:
            raise ValueError("invalid extra file content")
        if not isinstance(perms, str) or not re.fullmatch(r"0[0-7]{3}", perms):
            raise ValueError("invalid extra file permissions")
        out.append({"path": path, "content": content, "permissions": perms})
    return out


def reset_user_data(raw, new_keys, reset_id, pinned=False, extra_files=None):
    """A carrel user file for machine_reset_access: the login user's keys
    replaced, the creation steps dropped, the SSH host keys kept.

    The reset's ID goes in a comment line, so every reset has new bytes and a
    new instance id, even with the keys of the last one: cloud-init adds keys
    only once per instance. A retry of the same reset gives the same bytes.

    A VM with a pinned instance id (a meta file) gets no comment line: its
    reset changes the id in the meta file, not the bytes of this one.

    extra_files (a list of {path, content, permissions}) becomes the output's
    write_files. Without it, or when empty, there is no write_files key.
    """
    files = reset_write_files(extra_files) if extra_files else []
    if not isinstance(reset_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", reset_id):
        raise ValueError("invalid reset ID")
    prefix = "#cloud-config\n"
    body = raw[len(prefix):] if raw.startswith(prefix) else None
    while body is not None and body.startswith("#"):
        body = body.partition("\n")[2]
    try:
        data = json.loads(body) if body is not None else None
    except ValueError:
        data = None
    users = data.get("users") if isinstance(data, dict) else None
    if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict) or users[0].get("name") != "user":
        raise ValueError("not a cloud-init file that carrel wrote")
    data = {key: data[key] for key in RESET_KEPT if key in data}
    users[0]["ssh_authorized_keys"] = list(new_keys)
    data["ssh_deletekeys"] = False
    # Without an apt section cloud-init renders the distro's default sources
    # again, dropping a site mirror and the owner's edits.
    data["apt"] = {"preserve_sources_list": True}
    if files:
        data["write_files"] = files
    comment = "" if pinned else "# carrel reset " + reset_id + "\n"
    return prefix + comment + json.dumps(data)


def cloud_init_files(m):
    """The exact cloud-init files of a VM, for the control plane to keep (issue #93).

    Proxmox makes the instance id the SHA-1 of these bytes, so a copy written
    on another node must be these bytes, never a regenerated file.
    """
    vmid = machine(m)
    paths = {kind: SNIPPETS / f"carrel-{vmid}-{kind}.json" for kind in ("user", "network")}
    if m.get("kind") != "vm" or not all(p.exists() for p in paths.values()):
        return {}
    # A VM made after #1372 also has a meta file that pins its instance id.
    meta = SNIPPETS / f"carrel-{vmid}-meta.json"
    if meta.exists():
        paths["meta"] = meta
    return {"cloud_init": {kind: p.read_text() for kind, p in paths.items()}}


def restore_cloud_init(m, files):
    # Only a missing file is written back: one that exists is what this VM
    # booted with, and replacing it would change its instance id.
    vmid = machine(m)
    # The meta file is optional: a VM made before #1372 has none.
    for kind in ("user", "network", "meta"):
        path = SNIPPETS / f"carrel-{vmid}-{kind}.json"
        if path.exists() or (kind == "meta" and files.get("meta") is None):
            continue
        data = files[kind]
        if not isinstance(data, str) or len(data) > 4_000_000:
            raise ValueError("invalid cloud-init file")
        write(path, data, 0o600)


def located(m):
    """The node whose configuration holds this machine, or None."""
    vmid = machine(m)
    kind = "qemu-server" if m["kind"] == "vm" else "lxc"
    found = [p.parts[-3] for p in PVE_NODES.glob(f"*/{kind}/{vmid}.conf")]
    return found[0] if len(found) == 1 else None


def migration_bwlimit(req):
    return integer(req.get("bwlimit", 51200), 1024, 1048576)


def migrate_prepare(req):
    # On the target, before the machine arrives (PLAN 7.10): its exact
    # cloud-init files, so the first boot here keeps its instance id.
    m = req["machine"]
    where = located(m)
    if where is None:
        raise ValueError("machine not found in the cluster")
    owned(m, node=where)
    # An installer ISO must be readable here before the machine moves, or it
    # arrives with a CD-ROM the node cannot open (issue #874).
    if where != NODE and m["kind"] == "vm" and m.get("iso_volume"):
        moving_iso(m, m["iso_volume"])
    # Every VM with cloud-init: managed, or without SSH (issue #94).
    if m["kind"] == "vm" and (m.get("guest_management", 1) or m.get("service_ports")):
        if not req.get("cloud_init"):
            raise ValueError("cloud-init files required to move a VM")
        if where == NODE:
            return {"state": "ready"}
        # The VM has never booted here: a file left by an earlier VM with
        # this VMID, or an older copy of this one, gives way to the stored bytes.
        vmid = machine(m)
        for kind in ("user", "network", "meta"):
            (SNIPPETS / f"carrel-{vmid}-{kind}.json").unlink(missing_ok=True)
        restore_cloud_init(m, req["cloud_init"])
    return {"state": "ready"}


def migrate(req):
    # Runs where the machine is. A retry after it already moved is done.
    m, target = req["machine"], req["target"]
    vmid = machine(m)
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", target) or not (PVE_NODES / target).is_dir() or target == NODE:
        raise ValueError("invalid target node")
    where = located(m)
    if where == target:
        return {"state": "moved"}
    if where != NODE:
        raise ValueError("machine is not on this node")
    cfg = owned(m)
    bw = migration_bwlimit(req)
    if m["kind"] == "vm":
        running = "running" in run("qm", "status", vmid)
        storage, _, name = cfg["scsi0"].split(",")[0].partition(":")
        if storage == storage_id() and name.startswith("base-"):
            # A machine made before #1371 is a linked clone, and Proxmox
            # refuses to migrate one on local storage: its disk goes to the
            # shared storage first, which also unlinks it.
            # A retry finds it there already and goes straight to migrating.
            transit = content_storage("images")
            entry = storage_entry(transit)
            if entry is None or entry["type"] not in ("nfs", "cifs") or "images" not in entry.get("content", ""):
                raise ValueError("moving a linked clone needs the site's shared images storage")
            run("qm", "disk", "move", vmid, "scsi0", transit, "--format", "qcow2", "--delete", "1", "--bwlimit", bw, timeout=4 * 3600)
        command = ("qm", "migrate", vmid, target, "--with-local-disks", "--bwlimit", bw, *(["--online"] if running else []))
    else:
        running = "running" in run("pct", "status", vmid)
        command = ("pct", "migrate", vmid, target, "--bwlimit", bw, *(["--restart"] if running else []))
    warning = None
    try:
        run(*command, timeout=4 * 3600)
    except CommandFailure as failure:
        # Proxmox can fail after the cutover, while it removes the old disk
        # copy. A machine that already sits on the target moved; the failure
        # is a warning, so the control plane records the new node (issue #878).
        if located(m) != target:
            raise
        # The Proxmox output stays in the journal: the warning travels to tenants.
        log_warning(f"migrate {vmid} to {target} failed after the cutover: {failure}")
        warning = f"Proxmox reported a failure after the machine reached {target}; a copy of its disk may remain on {NODE}, see the carrel-node-agent journal there"
        if running and not guest_running(m, target):
            warning = f"The machine did not run again on {target}. " + warning
    if located(m) != target:
        raise CommandFailure("migration did not reach the target")
    return {"state": "moved", "warning": warning} if warning else {"state": "moved"}


def guest_running(m, node):
    """Whether the machine runs on that node; False when the read fails."""
    kind = "qemu" if m["kind"] == "vm" else "lxc"
    try:
        return pve_get(f"/nodes/{node}/{kind}/{machine(m)}/status/current").get("status") == "running"
    except (OSError, ValueError, RuntimeError, http.client.HTTPException):
        return False


def log_warning(message):
    """A warning to the node journal as carrel-node-agent."""
    import syslog

    try:
        syslog.openlog("carrel-node-agent", 0, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_WARNING, message)
    except OSError:
        pass  # a node without /dev/log still answers


def migrate_finish(req):
    # On the target: a disk that arrived on the shared storage goes back to
    # this node's guest storage, still online.
    m = req["machine"]
    vmid = machine(m)
    if located(m) != NODE:
        raise ValueError("machine is not on this node")
    cfg = owned(m)
    if m["kind"] == "vm":
        storage = storage_id()
        if cfg["scsi0"].split(",")[0].partition(":")[0] != storage:
            run("qm", "disk", "move", vmid, "scsi0", storage, "--delete", "1", "--bwlimit", migration_bwlimit(req), timeout=4 * 3600)
    return {"state": "done"}


def import_finish(req):
    """On the target, after a remote migration (PLAN 10.6): every volume that
    landed on the hop directory storage moves to the guest storage. The guest
    is not tagged yet, so the VMID range of its tenant is the proof that carrel
    allocated it. Tagging it `carrel` and `tenant-N` comes first, keeping the
    tags it has, so that owned() accepts it from then on (#917)."""
    n = integer(req["tenant_n"], 1, 254)
    vmid = integer(req["vmid"], 10000 + n * 100, 10099 + n * 100)
    if req["kind"] not in ("vm", "ct"):
        raise ValueError("invalid machine kind")
    hop = req["hop_storage"]
    if not isinstance(hop, str) or (hop and not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", hop)):
        raise ValueError("invalid hop storage")
    bwlimit = migration_bwlimit(req)  # validated before the tags are written
    kind = "qemu" if req["kind"] == "vm" else "lxc"
    cfg = pve_get(f"/nodes/{NODE}/{kind}/{vmid}/config")
    have = [t for t in str(cfg.get("tags", "")).split(";") if t]
    want = [t for t in ("carrel", f"tenant-{n}") if t not in have]
    if want:
        run("qm" if kind == "qemu" else "pct", "set", vmid, "--tags", ";".join(have + want))
    keys = r"(virtio|scsi|sata|ide)[0-9]+|efidisk0|tpmstate0" if kind == "qemu" else r"rootfs|mp[0-9]+"
    target = storage_id()
    moved = []
    for key, value in sorted(cfg.items()):
        if not re.fullmatch(keys, key) or not isinstance(value, str):
            continue
        if not hop or value.split(",")[0].partition(":")[0] != hop or "media=cdrom" in value.split(","):
            continue
        if kind == "qemu":
            run("qm", "disk", "move", vmid, key, target, "--delete", "1", "--bwlimit", bwlimit, timeout=4 * 3600)
        else:
            run("pct", "move-volume", vmid, key, target, "--delete", "1", "--bwlimit", bwlimit, timeout=4 * 3600)
        moved.append(key)
    return {"state": "done", "moved": moved}


def cloud_init_drive(cfg):
    """The source's cloud-init disk stays behind (machine_import_move.go), and
    Proxmox builds the seed only for a `<storage>:cloudinit` volume: without
    one the guest keeps its old data. Add it in ide2 or the first free ide or
    sata slot; a retry finds it and adds nothing."""
    slots = [f"ide{i}" for i in (2, 0, 1, 3)] + [f"sata{i}" for i in range(6)]
    disks = (k for k in cfg if re.fullmatch(r"(?:ide|sata|scsi|virtio)[0-9]+", k))
    if any("cloudinit" in str(cfg[k]).split(",", 1)[0] for k in disks):
        return []
    free = next((k for k in slots if k not in cfg), None)
    if free is None:
        raise ValueError("no free ide or sata slot for the cloud-init drive")
    return [f"--{free}", f"{storage_id()}:cloudinit"]


def import_network(req):
    """On the target, after the move (PLAN 10.6, #918): net0 joins the
    tenant's primary network the way machine_create builds it, with the new
    address. Primary networks have no DHCP server (PLAN 6.9), so a guest that
    used DHCP gets the static address instead of a reservation. No `rate`:
    the NIC limits were removed (PLAN 12.4). The guest firewall file carries
    `ipfilter` and the tenant's rules. The guest stays stopped; every step
    sets the same values again, so a retry is safe. The same call (#919)
    removes the foreign keys of the old cluster (hookscript, host PCI and USB
    mappings, the cloud-init `sshkeys` and `cipassword`), replaces an old
    `cicustom` with carrel's vendor data and sets the CPU type to
    `x86-64-v3`, unless the owner asked for `nested_virt`."""
    m = req["machine"]
    vmid = machine(m)
    if located(m) != NODE:
        raise ValueError("machine is not on this node")
    n = m["tenant_n"]
    cfg = owned(m)
    gateway = f"{tenant_base()}.{n}.1"
    # The new cloud-init drive would apply the old config's sshkeys and
    # cipassword on first boot: keys that are not the owner's leave the
    # cloud-init configuration (PLAN 10.6). ciuser stays, so cloud-init does
    # not create the distro default user.
    vm_keys = r"hostpci[0-9]+|usb[0-9]+|sshkeys|cipassword"
    foreign = sorted(k for k in cfg if k == "hookscript" or (m["kind"] == "vm" and re.fullmatch(vm_keys, k)))
    drop = ["--delete", ",".join(foreign)] if foreign else []
    if m["kind"] == "vm":
        # Proxmox writes `package_upgrade: true` into the generated user data
        # unless ciupgrade is 0, and the new ipconfig0 makes cloud-init run it:
        # an import must not upgrade the guest's software.
        cpu = [] if m.get("nested_virt") else ["--cpu", "x86-64-v3"]
        vendor = ["--cicustom", vendor_data(m)] if cfg.get("cicustom") else []
        run("qm", "set", vmid, "--net0", f"virtio={m['mac']},bridge=t{n:03d},firewall=1,mtu=1",
            "--ipconfig0", f"ip={m['ip']}/24,gw={gateway}", "--nameserver", nameserver(n),
            "--ciupgrade", "0", *cpu, *vendor,
            *cloud_init_drive(cfg), *drop)
    else:
        # The guest keeps its interface name: its own network setup names it.
        found = re.search(r"(?:^|,)name=([a-z][a-z0-9]{0,14})(?:,|$)", str(cfg.get("net0", "")))
        name = found.group(1) if found else "eth0"
        run("pct", "set", vmid, "--net0",
            f"name={name},bridge=t{n:03d},firewall=1,hwaddr={m['mac']},mtu={guest_mtu(m)},ip={m['ip']}/24,gw={gateway},type=veth",
            "--nameserver", nameserver(n), *drop)
    first_firewall(m)
    return {"state": "done"}


def import_verify(req):
    """On the target, after normalization (PLAN 10.6, #920): boot the guest and
    read what carrel checks from outside. A VM reports its addresses through
    the guest agent's read-only network report and answers `guest-info` with
    the commands it still allows; a CT has no agent, so lxc-info gives the
    addresses. The control plane judges the result and probes the SSH port.
    Nothing in the guest changes; a start of a running guest is skipped."""
    m = req["machine"]
    vmid = machine(m)
    if located(m) != NODE:
        raise ValueError("machine is not on this node")
    cfg = owned(m)
    # import_network normalizes net0 only and the guest firewall covers net0
    # only: a job planned before the import check refused extra NICs must not
    # boot one onto the tenant bridge. The guest stays stopped and the keys go
    # back, so the control plane keeps the start gate on it.
    extra = sorted(k for k in cfg if re.fullmatch(r"net\d+", k) and k != "net0")
    if extra:
        return {"state": "done", "addresses": [], "guest_info": None, "extra_nics": extra}
    seconds = integer(req.get("seconds", 120), 1, 240)
    vm = m["kind"] == "vm"
    kind = "qemu" if vm else "lxc"
    status = pve_get(f"/nodes/{NODE}/{kind}/{vmid}/status/current").get("status")
    if status != "running":
        run("qm" if vm else "pct", "start", vmid)
    # Loopback comes up first, and a DHCP or cloud-init guest gets its address
    # seconds later: wait for the expected address, not for any report.
    want = str(m.get("ip") or "")
    addresses, info = [], None
    deadline = time.monotonic() + seconds
    while True:
        try:
            if vm:
                report = json.loads(run("qm", "guest", "cmd", vmid, "network-get-interfaces", timeout=30) or "[]")
                addresses = sorted({a["ip-address"] for i in report if isinstance(i, dict) for a in i.get("ip-addresses", []) if isinstance(a, dict) and a.get("ip-address-type") == "ipv4"})
            else:
                addresses = run("lxc-info", "-n", vmid, "-iH", timeout=30).split()
        except (CommandFailure, subprocess.TimeoutExpired, ValueError):
            addresses = []
        addresses = [a for a in addresses if not a.startswith("127.")]
        if (want in addresses if want else addresses) or time.monotonic() >= deadline:
            break
        time.sleep(3)
    if vm and addresses:
        try:
            # qm adds the guest- prefix itself: its command is `info`.
            raw = json.loads(run("qm", "guest", "cmd", vmid, "info", timeout=30))
            commands = raw.get("supported_commands", []) if isinstance(raw, dict) else []
            info = {"version": str(raw.get("version", "")), "enabled": sorted(c["name"] for c in commands if isinstance(c, dict) and c.get("enabled") and isinstance(c.get("name"), str))}
        except (CommandFailure, subprocess.TimeoutExpired, ValueError):
            info = None
    return {"state": "done", "addresses": addresses, "guest_info": info}


def cloud_init_remove(req):
    # On the node a VM left: its files must not outlive it here.
    m = req["machine"]
    vmid = machine(m)
    if located(m) == NODE:
        raise ValueError("machine is still on this node")
    for kind in ("user", "network", "vendor", "meta"):
        (SNIPPETS / f"carrel-{vmid}-{kind}.json").unlink(missing_ok=True)
    return {"state": "removed"}


# The fetch container (PLAN 7.8): unprivileged, on the fetch network, with
# no view of the shared storage. Downloads land in its own disk; a root step
# here pulls them out through the container, so a symlink it plants
# resolves inside the container, never on this host.
FETCH_CT = 103
FETCH_DIR = "/var/lib/carrel-fetch"
JOB = re.compile(r"[a-f0-9]{32}")
VOLUME = re.compile(r"carrel-t(\d{3})-[a-z][a-z0-9-]{0,31}-[a-f0-9]{12}\.(iso|qcow2|raw)")


def bounded(args, out, limit, timeout):
    """Run a command whose output is untrusted: at most limit bytes into out,
    and at the deadline the whole process group dies (pct forks a worker),
    even while a read is blocked."""
    with subprocess.Popen([str(a) for a in args], stdout=subprocess.PIPE, start_new_session=True) as p:
        expired = threading.Event()

        def kill():
            # The group may be gone already; that must not hide the error.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(p.pid, 9)

        def expire():
            expired.set()
            kill()

        timer = threading.Timer(timeout, expire)
        timer.start()
        total = 0
        try:
            while chunk := p.stdout.read(1 << 20):
                total += len(chunk)
                if total > limit:
                    raise ValueError("output over its limit")
                out.write(chunk)
            p.wait()
        except BaseException:
            kill()
            raise
        finally:
            timer.cancel()
        if expired.is_set():
            raise subprocess.TimeoutExpired(args, timeout)
        if p.returncode:
            raise CommandFailure(f"{args[0]} failed")
    return total


def in_fetch(job, name, limit):
    # Read inside the container as its root, so its paths resolve there; a
    # regular file only, never more than limit bytes.
    path = f"{FETCH_DIR}/{job}.{name}"
    return ["pct", "exec", FETCH_CT, "--", "sh", "-c",
            f'test -f "{path}" && test ! -L "{path}" && exec head -c {limit + 1} "{path}"']


def fetch_firewall(config):
    rules = [
        "[OPTIONS]", "enable: 1", "ipfilter: 1", "macfilter: 1", "dhcp: 0", "ndp: 0", "radv: 0",
        "policy_in: DROP", "policy_out: DROP", "",
        "[IPSET ipfilter-net0]", "10.200.255.10", "",
        "[RULES]",
        "IN ACCEPT -p icmp -icmp-type fragmentation-needed",
        "OUT ACCEPT -dest 10.200.0.2 -p udp -dport 53",
        "OUT ACCEPT -dest 10.200.0.2 -p tcp -dport 53",
    ]
    for block in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                  "127.0.0.0/8", "224.0.0.0/4", *config["protected_addresses"]]:
        rules.append(f"OUT DROP -dest {ipaddress.ip_network(block, strict=False)}")
    rules += ["OUT ACCEPT -p tcp -dport 80", "OUT ACCEPT -p tcp -dport 443"]
    return "\n".join(rules) + "\n"


def fetch_job(req):
    job = req["job"]
    if not isinstance(job, str) or not JOB.fullmatch(job):
        raise ValueError("invalid job")
    return job


def fetch_start(req):
    job = fetch_job(req)
    spec = {
        "url": req["url"], "sha256": req["sha256"], "max_bytes": integer(req["max_bytes"], 1, 20 * 1024**3),
        "format": req["format"], "out": f"{FETCH_DIR}/{job}.data",
        "refused": [str(ipaddress.ip_network(r, strict=False)) for r in req.get("refused", [])],
    }
    if not isinstance(spec["url"], str) or len(spec["url"]) > 4096 or not re.fullmatch(r"[a-f0-9]{64}", spec["sha256"]):
        raise ValueError("invalid fetch")
    if spec["format"] not in ("iso", "qcow2", "raw"):
        raise ValueError("invalid format")
    staged = STATE / f"fetch-{job}.json"
    write(staged, json.dumps(spec), 0o644)
    try:
        run("pct", "push", FETCH_CT, staged, f"{FETCH_DIR}/{job}.json", "--user", "carrel-fetch", "--group", "carrel-fetch")
    finally:
        staged.unlink(missing_ok=True)
    run("pct", "exec", FETCH_CT, "--", "systemd-run", "--collect", f"--unit=carrel-fetch-{job}", "--uid=carrel-fetch", "--gid=carrel-fetch",
        f"--property=StandardInput=file:{FETCH_DIR}/{job}.json", f"--property=StandardOutput=file:{FETCH_DIR}/{job}.result",
        "--property=RuntimeMaxSec=11000", "--property=MemoryMax=512M", "--property=NoNewPrivileges=yes",
        "/usr/local/bin/carrel-fetch")
    return {"state": "running"}


def fetch_status(req):
    job = fetch_job(req)
    out = run("pct", "exec", FETCH_CT, "--", "sh", "-c",
              f"head -c 4096 {FETCH_DIR}/{job}.result 2>/dev/null; echo; stat -c %s {FETCH_DIR}/{job}.data 2>/dev/null; "
              f"systemctl is-active carrel-fetch-{job} 2>/dev/null; true", timeout=30)
    lines = out.splitlines()
    result = {}
    if lines and lines[0].startswith("{"):
        result = json.loads(lines[0])
    received = next((int(x) for x in lines[1:] if x.isdigit()), 0)
    active = "active" in lines[-1:] or "activating" in lines[-1:]
    if result:
        return {"state": "done" if result.get("ok") else "failed", "result": result, "received": received}
    return {"state": "running" if active else "failed", "received": received,
            **({} if active else {"result": {"code": "fetch_failed", "error": "the download stopped"}})}


def fetch_store(req):
    # Root step: the checksum from the database, never the fetcher's word.
    job = fetch_job(req)
    name, kind = req["volume"], req["kind"]
    match = VOLUME.fullmatch(name) if isinstance(name, str) else None
    if not match or kind not in ("iso", "import"):
        raise ValueError("invalid volume")
    if (kind == "iso") != name.endswith(".iso"):
        raise ValueError("volume kind does not match its file")
    digest = req["sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid checksum")
    # The name carries its tenant and the start of its checksum.
    if int(match[1]) != integer(req["tenant_n"], 1, 254) or name.rsplit("-", 1)[1][:12] != digest[:12]:
        raise ValueError("volume name does not match its tenant or checksum")
    limit = integer(req["max_bytes"], 1, 20 * 1024**3)
    storage = content_storage(kind)
    entry = storage_entry(storage)
    if entry is None or "path" not in entry:
        raise ValueError("the image storage is not a directory storage")
    folder = Path(entry["path"]) / ("template/iso" if kind == "iso" else "import")
    final = folder / name
    lock_path = STATE / f"fetch-{job}.lock"
    with lock_path.open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not final.exists():
            partial = folder / f".carrel-{job}.partial"
            try:
                with partial.open("wb") as out:
                    bounded(in_fetch(job, "data", limit), out, limit, 4 * 3600)
                if sha256_limited(partial) != digest:
                    raise ValueError("stored file does not match its checksum")
                partial.chmod(0o444)
                os.replace(partial, final)
            except subprocess.TimeoutExpired as e:
                raise StorageUnavailable("the image storage did not answer") from e
            finally:
                partial.unlink(missing_ok=True)
        fetch_clean(req)
    lock_path.unlink(missing_ok=True)
    return {"state": "stored", "volume": f"{storage}:{kind}/{name}", "size": final.stat().st_size}


def image_delete(req):
    # A tenant's stored image (PLAN 7.8); the name must carry that tenant.
    name, kind = req["volume"], req["kind"]
    match = VOLUME.fullmatch(name) if isinstance(name, str) else None
    if not match or kind not in ("iso", "import") or int(match[1]) != integer(req["tenant_n"], 1, 254):
        raise ValueError("invalid volume")
    entry = storage_entry(content_storage(kind))
    if entry is None or "path" not in entry:
        raise ValueError("the image storage is not a directory storage")
    (Path(entry["path"]) / ("template/iso" if kind == "iso" else "import") / name).unlink(missing_ok=True)
    return {"state": "deleted"}


def fetch_clean(req):
    job = fetch_job(req)
    run("pct", "exec", FETCH_CT, "--", "sh", "-c",
        f"systemctl stop carrel-fetch-{job} 2>/dev/null; rm -f {FETCH_DIR}/{job}.json {FETCH_DIR}/{job}.data {FETCH_DIR}/{job}.result")
    return {"state": "cleaned"}


def iso_volume(m, volume):
    # Only this tenant's ISOs, on the site's ISO storage (PLAN 7.8).
    storage, _, rest = str(volume).partition(":iso/")
    match = VOLUME.fullmatch(rest)
    if storage != content_storage("iso") or not match or int(match[1]) != m["tenant_n"] or not rest.endswith(".iso"):
        raise ValueError("invalid ISO volume")
    entry = storage_entry(storage)
    if entry is None or "path" not in entry:
        raise ValueError("the ISO storage is not a directory storage")
    probe(Path(entry["path"]) / "template" / "iso" / rest)
    return f"{storage}:iso/{rest}"


def moving_iso(m, volume):
    # A moving machine keeps the ISO it has, even after the site names another
    # ISO storage for new imports; it must be on storage every node mounts.
    storage, _, rest = str(volume).partition(":iso/")
    match = VOLUME.fullmatch(rest)
    if not re.fullmatch(r"[a-z][a-z0-9_.-]{0,62}", storage) or not match or int(match[1]) != m["tenant_n"] or not rest.endswith(".iso"):
        raise ValueError("invalid ISO volume")
    entry = storage_entry(storage)
    if entry is None or "path" not in entry or not (entry["type"] in ("nfs", "cifs", "cephfs", "glusterfs") or entry.get("shared") == "1"):
        raise StorageUnavailable(f"{rest} is on storage only one node reads; eject it with machine_media before moving the machine")
    probe(Path(entry["path"]) / "template" / "iso" / rest)


def probe(path):
    # A hard NFS mount waits forever: look in a child with a deadline.
    try:
        run("test", "-f", path, timeout=10)
    except (CommandFailure, subprocess.TimeoutExpired) as e:
        raise StorageUnavailable(f"{path.name} missing or its storage unreachable") from e


def create_from_iso(m, exists, manifest, saved, marker):
    """An empty VM with an installer ISO (PLAN 7.8): no template, no
    cloud-init. The disk boots first, so a finished install never loops back
    into the installer."""
    vmid = machine(m)
    ensure_pool()
    integer(m["cpu"], 1, 64)
    integer(m["memory_mb"], 512, 131072)
    integer(m["disk_gb"], 10, 1000)
    n = m["tenant_n"]
    iso = iso_volume(m, m["iso_volume"])
    storage = storage_id()
    if not exists:
        args = ["qm", "create", vmid, "--name", m["name"], "--description", marker, "--tags", f"carrel;tenant-{n}",
                "--pool", TENANT_POOL, "--cores", m["cpu"], "--memory", m["memory_mb"], "--cpu", "x86-64-v3",
                "--net0", f"virtio={m['mac']},bridge=t{n:03d},firewall=1,mtu=1",
                "--scsihw", "virtio-scsi-single", "--scsi0", f"{storage}:{m['disk_gb']},iothread=1,discard=on,ssd=1",
                "--ide2", f"{iso},media=cdrom", "--boot", "order=scsi0;ide2", "--ostype", "l26",
                "--vga", "std", "--onboot", "1", "--startup", "order=20,up=3"]
        if m.get("firmware") == "uefi":
            args += ["--bios", "ovmf", "--machine", "q35", "--efidisk0", f"{storage}:1,efitype=4m,pre-enrolled-keys=1"]
            if m.get("tpm"):
                args += ["--tpmstate0", f"{storage}:1,version=v2.0"]
        elif m.get("tpm"):
            raise ValueError("a TPM needs UEFI firmware")
        run(*args, timeout=600)
    for nic in m["nics"]:
        run("qm", "set", vmid, f"--net{integer(nic['index'], 1, 7)}", nic_value(m, nic))
    first_firewall(m)
    if "running" not in run("qm", "status", vmid):
        run("qm", "start", vmid)
    write(manifest, json.dumps({**saved, "marker": marker, "complete": True}), 0o600)
    return {"state": "running", "vmid": vmid}


# Reads of shared storage share the nodes' one link with corosync (PLAN
# 7.8): checksums run at the migration limit, 50 MiB/s.
HASH_RATE = 50 * 1024 * 1024
HASH_CODE = """import hashlib, sys, time
h, rate, start, done = hashlib.sha256(), int(sys.argv[2]), time.monotonic(), 0
with open(sys.argv[1], "rb") as f:
    while block := f.read(1 << 20):
        h.update(block)
        done += len(block)
        ahead = done / rate - (time.monotonic() - start)
        if ahead > 0:
            time.sleep(ahead)
print(h.hexdigest())
"""


def sha256_limited(path):
    # In a child with a deadline: a hard NFS mount can block a read forever.
    return run(sys.executable, "-I", "-c", HASH_CODE, str(path), str(HASH_RATE), timeout=3600).strip()


def import_volume(m, volume, digest):
    # Only this tenant's images on the site's import storage, and only the
    # bytes the fetcher's checks accepted (the database's checksum).
    storage, _, rest = str(volume).partition(":import/")
    match = VOLUME.fullmatch(rest)
    if storage != content_storage("import") or not match or int(match[1]) != m["tenant_n"] or rest.endswith(".iso"):
        raise ValueError("invalid image volume")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or rest.rsplit("-", 1)[1][:12] != digest[:12]:
        raise ValueError("invalid image checksum")
    entry = storage_entry(storage)
    if entry is None or "path" not in entry:
        raise ValueError("the image storage is not a directory storage")
    try:
        found = sha256_limited(Path(entry["path"]) / "import" / rest)
    except (CommandFailure, subprocess.TimeoutExpired) as e:
        raise StorageUnavailable(f"{rest} missing or its storage unreachable") from e
    if found != digest:
        raise ValueError("image does not match its checksum")
    # The fetcher's virtual size is not trusted (PLAN 7.8): read it here,
    # before the import, and keep it within the disk the quota counted.
    try:
        info = json.loads(run("qemu-img", "info", "-f", rest.rsplit(".", 1)[1], "--output=json", Path(entry["path"]) / "import" / rest, timeout=60))
    except (CommandFailure, subprocess.TimeoutExpired, ValueError) as e:
        raise ValueError("image is not a readable disk image") from e
    size = info.get("virtual-size")
    if not isinstance(size, int) or size <= 0 or size > integer(m["disk_gb"], 1, 1000) * 1024**3:
        raise ValueError("the image's virtual size exceeds the machine's disk")
    return f"{storage}:import/{rest}"


def set_media(m, cfg, req):
    vmid = machine(m)
    # A managed or Talos VM's ide2 is its cloud-init drive: never touched here.
    if m["kind"] != "vm" or m.get("guest_management", 1) or m.get("service_ports"):
        raise ValueError("only VMs installed from an ISO take media")
    if req.get("iso_volume"):
        run("qm", "set", vmid, "--ide2", f"{iso_volume(m, req['iso_volume'])},media=cdrom")
    else:
        run("qm", "set", vmid, "--ide2", "none,media=cdrom")
    return {"state": "done"}


def console(m, mode, ticket):
    """The VM's console on stdin and stdout (PLAN 7.8): its screen over VNC
    (VMs installed from an ISO) or its serial port (cloud images, whose VGA
    is serial0). The control plane sends nothing more until it reads the
    reply line, so no console bytes sit in this process's input buffer when
    qm or socat takes over."""
    vmid = machine(m)
    if m["kind"] != "vm":
        raise ValueError("only VMs have a console")
    cfg = owned(m)
    if power_status(m) != "running":
        raise ValueError("start the machine first")
    if mode == "vnc":
        if str(cfg.get("vga", "")).startswith("serial") or not isinstance(ticket, str) or not re.fullmatch(r"[A-Za-z0-9]{8}", ticket):
            raise ValueError("this machine has no screen, or the ticket is invalid")
        # qm sets this as the VNC password, valid for 30 seconds.
        os.environ["LC_PVE_TICKET"] = ticket
        command = ["qm", "vncproxy", str(vmid)]
    elif mode == "serial":
        socket_path = Path(f"/var/run/qemu-server/{vmid}.serial0")
        if not socket_path.exists():
            raise ValueError("this machine has no serial console")
        command = ["socat", "-", f"UNIX-CONNECT:{socket_path}"]
    else:
        raise ValueError("invalid console mode")
    sys.stdout.write(json.dumps({"ok": True, "result": {"state": "streaming", "mode": mode}}) + "\n")
    sys.stdout.flush()
    os.execvp(command[0], command)


def branch_copy(m):
    """Copy a database branch's parent disk into the branch's VMID (#1260).

    carrel calls this with its writer released and before create: a full copy
    of a large disk takes minutes, and only this VM's lock is held meanwhile,
    so other machines and the node's other work go on. create then finds the
    copy, as a retry would, and configures it. The copy is done only when
    the manifest says so: a copy cut off midway is refused, and the branch is
    deleted and made again.
    """
    vmid = machine(m)
    marker = provision_marker(m)
    if m.get("kind") != "vm" or not m.get("branch_of"):
        raise ValueError("branch_copy is for a database branch")
    conf = Path(f"/etc/pve/qemu-server/{vmid}.conf")
    if conf.exists():
        cfg = pve_get(f"/nodes/{NODE}/qemu/{vmid}/config")
        if str(cfg.get("description", "")).strip() != marker:
            raise ValueError("the VMID holds another guest")
        if cfg.get("lock"):
            raise ValueError(f"the copy is still locked in Proxmox ({cfg['lock']})")
        manifest = STATE / f"create-{vmid}.json"
        saved = json.loads(manifest.read_text()) if manifest.exists() else {}
        if saved.get("marker") != marker or not saved.get("copied"):
            raise ValueError("the copy did not finish; delete the branch and make it again")
        return {"state": "copied", "vmid": vmid}
    if any(path for kind in ("qemu-server", "lxc") for path in PVE_NODES.glob(f"*/{kind}/{vmid}.conf")):
        raise ValueError("VMID exists on another node")
    ensure_pool()
    source = branch_source(m)
    # create reads this as the record of its own half-made guest.
    saved = {"marker": marker, "complete": False, "template": vm_template(m["image"])}
    write(STATE / f"create-{vmid}.json", json.dumps(saved), 0o600)
    # Proxmox mirrors the running parent's disk and holds the parent's lock
    # meanwhile, so it cannot be resized, moved or deleted during the copy.
    run("qm", "clone", source, vmid, "--full", "1", "--name", m["name"], "--description", marker,
        "--pool", TENANT_POOL, "--storage", storage_id(), timeout=7200)
    # The copy carries the parent's tags and onboot. Until create configures
    # it, it is not the tenant's machine to start, and a node boot skips it.
    run("qm", "set", vmid, "--onboot", "0", "--delete", "tags")
    write(STATE / f"create-{vmid}.json", json.dumps({**saved, "copied": True}), 0o600)
    return {"state": "copied", "vmid": vmid}


def branch_data_volume(source):
    """The parent's data disk (#1374): its volume `<storage>:<name>` and size in GiB."""
    disk = pve_get(f"/nodes/{NODE}/qemu/{source}/config").get("scsi1", "")
    volume = disk.split(",")[0]
    # Only the parent's own volume: a stale or edited config must not point
    # the copy at another guest's disk.
    if not re.fullmatch(re.escape(storage_id()) + rf":vm-{int(source)}-disk-\d+", volume):
        raise ValueError("the parent database has no data disk")
    size = re.search(r"(?:^|,)size=(\d+)G(?:,|$)", disk)
    if not size:
        raise ValueError("the parent's data disk has no readable size")
    return volume, integer(int(size.group(1)), 1, 100000)


def branch_data_copy(m):
    """Copy only the parent database's data disk into a new volume on the
    branch's VMID, without its boot disk (#1376).

    On ZFS a temporary snapshot gives one consistent point (Postgres recovers
    it from its WAL like after a power cut) and the parent is never locked;
    elsewhere the live volume is read the same way. The copy is always a full
    copy, never a clone with an origin, because Proxmox refuses to migrate
    that. The manifest records `data_copied`: a copy cut off midway is
    refused, and the branch is deleted and made again.

    Precondition: the branch VM exists and has no data disk of its own (#1367
    makes it without the parent's data disk). `branch_copy` is not that: its
    full clone already carries the parent's `scsi1`, and a branch with any
    `scsi1` other than the recorded copy is refused. `data_copied` is written
    only after the copy is attached as `scsi1`.
    """
    vmid = machine(m)
    marker = provision_marker(m)
    if m.get("kind") != "vm" or not m.get("branch_of"):
        raise ValueError("branch_data_copy is for a database branch")
    conf = Path(f"/etc/pve/qemu-server/{vmid}.conf")
    if not conf.exists():
        raise ValueError("copy the branch's boot disk first")
    cfg = pve_get(f"/nodes/{NODE}/qemu/{vmid}/config")
    if str(cfg.get("description", "")).strip() != marker:
        raise ValueError("the VMID holds another guest")
    if cfg.get("lock"):
        raise ValueError(f"the branch is still locked in Proxmox ({cfg['lock']})")
    manifest = STATE / f"create-{vmid}.json"
    saved = json.loads(manifest.read_text()) if manifest.exists() else {}
    if saved.get("marker") != marker:
        raise ValueError("the branch was not made by this request")
    attached = str(cfg.get("scsi1", "")).split(",")[0]
    if attached and attached != saved.get("data_volume"):
        raise ValueError("the branch already has a data disk; make it without the parent's data disk")
    if saved.get("data_volume") and attached == saved["data_volume"]:
        # Attached only after a finished copy; the record may have been lost.
        if not saved.get("data_copied"):
            write(manifest, json.dumps({**saved, "data_copied": True}), 0o600)
        return {"state": "copied", "vmid": vmid, "volume": saved["data_volume"]}
    if saved.get("data_volume"):
        raise ValueError("the data copy did not finish; delete the branch and make it again")
    source = branch_source(m)
    parent_volume, gib = branch_data_volume(source)
    storage = storage_id()
    name = f"vm-{vmid}-disk-1"
    volume = f"{storage}:{name}"
    # Recorded before anything is allocated: a cut-off copy is then known.
    saved = {**saved, "data_volume": volume}
    write(manifest, json.dumps(saved), 0o600)
    definition = storage_definition(storage)
    snapshot = clone = None
    try:
        read = run("pvesm", "path", parent_volume).strip()
        if definition["type"] == "zfspool":
            dataset = f"{definition['pool']}/{parent_volume.split(':', 1)[1]}"
            snapshot = f"{dataset}@carrel-branch-{vmid}"
            run("zfs", "snapshot", snapshot)
            # A snapshot has no block device of its own; a short-lived clone
            # of it does. It is destroyed below, so the copy keeps no origin.
            clone = f"{definition['pool']}/carrel-branch-{vmid}-src"
            run("zfs", "clone", snapshot, clone)
            # udev makes the /dev/zvol link after zfs clone returns.
            run("udevadm", "settle", timeout=30)
            read = f"/dev/zvol/{clone}"
        run("pvesm", "alloc", storage, vmid, name, f"{gib}G")
        # -f raw: the tenant writes these bytes; a probed qcow2 header with a
        # backing file would make this root process read host files.
        run("qemu-img", "convert", "-f", "raw", "-O", "raw", "-n", read, run("pvesm", "path", volume).strip(), timeout=7200)
    finally:
        # Clone first: a snapshot with a clone cannot be destroyed.
        if clone:
            run("zfs", "destroy", clone)
        if snapshot:
            run("zfs", "destroy", snapshot)
    # Attach first: data_copied then means the branch has its data disk.
    run("qm", "set", vmid, "--scsi1", f"{volume},iothread=1,discard=on,ssd=1")
    write(manifest, json.dumps({**saved, "data_copied": True}), 0o600)
    return {"state": "copied", "vmid": vmid, "volume": volume}


def create(m):
    vmid = machine(m)
    manifest = STATE / f"create-{vmid}.json"
    marker = provision_marker(m)
    exists = any(Path(f"/etc/pve/{kind}/{vmid}.conf").exists() for kind in ("qemu-server", "lxc"))
    # /etc/pve/qemu-server is this node only; VMIDs are unique across the cluster.
    if not exists and any(path for kind in ("qemu-server", "lxc") for path in PVE_NODES.glob(f"*/{kind}/{vmid}.conf")):
        raise ValueError("VMID exists on another node")
    ensure_pool()
    saved = json.loads(manifest.read_text()) if manifest.exists() else {}
    if exists:
        try:
            owned(m)
        except ValueError:
            cfg = pve_get(f"/nodes/{NODE}/qemu/{vmid}/config")
            # Proxmox may hand the description back with a newline.
            if saved.get("marker") != marker or str(cfg.get("description", "")).strip() != marker:
                raise
        if saved.get("complete") and saved.get("marker") == marker:
            return {"state": "exists", "vmid": vmid, **cloud_init_files(m)}
        if saved.get("marker") != marker:
            # Older, already handed-over guests are never reconfigured by retry.
            return {"state": "exists", "vmid": vmid, **cloud_init_files(m)}
        # A half-made guest from an older retry still ends in the pool.
        pool_add(vmid)
    else:
        saved = {"marker": marker, "complete": False}
        if m["kind"] == "vm" and not m.get("iso_volume") and not m.get("import_volume"):
            saved["template"] = vm_template(m["image"])
        if m["kind"] == "vm" and not m.get("iso_volume"):
            # Decided once, with the manifest, so a retry and a database
            # branch are pinned too (#1375). A meta file left by an earlier
            # VM with this VMID (freeze destroys without this cleanup) must
            # not hand over its id.
            saved["pin"] = True
            (SNIPPETS / f"carrel-{vmid}-meta.json").unlink(missing_ok=True)
        if m.get("branch_of"):
            # Checked before anything is made: the parent must still be the
            # tenant's machine on this node.
            branch_source(m)
        write(manifest, json.dumps(saved), 0o600)
    if m.get("iso_volume"):
        return create_from_iso(m, exists, manifest, saved, marker)
    integer(m["cpu"], 1, 64)
    integer(m["memory_mb"], 512, 131072)
    integer(m["disk_gb"], 10, 1000)
    n = m["tenant_n"]
    tags = f"carrel;tenant-{n}"
    keyfile = STATE / f"{vmid}.pub"
    if not m.get("service_ports"):
        write(keyfile, keys(m["ssh_keys"]), 0o600)
    net = f"bridge=t{n:03d},firewall=1,hwaddr={m['mac']},mtu={guest_mtu(m)}"
    if m["kind"] == "vm" and m.get("import_volume") and not exists:
        # A tenant's cloud image (PLAN 7.8): checked against its checksum,
        # then imported as the boot disk; the rest is an ordinary VM.
        volume = import_volume(m, m["import_volume"], m.get("import_sha256"))
        run("qm", "create", vmid, "--name", m["name"], "--description", marker, "--pool", TENANT_POOL,
            "--scsihw", "virtio-scsi-single", "--scsi0", f"{storage_id()}:0,import-from={volume},iothread=1,discard=on,ssd=1",
            "--ide2", f"{storage_id()}:cloudinit", "--boot", "order=scsi0", "--serial0", "socket", "--agent", "1",
            "--ostype", "l26", timeout=3600)
        exists = True
    if m["kind"] == "vm":
        template = saved.get("template", {"prepared": False})
        if not exists and m.get("branch_of"):
            # A database branch (#644): a full copy of the parent's disk as it
            # is now. Proxmox mirrors a running VM's disk and holds the
            # parent's lock meanwhile, so it cannot be resized, moved or
            # deleted during the copy. Postgres recovers the copy from its WAL
            # like after a power cut; first boot gives it its own identity.
            source = branch_source(m)
            run("qm", "clone", source, vmid, "--full", "1", "--name", m["name"], "--description", marker,
                "--pool", TENANT_POOL, "--storage", storage_id(), timeout=7200)
        elif not exists:
            cfg = pve_get(f"/nodes/{NODE}/qemu/{template['vmid']}/config")
            if not cfg.get("template") or not cfg.get("scsi0", "").startswith(storage_id() + ":base-"):
                raise ValueError("expected an immutable template on this node's guest storage")
            # A full clone, not a linked one: Proxmox refuses to migrate a linked
            # clone on local storage (measured on staging, #1371), and a full
            # clone on ZFS holds only the written blocks.
            run("qm", "clone", template["vmid"], vmid, "--full", "1", "--name", m["name"], "--description", marker,
                "--pool", TENANT_POOL, "--storage", storage_id(), timeout=1800)
        if m.get("branch_of"):
            # Only the boot disk and the cloud-init drive come along; a retry
            # after the copy prunes too.
            # A detached disk becomes unusedN; the second pass destroys it.
            # The data disk stays when branch_data_copy made it (#1376).
            keep = ("scsi0", "ide2") + (("scsi1",) if saved.get("data_copied") else ())
            for _ in range(2):
                cfg = pve_get(f"/nodes/{NODE}/qemu/{vmid}/config")
                for key in sorted(cfg):
                    if re.fullmatch(r"net[1-9]|unused\d+|(scsi|virtio|sata|ide)\d+", key) and key not in keep:
                        run("qm", "set", vmid, "--delete", key)
        run(
            "qm",
            "set",
            vmid,
            "--tags",
            tags,
            "--cores",
            m["cpu"],
            "--memory",
            m["memory_mb"],
            "--cpu",
            "host" if m.get("nested_virt") else "x86-64-v3",
            "--net0",
            f"virtio={m['mac']},bridge=t{n:03d},firewall=1,mtu=1",
            "--ipconfig0",
            f"ip={m['ip']}/24,gw={tenant_base()}.{n}.1",
            "--nameserver",
            nameserver(n),
            "--cicustom",
            # A pinned instance id (#1375): new user-data never reruns first
            # boot. A guest whose manifest predates the pin keeps the old id.
            cloud_init(m, prepared=template["prepared"], environment=template.get("environment", "development"),
                       pin=bool(saved.get("pin"))),
            *([] if m.get("service_ports") else ["--ciuser", "user", "--sshkeys", keyfile]),
            "--onboot",
            "1",
            "--startup",
            "order=20,up=3",
        )
        run("qm", "resize", vmid, "scsi0", f"{m['disk_gb']}G")
        if m.get("data_disk_gb") and "scsi1" not in pve_get(f"/nodes/{NODE}/qemu/{vmid}/config"):
            # A database's data disk (#1374): a second disk on the same storage.
            run("qm", "set", vmid, "--scsi1", f"{storage_id()}:{integer(m['data_disk_gb'], 5, 1000)},iothread=1,discard=on,ssd=1")
        for nic in m["nics"]:
            run("qm", "set", vmid, f"--net{integer(nic['index'], 1, 7)}", nic_value(m, nic))
        first_firewall(m)
        if "running" not in run("qm", "status", vmid):
            run("qm", "start", vmid)
    else:
        if not exists:
            run(
                "pct",
                "create",
                vmid,
                ct_template(m["image"]),
                "--hostname",
                m["name"],
                "--pool",
                TENANT_POOL,
                "--unprivileged",
                "1",
                "--features",
                "nesting=1",
                "--cores",
                m["cpu"],
                "--memory",
                m["memory_mb"],
                "--swap",
                m.get("swap_mb", 0),
                "--rootfs",
                f"{storage_id()}:{m['disk_gb']}",
                "--net0",
                net + f",name=eth0,ip={m['ip']}/24,gw={tenant_base()}.{n}.1,type=veth" + ct_ipv6(m),
                "--nameserver",
                nameserver(n),
                "--ssh-public-keys",
                keyfile,
                "--tags",
                tags,
                "--onboot",
                "1",
                "--startup",
                "order=20,up=3",
                timeout=600,
            )
        # Bootstrap hardening before handover, never a general guest execution API.
        for nic in m["nics"]:
            run("pct", "set", vmid, f"--net{integer(nic['index'], 1, 7)}", nic_value(m, nic))
        first_firewall(m)
        if "running" not in run("pct", "status", vmid):
            run("pct", "start", vmid)
        run("pct", "exec", vmid, "--", "mkdir", "-p", "/etc/systemd/system/systemd-journald.service.d")
        fix = STATE / "journald.conf"
        write(fix, "[Service]\nImportCredential=\n")
        run("pct", "push", vmid, fix, "/etc/systemd/system/systemd-journald.service.d/carrel.conf")
        run("pct", "exec", vmid, "--", "systemctl", "daemon-reload")
        run("pct", "exec", vmid, "--", "systemctl", "reset-failed", "systemd-journald")
        run("pct", "exec", vmid, "--", "systemctl", "restart", "systemd-journald")
        run("pct", "exec", vmid, "--", "sh", "-c", ct_mtu_command(guest_mtu(m)))
        if command := mirror_command(m["image"]):
            run("pct", "exec", vmid, "--", "sh", "-c", command)
        if files := ca_files(m):
            run("pct", "exec", vmid, "--", "mkdir", "-p", "/etc/ssh/sshd_config.d", "/etc/carrel", "/usr/lib/carrel", "/var/lib/carrel")
            # The helper and its config go first; the drop-in, last in files, turns trust on.
            files = [(GUEST_ACCESS, guest_access_helper(), "0755"), ("/etc/carrel/guest.json", guest_config(m), "0600"),
                     *((path, content, "0644") for path, content in files)]
            for i, (path, content, perms) in enumerate(files):
                staged = STATE / f"{vmid}-ca-{i}"
                write(staged, content, 0o600)
                try:
                    run("pct", "push", vmid, staged, path, "--perms", perms)
                finally:
                    staged.unlink(missing_ok=True)
            # Ubuntu 24.04 starts sshd from ssh.socket on the first login, so
            # /run/sshd, which sshd -t needs, may not exist yet.
            run("pct", "exec", vmid, "--", "sh", "-c", "mkdir -p -m 0755 /run/sshd && sshd -t")
            # Restart, not reload: ssh.socket holds port 22, and a reloaded sshd binds it itself.
            run("pct", "exec", vmid, "--", "systemctl", "try-restart", "ssh.service")
    write(manifest, json.dumps({**saved, "marker": marker, "complete": True}), 0o600)
    keyfile.unlink(missing_ok=True)
    return {"state": "running", "vmid": vmid, **cloud_init_files(m)}


def guest_write(root, path, data, mode):
    """Write one root-owned file below a guest's mounted root without following
    a guest-controlled symlink out of it: every component is opened O_NOFOLLOW."""
    *dirs, name = path.strip("/").split("/")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in dirs:
            try:
                os.mkdir(part, 0o755, dir_fd=fd)
                made = True
            except FileExistsError:
                made = False
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            if made:
                os.fchown(fd, 0, 0)
        tmp = name + ".carrel-tmp"
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp, dir_fd=fd)
        out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=fd)
        try:
            view = memoryview(data.encode())
            while view:
                written = os.write(out, view)
                if written <= 0:
                    raise OSError(errno.ENOSPC, "short write to " + tmp)
                view = view[written:]
            os.fchmod(out, mode)
            os.fchown(out, 0, 0)
        finally:
            os.close(out)
        os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        os.close(fd)


def free_nbd():
    run("modprobe", "nbd", "max_part=16")
    for dev in sorted(Path("/sys/block").glob("nbd[0-9]*"), key=lambda p: int(p.name[3:])):
        if not (dev / "pid").exists():
            return "/dev/" + dev.name
    raise CommandFailure("no free nbd device")


def wait_nbd_size(device, timeout=15, sysfs="/sys/block"):
    """Wait until the kernel sees the disk behind a just-connected nbd device.

    qemu-nbd --connect can return before the kernel has read the size, so the
    device is still 0 bytes, no partition uevent is queued and udevadm settle
    returns at once. Reading partitions then finds none (#443: one VM failed
    twice with "checked none"; the partitions appeared about 1 s later).
    """
    size = Path(sysfs) / Path(device).name / "size"
    deadline = time.monotonic() + timeout
    while True:
        with contextlib.suppress(OSError, ValueError):
            if int(size.read_text()) > 0:
                return
        if time.monotonic() >= deadline:
            raise CommandFailure(device + " still has no size " + str(timeout) + " s after qemu-nbd connected")
        time.sleep(0.1)


def root_partitions(device):
    """Every partition of the disk that holds a Linux filesystem, largest first, with its type."""
    run("udevadm", "settle", timeout=30)
    tree = json.loads(run("lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,FSTYPE", device))
    parts = [c for d in tree["blockdevices"] for c in d.get("children", [])
             if c.get("type") == "part" and c.get("fstype") in ("ext4", "xfs", "btrfs")]
    parts.sort(key=lambda c: int(c["size"]), reverse=True)
    return [("/dev/" + c["name"], c["fstype"]) for c in parts]


def is_guest_root(mount):
    """True when the mounted filesystem has etc/os-release and etc/ssh/ (issue #476).

    Walks from the mount without following a guest symlink, so a guest cannot
    point the check at a host path.
    """
    try:
        root = os.open(mount, os.O_RDONLY | os.O_DIRECTORY)
        try:
            etc = os.open("etc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        finally:
            os.close(root)
        try:
            os.lstat("os-release", dir_fd=etc)
            return stat.S_ISDIR(os.lstat("ssh", dir_fd=etc).st_mode)
        finally:
            os.close(etc)
    except OSError:
        return False


def mount_guest(partition, fstype, mount, subvol=None):
    """Mount a guest filesystem with the minimal options; False when the mount fails."""
    # ext4 takes its error policy from the guest superblock unless the mount
    # sets one, and a guest can set errors=panic there.
    options = "nodev,nosuid,noexec" + (",errors=remount-ro" if fstype == "ext4" else "")
    if subvol:
        options += ",subvol=" + subvol
    try:
        run("mount", "-t", fstype, "-o", options, partition, mount)
    except CommandFailure:
        return False
    return True


def btrfs_root_subvol(mount):
    """The `@` or `root` subvolume of a mounted btrfs top level, or None."""
    try:
        listing = run("btrfs", "subvolume", "list", mount)
    except CommandFailure:
        return None
    paths = {m.group(1) for m in re.finditer(r"\bpath (\S+)$", listing, re.MULTILINE)}
    return next((name for name in ("@", "root") if name in paths), None)


def mount_guest_root(device, mount):
    """Mount the guest's root filesystem on `mount`, leaving it mounted (issue #476).

    Tries the partitions largest first and accepts the first whose mount has
    etc/os-release and etc/ssh/, so a small root next to a larger data
    partition is not skipped. A btrfs top level without them falls back to an
    `@` or `root` subvolume.
    """
    checked = []
    for partition, fstype in root_partitions(device):
        checked.append(partition)
        if not mount_guest(partition, fstype, mount):
            continue
        if is_guest_root(mount):
            return
        subvol = btrfs_root_subvol(mount) if fstype == "btrfs" else None
        run("umount", mount)
        if subvol and mount_guest(partition, fstype, mount, subvol):
            if is_guest_root(mount):
                return
            run("umount", mount)
    raise CommandFailure("no partition holds the guest root (etc/os-release and etc/ssh/); checked " + (", ".join(checked) or "none"))


def deactivate_guest_vgs(device):
    """Deactivate every guest VG that host LVM auto-activated on the nbd device (issue #475).

    The LVM commands see only this device, so they never touch a host VG.
    """
    config = 'devices { global_filter = [ "a|^' + device + '(p[0-9]+)?$|", "r|.*|" ] }'
    out = run("pvs", "--noheadings", "-o", "vg_name", "--config", config, timeout=60)
    for vg in sorted({line.strip() for line in out.splitlines() if line.strip()}):
        run("vgchange", "-an", "--config", config, vg, timeout=60)


class StuckMount(CommandFailure):
    """The guest filesystem is still mounted, so the nbd device must stay connected."""


def is_mounted(path):
    try:
        run("mountpoint", "-q", path)
    except CommandFailure:
        return False
    return True


def release_guest_mount(device, mount):
    """Unmount the guest root; raise StuckMount while it is still mounted (issue #478).

    Disconnecting under a live mount can corrupt the guest filesystem and
    strands the device. A mount that timed out may still have landed, so this
    checks first. The umount is retried once, then lazy; the error names the
    device and path for an operator.
    """
    for args in (("umount", mount), ("umount", mount), ("umount", "-l", mount)):
        if not is_mounted(mount):
            return
        with contextlib.suppress(CommandFailure, subprocess.TimeoutExpired):
            run(*args)
    if is_mounted(mount):
        raise StuckMount(f"umount failed; {device} is left connected and {mount} still mounted, clean up by hand")


def ca_backfill(m):
    """Write the lab SSH user CA and the guest reporter into a stopped VM's disk (issue #458).

    The cloud-init seed is not touched, so the instance id stays. Writing the
    same files again leaves the same disk.

    A guest VG on the disk can be auto-activated by host LVM while qemu-nbd
    exposes it. After connecting, this waits for udev, and before disconnecting
    it deactivates any VG found on the nbd device. Adding `r|/dev/nbd.*|` to the
    node's LVM global_filter is still recommended.

    The node kernel parses a filesystem the tenant controls. qemu-nbd stays (no
    new package on the nodes; libguestfs and `fsck -n` do not shrink the
    surface), so the mitigation is a minimal mount: read-write only for the
    write, with nodev,nosuid,noexec. Nodes must run a patched kernel before the
    maintenance-window run (#443).
    """
    if m.get("kind") != "vm":
        raise ValueError("ca_backfill is for VMs")
    # main() holds node.lock; a migration holds only the VM's lock and may
    # run for hours, so do not wait for it with the node lock held.
    with (STATE / f"vm-{machine(m)}.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("the machine is busy (migrating or freezing); retry later") from None
        return ca_backfill_locked(m)


def ca_backfill_locked(m):
    # A qm or vzdump job started outside Carrel sets a lock in the config.
    if owned(m).get("lock"):
        raise ValueError("the machine is locked in Proxmox; retry later")
    volume = disk_volume(m).get("disk_volume")
    if not volume:
        raise ValueError("no root disk")
    if power_status(m) != "stopped":
        raise ValueError("stop the machine first")
    files = ca_files(m)
    if not files:
        raise ValueError("no SSH user CA is set")
    # the 2 sshd drop-ins stay last: any failure before them leaves sshd unchanged
    files.insert(-2, ("/usr/local/lib/carrel/guest-report.py", Path("/usr/local/lib/carrel/guest-report.py").read_text()))
    files.insert(-2, (GUEST_ACCESS, guest_access_helper()))
    source = run("pvesm", "path", volume)
    device = free_nbd()
    # mount over a child of the 0700 temp dir: the mount hides the child's own
    # mode, so only the parent keeps other host users out of the guest root.
    parent = Path(tempfile.mkdtemp(prefix=f"carrel-backfill-{m['vmid']}-"))
    mount = parent / "root"
    try:
        mount.mkdir(0o700)
        run("qemu-nbd", "--connect=" + device, "--format=qcow2" if source.endswith(".qcow2") else "--format=raw", source)
        keep_connected = False
        try:
            try:
                wait_nbd_size(device)
                run("udevadm", "settle", timeout=30)
                mount_guest_root(device, mount)
                for path, content in files:
                    guest_write(mount, path, content, 0o755 if path.endswith(".py") else 0o644)
            finally:
                try:
                    release_guest_mount(device, mount)
                except StuckMount:
                    keep_connected = True
                    raise
        finally:
            if not keep_connected:
                try:
                    deactivate_guest_vgs(device)
                finally:
                    run("qemu-nbd", "--disconnect", device)
    finally:
        for path in (mount, parent):
            with contextlib.suppress(OSError):
                path.rmdir()
    return {"ca_backfilled": [path for path, _ in files]}


def power_status(m):
    kind = "qemu" if m["kind"] == "vm" else "lxc"
    status = pve_get(f"/nodes/{NODE}/{kind}/{m['vmid']}/status/current")
    if status.get("qmpstatus") in ("paused", "suspended", "prelaunch"):
        return "paused"
    return status.get("status", "unknown")


INFRA_CTS = (100, 101, 102, 103)


def platform_check(repair=True):
    """Checks, and with repair fixes, what a node boot can lose.

    Every repair is safe to repeat; platform_power runs it after a start and
    on its own. Without repair it only lists what it would fix.
    """
    out = {"node": NODE, "repaired": [], "needs_repair": [], "problems": []}

    def fix(what, *command):
        if repair:
            run(*command)
            out["repaired"].append(what)
        else:
            out["needs_repair"].append(what)

    # A path MTU learned while a link was wrong is kept for 10 minutes and
    # stalls large packets on a path that is fine again (2026-10-27).
    fix("route cache flushed", "ip", "route", "flush", "cache")
    try:
        forward = run("nft", "list", "chain", "inet", "carrel_tenant_host", "forward")
    except CommandFailure:
        forward = ""
    if "maxseg size set" not in forward:
        fix("tenant MSS clamp reloaded", "systemctl", "reload", "carrel-tenant-host")
    for vmid in INFRA_CTS:
        conf = Path(f"/etc/pve/nodes/{NODE}/lxc/{vmid}.conf")
        if not conf.exists() or "carrel-infra" not in conf.read_text():
            continue
        net0 = next((x for x in conf.read_text().splitlines() if x.startswith("net0:")), "")
        if "mtu=1450" not in net0:
            continue
        if "status: running" not in run("pct", "status", vmid):
            out["problems"].append(f"infra CT {vmid} is not running")
            continue
        mtu = run("pct", "exec", vmid, "--", "cat", "/sys/class/net/eth0/mtu")
        if mtu != "1450":
            fix(f"infra CT {vmid} eth0 MTU {mtu} -> 1450", "pct", "exec", vmid, "--", "ip", "link", "set", "eth0", "mtu", "1450")
        # ifupdown2 resets a NIC without an mtu line at the CT's next boot.
        lines = run("pct", "exec", vmid, "--", "cat", "/etc/network/interfaces")
        if any(x.strip() == "mtu 1450" for x in lines.splitlines()):
            continue
        if not any(x.strip() == "iface eth0 inet static" for x in lines.splitlines()):
            out["problems"].append(f"infra CT {vmid} has no static eth0 stanza for the mtu line")
        else:
            fix(f"infra CT {vmid} mtu line written", "pct", "exec", vmid, "--", "sed", "-i",
                "/^iface eth0 inet static/a\\\tmtu 1450", "/etc/network/interfaces")
    return out


def power_action(m, cfg, op):
    # CT suspend uses experimental disk checkpoints, not an in-memory pause.
    if op in ("pause", "resume") and m["kind"] != "vm":
        raise ValueError("pause/resume require a VM; CT checkpoint is unsupported")
    cmd = "qm" if m["kind"] == "vm" else "pct"
    vmid = m["vmid"]
    before = power_status(m)
    if before not in ("running", "stopped", "paused"):
        raise ValueError("cannot confirm current power state")
    if op in ("pause", "resume", "reboot") and before == "stopped":
        raise ValueError("start the stopped machine first")
    desired = "stopped" if op in ("stop", "shutdown") else "paused" if op == "pause" else "running"
    transition = before != desired or op == "reboot"
    if transition:
        if op in ("shutdown", "reboot") and before == "paused":
            # Graceful guest actions need its CPUs running. This intermediate
            # resume is part of the requested shutdown/reboot, not a new intent.
            run(cmd, "resume", vmid, timeout=180)
        actual = "resume" if op == "start" and before == "paused" else "suspend" if op == "pause" else op
        args = [cmd, actual, vmid]
        if op == "pause":
            args += ["--todisk", "0"]
        if op == "shutdown":
            # Never fall back to forced power-off on a graceful shutdown timeout.
            args += ["--timeout", "150", "--forceStop", "0"]
        run(*args, timeout=180)
    after = power_status(m) if transition else before
    # qm reboot finishes before its separate qmstart worker has completed.
    # Observe the bounded transition instead of treating that stopped gap as failure.
    deadline = time.monotonic() + 30
    while transition and after != desired and time.monotonic() < deadline:
        time.sleep(0.5)
        after = power_status(m)
    if after != desired:
        raise ValueError(f"power transition not confirmed: expected {desired}, observed {after}")
    onboot = 1 if desired == "running" else 0
    config_changed = int(cfg.get("onboot", 0)) != onboot
    if config_changed:
        run(cmd, "set", vmid, "--onboot", onboot)
    return {
        "power_state": after,
        "changed": transition or config_changed,
        "boot_changed": op == "reboot" or (op == "start" and before == "stopped"),
    }


def action(req):
    if req["action"] != "delete":
        return action_locked(req)
    # A branch copy or a migration holds the VM's lock without node.lock: a
    # delete must not find the VMID empty while a copy is about to fill it.
    with (STATE / f"vm-{machine(req['machine'])}.lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("the machine is busy (copying or migrating); retry later") from None
        return action_locked(req)


def action_locked(req):
    m = req["machine"]
    if req["action"] == "delete" and not any(Path(f"/etc/pve/{kind}/{machine(m)}.conf").exists() for kind in ("qemu-server", "lxc")):
        # Absent here is not absent: a move may have left it on another node.
        if any(PVE_NODES.glob(f"*/*/{machine(m)}.conf")):
            raise ValueError("machine is on another node")
        return {"state": "absent"}
    cfg = owned(m, allow_provisioning=req["action"] == "delete")
    cmd = "qm" if m["kind"] == "vm" else "pct"
    vmid = m["vmid"]
    op = req["action"]
    if op in ["start", "shutdown", "stop", "reboot", "pause", "resume"]:
        if op in ("start", "reboot") and req.get("cloud_init"):
            restore_cloud_init(m, req["cloud_init"])
        return power_action(m, cfg, op)
    elif op == "delete":
        if req.get("confirm") != m["name"]:
            raise ValueError("confirmation mismatch")
        if "running" in run(cmd, "status", vmid):
            run(cmd, "stop", vmid)
        run(cmd, "destroy", vmid, "--purge", "1")
        Path(f"/etc/pve/firewall/{vmid}.fw").unlink(missing_ok=True)
        Path(f"/var/lib/vz/snippets/carrel-{vmid}-user.json").unlink(missing_ok=True)
        Path(f"/var/lib/vz/snippets/carrel-{vmid}-network.json").unlink(missing_ok=True)
        Path(f"/var/lib/vz/snippets/carrel-{vmid}-vendor.json").unlink(missing_ok=True)
        Path(f"/var/lib/vz/snippets/carrel-{vmid}-meta.json").unlink(missing_ok=True)
        (STATE / f"create-{vmid}.json").unlink(missing_ok=True)
    elif op == "rename":
        # The VM's name, or the CT's hostname, follows the record. Ownership
        # rests on the tags, not the name.
        name = label(req["name"])
        if cmd == "qm":
            run("qm", "set", vmid, "--name", name)
        else:
            run("pct", "set", vmid, "--hostname", name)
    elif op == "reset_access":
        # machine_reset_access (issue #820): the user file this VM booted
        # with, with the new keys and none of the creation steps. A new
        # instance id makes the next boot add the keys: the meta file's id for
        # a pinned VM (#1379), else the id from the new user-data bytes.
        if cmd != "qm" or m.get("service_ports"):
            raise ValueError("only a VM that carrel configures takes new keys")
        new_keys = req.get("ssh_keys")
        if not isinstance(new_keys, list) or not all(isinstance(k, str) for k in new_keys):
            raise ValueError("invalid SSH public key")
        keys(new_keys)
        # A thawed VM has no files here until its next start: the stored
        # copy goes back first, as a start would write it.
        if req.get("cloud_init"):
            restore_cloud_init(m, req["cloud_init"])
        path = SNIPPETS / f"carrel-{vmid}-user.json"
        # Both files must be here before the user file is rewritten, so a
        # missing network file leaves the user file untouched.
        if not path.exists() or not (SNIPPETS / f"carrel-{vmid}-network.json").exists():
            raise ValueError("the VM has no cloud-init files on this node")
        meta = SNIPPETS / f"carrel-{vmid}-meta.json"
        pinned = meta.exists()
        # The lab CA files go in only with both fields: the sshd drop-in
        # without guest.json would trust the CA with no way to ask Carrel.
        extra = []
        ca_req = {k: req[k] for k in ("ssh_user_ca", "readiness_token") if req.get(k)}
        if ca_req:
            if len(ca_req) != 2:
                raise ValueError("ssh_user_ca and readiness_token go together")
            cm = {**m, **ca_req}
            files = ca_files(cm)
            key_files = [f for f in files if not f[0].startswith("/etc/ssh/sshd_config.d/")]
            dropins = [f for f in files if f[0].startswith("/etc/ssh/sshd_config.d/")]
            extra = [
                *({"path": f, "content": c, "permissions": "0644"} for f, c in key_files),
                {"path": GUEST_ACCESS, "content": guest_access_helper(), "permissions": "0755"},
                {"path": "/etc/carrel/guest.json", "content": guest_config(cm), "permissions": "0600"},
                # The drop-ins turn trust on: last.
                *({"path": f, "content": c, "permissions": "0644"} for f, c in dropins),
            ]
        write(path, reset_user_data(path.read_text(), new_keys, req.get("reset_id"), pinned, extra or None), 0o600)
        if pinned:
            write(meta, "instance-id: " + reset_instance_id(vmid, req.get("reset_id")) + "\n", 0o600)
        files = cloud_init_files(m)
        if not files:
            raise ValueError("the VM has no cloud-init files on this node")
        return files
    elif op == "principals":
        # machine_access on a CT: the whole principals file for root. A VM
        # pulls its file through the guest reporter instead.
        if cmd != "pct":
            raise ValueError("only a CT takes principals from its node")
        lines = req.get("principals")
        if not isinstance(lines, list) or not lines or len(lines) > 51 or any(not isinstance(p, str) or not re.fullmatch(CA_PRINCIPAL, p) for p in lines):
            raise ValueError("invalid certificate principal")
        if "running" not in run("pct", "status", vmid):
            raise ValueError("the CT is not running")
        # A CT made with guest-access.py asks Carrel at login and has no file.
        try:
            run("pct", "exec", vmid, "--", "test", "-x", GUEST_ACCESS)
            return {"state": "applied"}
        except CommandFailure:
            pass
        try:
            run("pct", "exec", vmid, "--", "test", "-x", GUEST_ACCESS_BEFORE)
        except CommandFailure:
            pass
        else:
            # Made by v0.36.0: its helper posts to a route that refused every
            # guest. Put the current one in its place, where its drop-in points.
            # Inside the CT and by rename, never through pct push: the CT's root
            # may have made that path a link, and push would write where it points.
            run("pct", "exec", vmid, "--", "sh", "-c", REPLACE_IN_PLACE, "sh", GUEST_ACCESS_BEFORE, input=guest_access_helper())
            return {"state": "applied"}
        staged = STATE / f"{vmid}-principals"
        write(staged, "".join(p + "\n" for p in lines))
        try:
            run("pct", "push", vmid, staged, "/etc/ssh/principals/root", "--perms", "0644")
        finally:
            staged.unlink(missing_ok=True)
        return {"state": "applied"}
    elif op == "resize":
        cpu = integer(req["cpu"], 1, 64)
        mem = integer(req["memory_mb"], 512, 131072)
        disk = integer(req["disk_gb"], m["disk_gb"], 1000)
        if (cpu < int(cfg.get("cores", 1)) or mem < int(cfg["memory"])) and "running" in run(cmd, "status", vmid):
            raise ValueError("CPU/RAM shrink requires a stopped machine")
        volume = "scsi0" if cmd == "qm" else "rootfs"
        size = re.search(r"(?:^|,)size=(\d+(?:\.\d+)?)([KMGT])(?:,|$)", cfg[volume])
        if not size:
            raise ValueError("cannot verify current disk size")
        actual = float(size[1]) * 1024 ** {"K": 1, "M": 2, "G": 3, "T": 4}[size[2]]
        if disk * 1024**3 < actual:
            raise ValueError("disk cannot shrink")
        run(cmd, "set", vmid, "--cores", cpu, "--memory", mem)
        if disk * 1024**3 > actual:
            run(cmd, "resize", vmid, volume, f"{disk}G")
    elif op in ["snapshot", "delsnapshot", "rollback"]:
        name = label(req["name"])
        if op in ("snapshot", "delsnapshot"):
            kind = "qemu" if cmd == "qm" else "lxc"
            snapshots = pve_get(f"/nodes/{NODE}/{kind}/{vmid}/snapshot")
            exists = any(s["name"] == name for s in snapshots)
            if (op == "delsnapshot" and not exists) or (op == "snapshot" and exists):
                return {"state": "exists" if exists else "absent"}
        if op == "rollback" and "running" in run(cmd, "status", vmid):
            run(cmd, "stop", vmid)
        run(cmd, op, vmid, name, timeout=600)
        if op == "rollback":
            return {"state": "running" if "running" in run(cmd, "status", vmid) else "stopped"}
    elif op == "firewall":
        # After a plugin brought the guest back to an earlier state: a
        # restore may have written the firewall file it had then (#572).
        first_firewall(m)
    elif op == "media":
        return set_media(m, cfg, req)
    elif op in ["nic_attach", "nic_detach"]:
        index = integer(req["index"], 1, 7)
        if op == "nic_detach":
            if cmd == "qm" and power_status(m) == "paused":
                raise ValueError("resume or shut down before NIC hot unplug")
            if f"net{index}" in cfg:
                run(cmd, "set", vmid, "--delete", f"net{index}")
        else:
            serial = integer(req["serial"], 1, 99)
            net = f"bridge=p{m['tenant_n']:03d}{serial:02d},firewall=0"
            net = "virtio," + net + ",mtu=1" if cmd == "qm" else f"name=eth{index},type=veth,mtu=1450," + net
            run(cmd, "set", vmid, f"--net{index}", nic_value(m, req["nic"]) if req.get("nic") else net)
    else:
        raise ValueError("unsupported machine operation")
    return {"state": "done"}


def main():
    STATE.mkdir(parents=True, exist_ok=True)
    # A start may carry a VM's cloud-init files: user-data with large runcmd
    # arguments reaches about 1 MB, twice that once JSON-escaped again.
    # One request per line: a console streams the rest of stdin after it.
    data = sys.stdin.buffer.readline(8_000_001)
    if len(data) > 8_000_000:
        raise ValueError("request too large")
    req = json.loads(data)
    op = req["op"]
    if op == "console":
        console(req["machine"], req.get("mode"), req.get("ticket"))
    # A migration copies disks for minutes: it takes a lock of its machine
    # only, so reconciles and other machines on this node go on.
    # ca_backfill is not long: it mounts a stopped disk, so a start (node.lock)
    # must wait for it, and it picks a free nbd device another backfill must not take.
    # It also tries the VM's lock itself, so a migration excludes it.
    long = op in ("migrate", "migrate_finish", "import_finish", "import_network", "import_verify", "branch_copy", "branch_data_copy")
    lock_path = STATE / (f"vm-{integer(req['vmid'], 10000, 99999999) if op == 'import_finish' else machine(req['machine'])}.lock" if long else "node.lock")
    with lock_path.open("w") as lock:
        if op not in ("inventory", "guest_memory", "status", "metrics", "node_files", "cloud_init_read", "disk_volume", "fetch_status", "fetch_store", "vmids_present", "probe_ssh"):
            fcntl.flock(lock, fcntl.LOCK_EX)
        journal = None
        if req.get("request_id") and op in ("create", "action"):
            if not re.fullmatch(r"[a-f0-9]{64}", req["request_id"]):
                raise ValueError("invalid request ID")
            journal = STATE / "requests" / (req["request_id"] + ".json")
            if journal.exists():
                print(journal.read_text())
                return
        if op == "reconcile":
            revision = req.get("revision")
            if revision is not None and not re.fullmatch(r"[a-f0-9]{64}", str(revision)):
                raise ValueError("invalid revision")
            out = reconcile(req["state"], first=req.get("first", True), revision=revision)
        elif op == "branch_copy":
            out = branch_copy(req["machine"])
        elif op == "branch_data_copy":
            out = branch_data_copy(req["machine"])
        elif op == "create":
            out = create(req["machine"])
            try:
                out = {**out, **disk_volume(req["machine"], allow_provisioning=True)}
            except Exception:  # noqa: BLE001, S110  the machine was created; only NetBox's disk name (issue #175) depends on this
                pass
        elif op == "action":
            out = action(req)
        elif op == "platform_check":
            out = platform_check(req.get("repair") is True)
        elif op == "inventory":
            # Guest maxdisk omits secondary disks. Count all volumes, including
            # templates and unused disks, for conservative admission.
            storage = storage_id()
            definition = storage_definition(storage)
            observed = inventory_read(storage)
            volumes = observed.pop("volumes")
            out = {
                "node": NODE,
                "tenant_route": tenant_route(),
                "storage_id": storage,
                "storage_type": definition["type"],
                **observed,
                "disk_committed_bytes": sum(v["size"] for v in volumes if v.get("content") in ("images", "rootdir")),
                "programs": programs_info(),
                "desired": desired_info(),
            }
            # Only ZFS says what snapshots alone hold; on a thin pool the
            # control plane counts each at the size of its disk.
            if definition["type"] == "zfspool":
                out["snapshot_bytes"] = snapshot_bytes(definition["pool"])
            else:
                out["thin_metadata_fraction"], out["thin_metadata_readable"] = thin_metadata_fraction(definition)
                out["thin_snapshots"] = thin_snapshots(definition)
        elif op == "vmids_present":
            out = vmids_present(req["vmids"])
        elif op == "probe_ssh":
            out = probe_ssh(req["machine"])
        elif op == "guest_memory":
            out = guest_memory()
        elif op == "storage_usage":
            for m in req["machines"]:
                machine(m)
            definition = storage_definition(storage_id())
            if definition["type"] == "zfspool":
                out = zfs_usage(req["machines"], definition["pool"])
            else:
                out = unmeasured_usage(req["machines"])
        elif op == "status":
            m = req["machine"]
            owned(m)
            kind = "qemu" if m["kind"] == "vm" else "lxc"
            out = pve_get(f"/nodes/{NODE}/{kind}/{m['vmid']}/status/current")
        elif op == "guest_tasks":
            m = req["machine"]
            owned(m)
            out = pve_get(f"/nodes/{NODE}/tasks", vmid=m["vmid"], source="active")
        elif op == "migrate_prepare":
            out = migrate_prepare(req)
        elif op == "migrate":
            out = migrate(req)
        elif op == "migrate_finish":
            out = migrate_finish(req)
        elif op == "import_finish":
            out = import_finish(req)
        elif op == "import_network":
            out = import_network(req)
        elif op == "import_verify":
            out = import_verify(req)
        elif op == "cloud_init_remove":
            out = cloud_init_remove(req)
        elif op in ("fetch_start", "fetch_status", "fetch_store", "fetch_clean", "image_delete"):
            if not first_exit_node():
                raise ValueError("fetches run on the first exit node")
            out = {"fetch_start": fetch_start, "fetch_status": fetch_status, "fetch_store": fetch_store,
                   "fetch_clean": fetch_clean, "image_delete": image_delete}[op](req)
        elif op == "cloud_init_read":
            m = req["machine"]
            owned(m)
            out = cloud_init_files(m)
        elif op == "ca_backfill":
            out = ca_backfill(req["machine"])
        elif op == "disk_volume":
            out = disk_volume(req["machine"])
        elif op == "node_files":
            # For the control plane's backup: only files without secrets
            # (the reader token is rebuilt by configure-reader.py).
            files = {}
            for name in ("node.json", "templates.json", "site.json"):
                path = Path("/etc/carrel") / name
                if path.exists():
                    files[name] = path.read_text()
            out = {"node": NODE, "files": files}
        elif op == "metrics":
            m = req["machine"]
            owned(m)
            kind = "qemu" if m["kind"] == "vm" else "lxc"
            out = pve_get(f"/nodes/{NODE}/{kind}/{m['vmid']}/rrddata", timeframe="hour")
        else:
            raise ValueError("unknown operation")
        response = json.dumps({"ok": True, "result": out})
        if journal:
            # The journal outlives the machine: no copy of its user-data.
            kept = {k: v for k, v in out.items() if k != "cloud_init"} if isinstance(out, dict) else out
            write(journal, json.dumps({"ok": True, "result": kept}), 0o600)
        print(response)


def answer_failure(e: BaseException) -> dict:
    """The answer for a failed action, after writing its cause to the node journal.

    The answer stays generic: it travels to the control plane and from there
    to tenants. The traceback goes to syslog as carrel-node-agent, because
    neither the SSH forced command nor carrel-agent keeps stderr.
    """
    code = "adapter_internal"
    if isinstance(e, ValueError):
        code = "invalid_request"
    elif isinstance(e, StorageUnavailable):
        code = "storage_unavailable"
    elif isinstance(e, subprocess.TimeoutExpired):
        code = "command_timeout"
    elif isinstance(e, (subprocess.CalledProcessError, CommandFailure)):
        code = "command_failed"
    import syslog
    import traceback

    try:
        syslog.openlog("carrel-node-agent", 0, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_ERR, f"{code}: " + "".join(traceback.format_exception(e)).rstrip())
    except OSError:
        pass  # a node without /dev/log still answers
    return {"ok": False, "error_code": code, "error": "Node action failed"}


if __name__ == "__main__":
    # Only the systemd unit passes an argument; the SSH forced command cannot.
    if sys.argv[1:] == ["vip-probe"]:
        vip_probe()
    if sys.argv[1:] == ["replay"]:
        print(json.dumps(replay()))
        sys.exit(0)
    if sys.argv[1:] == ["public-ips"]:
        # At boot, after carrel-ports: the addresses the last reconcile held.
        # A private entry (#1252) has no public interface to hold them on.
        if public_ingress():
            public_addresses(json.loads(PUBLIC_IPS.read_text()) if PUBLIC_IPS.exists() else {})
        sys.exit(0)
    try:
        main()
    except Exception as e:  # noqa: BLE001  the adapter's only error boundary: every failure becomes a JSON error line
        print(json.dumps(answer_failure(e)))
        sys.exit(1)
