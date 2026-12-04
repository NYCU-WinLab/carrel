"""A site with its own public address terminates ingress on its first exit node."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = json.loads((ROOT / "sites/b09/cluster.json").read_text())


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_only_the_first_exit_node_holds_the_public_address():
    module = load("install-network.py")
    assert module.site_layout("carrel01", SITE)["public"] == {
        "interface": "vmbr0.60",
        "cidr": "140.113.60.184/27",
        "address": "140.113.60.184",
        "gateway": "140.113.60.190",
    }
    assert module.site_layout("carrel02", SITE)["public"] is None


def test_public_interface_keeps_host_ports_off_the_internet():
    nft = load("install-network.py").public_nft("vmbr0.60", "140.113.60.184")
    input_chain = nft.split("chain input")[1].split("\n }")[0]
    assert 'iifname "vmbr0.60" ct state established,related accept' in input_chain
    assert input_chain.strip().splitlines()[-1].strip() == 'iifname "vmbr0.60" counter drop'
    forward = nft.split("chain forward")[1].split("\n }")[0]
    assert 'iifname "vmbr0.60" ct status dnat accept' in forward
    spoofed = forward.index("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10")
    assert spoofed < forward.index("ct status dnat accept")
    assert forward.strip().splitlines()[-1].strip() == 'iifname "vmbr0.60" counter drop'
    assert 'iifname "vmbr0.60" ct state new ct mark set 0x60' in nft
    # Marking the arriving packets would route them past the local table.
    assert "ct mark 0x60 ct direction reply meta mark set 0x60" in nft
    assert 'oifname "vmbr0.60" ip saddr 10.200.0.0/16 snat to 140.113.60.184' in nft


def test_public_interface_routes_replies_back_out_the_public_gateway():
    stanza = load("install-network.py").public_interface(
        "vmbr0.60", "140.113.60.184/27", "140.113.60.190", "140.113.60.184"
    )
    assert "address 140.113.60.184/27" in stanza
    assert "post-up ip route replace default via 140.113.60.190 dev vmbr0.60 table 160" in stanza
    assert "ip rule add fwmark 0x60 lookup 160 priority 1600" in stanza
    assert "ip rule add from 140.113.60.184 lookup 160 priority 1601" in stanza
    # Tenant egress: local addresses, then carrel's own networks, then the public address.
    order = [
        "iif xvrf_tenants lookup local priority 1602",
        "iif xvrf_tenants to 10.200.0.0/16 lookup main priority 1603",
        "iif xvrf_tenants lookup 160 priority 1604",
    ]
    assert [stanza.index(rule) for rule in order] == sorted(stanza.index(rule) for rule in order)
    assert "disable_ipv6" in stanza
    assert "post-up ip route replace 140.113.60.160/27 dev vmbr0.60 table 160" in stanza
    assert stanza.index("pre-up nft list table inet carrel_public") < stanza.index("post-up")
    assert "gateway" not in stanza.split("address")[1].split("post-up")[0]


GRANT = {"tenant_n": 3, "vmid": 10300, "public_port": 20030, "port": 22, "proto": "tcp", "ip": "10.200.3.10"}


def test_ports_forward_http_to_the_gateway_and_grants_to_machines():
    nft = load("node-agent.py").ports_nft({"ports": [GRANT]}, "140.113.60.184")
    assert "ip daddr 140.113.60.184 tcp dport { 80, 443 } dnat to 10.200.0.2" in nft
    assert "ip daddr 140.113.60.184 tcp dport 20030 dnat to 10.200.3.10:22" in nft


@pytest.mark.parametrize(
    "change",
    [
        {"public_port": 20040},
        {"ip": "10.200.4.10"},
        {"ip": "10.200.3.200"},
        {"proto": "icmp"},
        {"tenant_n": 0},
    ],
)
def test_ports_refuse_grants_outside_the_tenant(change):
    with pytest.raises(ValueError):
        load("node-agent.py").ports_nft({"ports": [{**GRANT, **change}]}, "140.113.60.184")


def test_special_ports_forward_outside_the_block_but_never_reserved_ones():
    module = load("node-agent.py")
    special = {**GRANT, "public_port": 25565, "port": 25565, "special": True}
    nft = module.ports_nft({"ports": [special]}, "140.113.60.184")
    assert "ip daddr 140.113.60.184 tcp dport 25565 dnat to 10.200.3.10:25565" in nft
    for public in (22, 80, 443, 25, 20030, 22549, 31003):
        with pytest.raises(ValueError):
            module.ports_nft({"ports": [{**special, "public_port": public}]}, "140.113.60.184")
    # Without the flag, a port outside the block is refused as before.
    with pytest.raises(ValueError):
        module.ports_nft({"ports": [{**special, "special": False}]}, "140.113.60.184")


def test_ports_refuse_a_duplicate_public_port():
    with pytest.raises(ValueError):
        load("node-agent.py").ports_nft({"ports": [GRANT, {**GRANT, "port": 80}]}, "140.113.60.184")


@pytest.mark.parametrize("node,address", [("carrel01", "140.113.60.184"), ("carrel02", None)])
def test_public_ingress_runs_on_the_first_exit_node(monkeypatch, tmp_path, node, address):
    module = load("node-agent.py")
    monkeypatch.setattr(module, "NODE", node)
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    (tmp_path / "site.json").write_text(json.dumps(SITE))
    assert module.public_ingress() == address


def test_port_grants_admit_the_client_address():
    module = load("node-agent.py")
    machine = {
        "tenant_n": 3,
        "vmid": 10300,
        "host": 10,
        "name": "web",
        "kind": "vm",
        "ip": "10.200.3.10",
        "mac": "02:ca:03:00:00:01",
    }
    rules = module.guest_firewall(
        machine, {"ports": [GRANT], "domains": [], "peers": []}, {"protected_addresses": []}
    )
    # The exit node DNATs only, so the client's own address arrives.
    assert "IN ACCEPT -p tcp -dport 22" in rules.splitlines()


def test_delegated_routes_admit_the_control_plane():
    module = load("node-agent.py")
    machine = {
        "tenant_n": 3,
        "vmid": 10300,
        "host": 10,
        "name": "web",
        "kind": "vm",
        "ip": "10.200.3.10",
        "mac": "02:ca:03:00:00:01",
    }
    domain = {"tenant_n": 3, "vmid": 10300, "target_port": 8080, "state": "ready"}
    plain = module.guest_firewall(
        machine, {"ports": [], "domains": [domain], "peers": []}, {"protected_addresses": []}
    )
    assert "IN ACCEPT -source 10.200.0.3 -p tcp -dport 8080" not in plain.splitlines()
    rules = module.guest_firewall(
        machine,
        {"ports": [], "domains": [{**domain, "delegated": True}], "peers": []},
        {"protected_addresses": []},
    )
    assert "IN ACCEPT -source 10.200.0.3 -p tcp -dport 8080" in rules.splitlines()


def test_a_node_must_hold_its_site_address(monkeypatch):
    module = load("install-network.py")
    shown = [{"addr_info": [{"local": "192.168.19.101"}]}]
    monkeypatch.setattr(module, "run", lambda *a: json.dumps(shown))
    module.check_underlay("vmbr0", "192.168.19.101", "carrel01")
    # An older host with the same name, elsewhere (issue #48).
    with pytest.raises(SystemExit, match="not carrel01"):
        module.check_underlay("vmbr0", "192.168.19.102", "carrel01")


def test_the_jump_host_drops_infra_and_gateways_before_it_reaches_tenants():
    # Issue #125: first match wins, so every drop comes before the tenant accept.
    rules = load("bootstrap-platform.py").JUMP_FIREWALL.splitlines()
    accept = rules.index("OUT ACCEPT -dest 10.200.0.0/16 -p tcp")
    for drop in [
        "OUT DROP -dest 10.200.0.0/24",
        "OUT DROP -dest 10.200.255.0/24",
        "OUT DROP -dest +guest/tenant-gateways",
    ]:
        assert rules.index(drop) < accept
    assert rules.index("OUT ACCEPT -dest 10.200.0.2 -p udp -dport 53") < rules.index(
        "OUT DROP -dest 10.200.0.0/24"
    )
    assert not [
        r
        for r in rules[: rules.index("OUT DROP -dest 10.200.0.0/24")]
        if r.startswith("OUT ACCEPT") and "53" not in r and "dport 8080" not in r
    ]
    assert "10.200.254.1" in rules and "10.200.0.1" not in rules


def test_tenants_and_the_node_reach_the_public_address_too():
    # Issue #28: a tenant reaching another tenant's public port gets its
    # answer back through the exit node; issue #48: so does the node itself.
    nft = load("node-agent.py").ports_nft({"ports": [GRANT]}, "140.113.60.184")
    output = nft[nft.index("chain output") : nft.index("chain postrouting")]
    assert "ip daddr 140.113.60.184 tcp dport { 80, 443 } dnat to 10.200.0.2" in output
    assert "tcp dport 20030 dnat to 10.200.3.10:22" in output and "10.200.0.4" not in output
    assert "ct original ip daddr 140.113.60.184 snat to 140.113.60.184" in nft
    assert "ip daddr != 10.200.0.0/24" in nft


def test_the_node_reaches_its_public_address_through_main():
    # Issue #48: the node's own packets to carrel's networks, sourced from the
    # public address, must not follow rule 1601 out the public uplink.
    rules = load("install-network.py").public_rules("140.113.60.184")
    assert rules[0] == "from 140.113.60.184 to 10.200.0.0/16 lookup main priority 1599"
    assert any(r.endswith("priority 1601") for r in rules[1:])
    nft = load("install-network.py").tenant_host_nft([])
    assert nft.index("ct direction reply ct state established accept") < nft.index(
        "ip saddr 10.200.0.0/16 counter drop"
    )


def test_a_site_with_no_gateway_forwards_no_http(monkeypatch, tmp_path):
    # Issue #991: CT 101 is the resolver alone, so 80 and 443 go nowhere.
    module = load("node-agent.py")
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    (tmp_path / "site.json").write_text(json.dumps({**SITE, "no_gateway": True}))
    nft = module.ports_nft({"ports": [GRANT]}, "140.113.60.184")
    assert "{ 80, 443 }" not in nft and "10.200.0.2" not in nft
    assert nft.count("tcp dport 20030 dnat to 10.200.3.10:22") == 2
    assert "ip daddr 140.113.60.184 tcp dport 22 dnat to 10.200.0.4" in nft
    (tmp_path / "site.json").write_text(json.dumps(SITE))
    assert "ip daddr 140.113.60.184 tcp dport { 80, 443 } dnat to 10.200.0.2" in module.ports_nft(
        {"ports": [GRANT]}, "140.113.60.184"
    )


def test_the_pairing_listener_gets_its_public_port_only_when_the_site_turns_it_on(monkeypatch, tmp_path):
    # #1147: public 8444 reaches the pairing listener in CT 100 with the client's address kept.
    module = load("node-agent.py")
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    (tmp_path / "site.json").write_text(json.dumps({**SITE, "pairing_listener": False}))
    assert "8444" not in module.ports_nft({"ports": [GRANT]}, "140.113.60.184")
    (tmp_path / "site.json").write_text(json.dumps({**SITE, "pairing_listener": True}))
    nft = module.ports_nft({"ports": [GRANT]}, "140.113.60.184")
    rule = "ip daddr 140.113.60.184 tcp dport 8444 dnat to 10.200.0.3:8444"
    assert nft.count(rule) == 2
    postrouting = nft[nft.index("chain postrouting") :]
    assert "10.200.0.3" not in postrouting and "masquerade" not in postrouting


def test_the_pairing_port_is_never_granted():
    module = load("node-agent.py")
    assert not module.grantable(8444)
    special = {**GRANT, "special": True, "public_port": 8444}
    with pytest.raises(ValueError):
        module.ports_nft({"ports": [special]}, "140.113.60.184")
