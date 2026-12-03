import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "install-network.py"
spec = importlib.util.spec_from_file_location("install_network_private", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

PRIVATE = {
    "private": True,
    "underlay_interface": "vmbr0",
    "nodes": [{"name": "n1", "address": "10.9.0.1"}, {"name": "n2", "address": "10.9.0.2"}],
}
LAB = {
    "underlay_interface": "vmbr0",
    "nodes": PRIVATE["nodes"],
    "exit_nodes": ["n1"],
    "public": {"address": "203.0.113.5/24", "vlan": 10, "gateway": "203.0.113.1"},
}


def test_lab_site_without_public_masquerades_out_of_its_exit_nodes():
    # #1252: no public address, no public interface; each exit node sends
    # egress out of its uplink, and tenants get no entry to the underlay.
    site = {k: v for k, v in LAB.items() if k != "public"}
    layout = mod.site_layout("n1", site)
    assert layout["public"] is None
    assert layout["entry_snat"] is True
    assert layout["entries"] == []
    assert layout["protected"] == ["10.9.0.1/32", "10.9.0.2/32"]
    assert mod.site_layout("n2", site)["entry_snat"] is False
    assert mod.site_layout("n1", LAB)["entry_snat"] is False
    nft = mod.entry_snat_nft("vmbr0", ["198.18.10.0/24", "198.18.10.0/24", "198.18.10.5/32"])
    assert 'iifname "xvrf_tenants" oifname "vmbr0" counter masquerade' in nft
    assert 'iifname "xvrf_tenants" ip daddr { 198.18.10.0/24 } counter drop' in nft
    assert "10.200.0.0" not in nft
    assert layout["no_public"] is True and mod.site_layout("n1", LAB)["no_public"] is False
    for extra in ({"ipv6": {}}, {"public_entries": []}, {"uplink_interface": "bad name"}):
        with pytest.raises(SystemExit):
            mod.site_layout("n1", dict(site, **extra))


def test_private_site_has_no_exit_nodes_public_or_entries():
    layout = mod.site_layout("n1", PRIVATE)
    assert layout["exit_nodes"] == []
    assert layout["public"] is None
    assert layout["entries"] == []
    assert layout["protected"] == ["10.9.0.1/32", "10.9.0.2/32"]


@pytest.mark.parametrize(
    "extra",
    [
        {"exit_nodes": ["n1"]},
        {"exit_nodes": []},
        {"public": LAB["public"]},
        {"public": {}},
        {"public": None},
        {"public_entries": [{"address": "203.0.113.5/32", "port": 443}]},
        {"ipv6": {"prefix": "2001:db8::/48"}},
    ],
)
def test_private_site_with_exit_nodes_or_public_is_refused(extra):
    with pytest.raises(SystemExit, match="must not set exit_nodes, public, public_entries or ipv6"):
        mod.site_layout("n1", PRIVATE | extra)


def test_private_must_be_a_boolean():
    with pytest.raises(SystemExit, match="true or false"):
        mod.site_layout("n1", PRIVATE | {"private": "yes"})


def test_lab_site_is_unchanged():
    layout = mod.site_layout("n1", LAB)
    assert layout["exit_nodes"] == ["n1"]
    assert layout["public"]["address"] == "203.0.113.5"
    assert layout["entries"] == [{"address": "203.0.113.5/32", "port": 443}]
    assert mod.site_layout("n2", LAB)["public"] is None


GOLDEN = Path(__file__).resolve().parent / "golden"
ONE = {**PRIVATE, "nodes": PRIVATE["nodes"][:1]}
THREE = {**PRIVATE, "nodes": [*PRIVATE["nodes"], {"name": "n3", "address": "10.9.0.3"}]}


def test_private_snat_golden():
    assert mod.private_snat_nft("vmbr0") == (GOLDEN / "private-snat.nft").read_text()


@pytest.mark.parametrize("uplink", ["", "a b", 'x"; drop', "x" * 16])
def test_private_snat_refuses_a_bad_uplink(uplink):
    with pytest.raises(SystemExit):
        mod.private_snat_nft(uplink)


@pytest.mark.parametrize(
    ("site", "golden"), [(ONE, "tenant-host-private-1.nft"), (THREE, "tenant-host-private-3.nft")]
)
def test_private_tenant_host_golden(site, golden):
    layout = mod.site_layout("n1", site)
    nft = mod.tenant_host_nft(
        mod.underlay_rules(layout["interface"], layout["address"], layout["peers"]), private=True
    )
    assert nft == (GOLDEN / golden).read_text()


def test_private_sdn_stays_inside_the_site():
    one, three = mod.site_layout("n1", ONE), mod.site_layout("n2", THREE)
    # Every node is its own SDN exit: no lab exit node, no other site's node.
    assert one["sdn_exits"] == ["n1"] and three["sdn_exits"] == ["n1", "n2", "n3"]
    assert one["exit_nodes"] == [] and one["peers"] == []
    assert three["peers"] == ["10.9.0.1", "10.9.0.3"]
    # A single node takes no VXLAN or BGP from anywhere.
    rules = mod.underlay_rules(one["interface"], one["address"], one["peers"])
    assert all("accept" not in r for r in rules)
    assert (
        one["uplink"] is None
        and mod.site_layout("n1", {**ONE, "uplink_interface": "enp1s0"})["uplink"] == "enp1s0"
    )
    with pytest.raises(SystemExit):
        mod.site_layout("n1", {**ONE, "uplink_interface": "a b"})


def test_a_lab_site_has_no_private_input_or_sdn_change():
    layout = mod.site_layout("n1", LAB)
    assert layout["sdn_exits"] == ["n1"] and layout["private"] is False and layout["uplink"] is None
    assert "8080" not in mod.tenant_host_nft([])


def test_private_resolver_golden():
    assert mod.private_resolver_conf() == (GOLDEN / "private-resolver.conf").read_text()
    assert f"--conf-file={mod.RESOLVER_CONF}" in mod.RESOLVER_UNIT
    # The tenant vnets only: never the uplink, tailscale0 or the guests' taps.
    listens = [line for line in mod.private_resolver_conf().splitlines() if line.startswith("interface=")]
    assert listens == [f"interface=t{d}*" for d in range(10)]


def test_the_exit_node_takes_the_private_site_tunnel():
    # The sites dial the exit node's public address on 31300 (PLAN 8.4).
    nft = mod.public_nft("vmbr0.10", "203.0.113.5")
    assert 'iifname "vmbr0.10" udp dport 31300 accept' in nft
    assert nft.index("udp dport 31300 accept") < nft.index('iifname "vmbr0.10" counter drop')
