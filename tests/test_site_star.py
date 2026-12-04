import importlib.util
import json
from pathlib import Path

import pytest

KEY_A = "A" * 43 + "="
KEY_B = "B" * 42 + "A="


def load():
    path = Path(__file__).parent.parent / "scripts" / "node-agent.py"
    spec = importlib.util.spec_from_file_location("node_agent_star", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def star(monkeypatch, tmp_path):
    module = load()
    calls, files, routes = [], {}, []
    net = tmp_path / "net"
    net.mkdir()

    def run(*args, **kwargs):
        calls.append(args)
        if args[:2] == ("ip", "-j"):
            return json.dumps(routes)
        if args[:3] == ("ip", "link", "add"):
            (net / args[3]).mkdir()
        if args[:3] == ("ip", "link", "del"):
            (net / args[3]).rmdir()
        return {"genkey": "PRIVATE", "pubkey": "PUBLIC"}.get(args[1], "")

    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(
        module, "write", lambda path, data, mode=0o644: files.update({str(path): data}) or True
    )
    monkeypatch.setattr(module, "public_ingress", lambda: True)
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(module, "VPN_KEYS", tmp_path / "wg")
    monkeypatch.setattr(module, "SITE_KEY", tmp_path / "wg" / "sites.key")
    monkeypatch.setattr(module, "NET", net)
    return module, calls, files, routes, net


STATE = {
    "site_peers": [
        {
            "site": 2,
            "public_key": KEY_B,
            "prefix": "10.2.4.0/24",
            "owner_lab_prefix": "10.200.4.0/24",
            "network_access": "tenant",
        },
        {
            "site": 1,
            "public_key": KEY_A,
            "prefix": "10.1.3.0/24",
            "owner_lab_prefix": "10.200.3.0/24",
            "network_access": "tenant",
        },
    ]
}


def test_the_star_loads_its_filter_before_the_interface(star):
    module, calls, files, routes, _ = star
    routes.append({"dst": "10.9.9.0/24"})  # a site that left
    assert module.sites(STATE) == {"public_key": "PUBLIC", "port": module.SITE_PORT}
    order = [" ".join(map(str, c)) for c in calls]
    nft = order.index("nft -f /etc/carrel/sites.nft")
    assert order[nft - 1] == "nft -c -f /etc/carrel/sites.nft"
    assert nft < order.index("ip link add wg-sites type wireguard")
    assert order.index("ip link set wg-sites up") < order.index(
        "ip route replace 10.1.3.0/24 dev wg-sites vrf vrf_tenants"
    )
    assert "ip route replace 10.2.4.0/24 dev wg-sites vrf vrf_tenants" in order
    assert "ip route del 10.9.9.0/24 dev wg-sites vrf vrf_tenants" in order
    # Each site's own /24 and its owner's lab only.
    rules = files["/etc/carrel/sites.nft"]
    assert "ip saddr 10.1.3.0/24 ip daddr 10.200.3.0/24 accept" in rules
    assert "ip saddr 10.2.4.0/24 ip daddr 10.200.4.0/24 accept" in rules
    conf = next(v for k, v in files.items() if k.endswith("wg-sites.conf"))
    assert "PrivateKey = PRIVATE" in conf and "AllowedIPs = 10.1.3.0/24" in conf
    assert (module.SITE_KEY.stat().st_mode & 0o777) == 0o600


def test_no_site_keeps_no_interface(star):
    module, calls, files, _, net = star
    module.sites(STATE)
    calls.clear()
    assert module.sites({}) == {}
    order = [" ".join(map(str, c)) for c in calls]
    assert order[:2] == ["nft -c -f /etc/carrel/sites.nft", "nft -f /etc/carrel/sites.nft"]
    assert "ip link del wg-sites" in order and not (net / "wg-sites").exists()
    assert 'iifname "wg-sites" counter drop' in files["/etc/carrel/sites.nft"]


def test_a_failure_is_reported_not_raised(star, monkeypatch):
    module, *_ = star

    def fail(*args, **kwargs):
        raise module.CommandFailure("nft: syntax error")

    monkeypatch.setattr(module, "run", fail)
    assert module.sites(STATE)["error"].startswith("CommandFailure")
    bad = {"site_peers": [{"site": 1, "public_key": "nope", "prefix": "10.1.3.0/24"}]}
    assert "error" in module.sites(bad)


def test_a_node_without_public_ingress_does_nothing(star, monkeypatch):
    module, calls, files, _, _ = star
    monkeypatch.setattr(module, "public_ingress", lambda: False)
    assert module.sites(STATE) == {}
    assert calls == [] and files == {}


def test_the_main_table_reaches_each_site_through_the_vrf(star):
    # The jump host sits in the main table: without these routes its SSH to a
    # private machine left by the default route (staging run, #568).
    module, calls, _, routes, net = star
    (net / "xvrf_tenants").mkdir()
    routes.append({"dst": "10.9.9.0/24"})  # a site that left
    module.sites(STATE)
    order = [" ".join(map(str, c)) for c in calls]
    for prefix in ("10.1.3.0/24", "10.2.4.0/24"):
        assert f"ip route replace {prefix} via 10.255.255.2 dev xvrf_tenants proto 97" in order
    assert "ip route del 10.9.9.0/24 proto 97" in order
    # The jump host's SSH replies and the node's own connections to a live
    # site take main, not the public table (#1211).
    for prefix in ("10.1.3.0/24", "10.2.4.0/24"):
        assert f"ip rule add to {prefix} lookup main priority 1598" in order
    assert "ip rule del to 10.9.9.0/24 lookup main priority 1598" in order
    # With no site left, they go too.
    calls.clear()
    routes[:] = [{"dst": "10.1.3.0/24"}]
    module.sites({})
    assert "ip route del 10.1.3.0/24 proto 97" in [" ".join(map(str, c)) for c in calls]


def test_a_node_without_the_cross_vrf_pair_adds_no_main_route(star):
    module, calls, *_ = star
    module.sites(STATE)
    assert not any("xvrf_tenants" in " ".join(map(str, c)) for c in calls)


ENTRY = {
    "id": "3-20030-tcp",
    "tenant_n": 3,
    "vmid": 10310,
    "ip": "10.1.3.10",
    "port": 22,
    "proto": "tcp",
    "public_port": 20030,
    "site_entry": True,
}


def test_an_approved_lab_port_enters_the_site_from_the_entry_address(star):
    # PLAN 8.4, #1102: the exit node DNATs and gives the flow 10.200.0.5 as
    # its source, which is all carrel_site admits into the site.
    module, _, files, _, _ = star
    nft = module.ports_nft({**STATE, "ports": [ENTRY]}, "140.113.60.184")
    assert "ip daddr 140.113.60.184 tcp dport 20030 dnat to 10.1.3.10:22" in nft
    assert "ct status dnat ip daddr { 10.1.3.0/24 } snat to 10.200.0.5" in nft
    module.sites({**STATE, "ports": [ENTRY]})
    rules = files["/etc/carrel/sites.nft"]
    assert 'oifname "wg-sites" ip saddr 10.200.0.5 ip daddr 10.1.3.10 tcp dport 22 accept' in rules
    assert (
        'iifname "wg-sites" ip saddr 10.1.3.10 tcp sport 22 ip daddr 10.200.0.5 ct direction reply accept'
        in rules
    )
    # The other site gets nothing new.
    assert "10.2.4" not in "".join(r for r in rules.splitlines() if "10.200.0.5" in r)


def test_no_entry_keeps_no_entry_snat(star):
    module, *_ = star
    assert "10.200.0.5" not in module.ports_nft({**STATE, "ports": []}, "140.113.60.184")


@pytest.mark.parametrize(
    "change",
    [
        {"ip": "10.1.4.10"},  # another tenant's /24 of the site
        {"ip": "10.5.3.10"},  # a site with no peer
        {"ip": "10.1.3.1"},  # the site's gateway
        {"ip": "10.200.3.10", "site_entry": True},  # a lab address marked as an entry
        {"tenant_n": 4},  # a grant of another tenant
    ],
)
def test_a_bad_site_entry_is_refused(star, change):
    module, *_ = star
    with pytest.raises(ValueError):
        module.ports_nft({**STATE, "ports": [{**ENTRY, **change}]}, "140.113.60.184")


NAME = {"id": "d1", "tenant_n": 3, "vmid": 10310, "ip": "10.1.3.10", "target_port": 8080, "site_entry": True}


def test_an_approved_lab_name_enters_the_site_from_the_gateway(star):
    # #1102: the gateway proxies to the machine from its own address.
    module, _, files, _, _ = star
    module.sites({**STATE, "domains": [NAME]})
    rules = files["/etc/carrel/sites.nft"]
    assert 'oifname "wg-sites" ip saddr 10.200.0.2 ip daddr 10.1.3.10 tcp dport 8080 accept' in rules
    assert (
        'iifname "wg-sites" ip saddr 10.1.3.10 tcp sport 8080 ip daddr 10.200.0.2 ct direction reply accept'
        in rules
    )
    # Not from the port entry address, and no SNAT for a name.
    assert "10.200.0.5" not in rules
    assert "10.200.0.5" not in module.ports_nft({**STATE, "ports": [], "domains": [NAME]}, "140.113.60.184")


@pytest.mark.parametrize(
    "change", [{"ip": "10.1.4.10"}, {"ip": "10.5.3.10"}, {"tenant_n": 4}, {"ip": "10.1.3.1"}]
)
def test_a_bad_lab_name_entry_is_refused(star, change):
    module, _, files, _, _ = star
    assert "error" in module.sites({**STATE, "domains": [{**NAME, **change}]})
    # Refused: nothing is allowed through, and the bad entry is not in the rules.
    assert "ip saddr" not in files["/etc/carrel/sites.nft"]


def test_a_refused_star_loads_a_deny_all_table_and_reports_the_error(star):
    module, calls, files, _, _ = star
    module.sites(STATE)
    calls.clear()
    bad = {"site_peers": [{"site": 1, "public_key": "nope", "prefix": "10.1.3.0/24"}]}
    assert module.sites(bad)["error"].startswith("ValueError")
    order = [" ".join(map(str, c)) for c in calls]
    assert order == ["nft -f /etc/carrel/sites.nft"]
    rules = files["/etc/carrel/sites.nft"]
    assert 'iifname "wg-sites" counter drop' in rules and "ip saddr" not in rules
