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
        {"site": 2, "public_key": KEY_B, "prefix": "10.2.4.0/24", "owner_lab_prefix": "10.200.4.0/24"},
        {"site": 1, "public_key": KEY_A, "prefix": "10.1.3.0/24", "owner_lab_prefix": "10.200.3.0/24"},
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


@pytest.fixture
def lab_node(monkeypatch, tmp_path):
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

    def write(path, data, mode=0o644):
        files[str(path)] = data
        return True

    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(module, "write", write)
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(module, "VPN_KEYS", tmp_path / "wg")
    monkeypatch.setattr(module, "LAB_KEY", tmp_path / "wg" / "site.key")
    monkeypatch.setattr(module, "LAB_PUB", tmp_path / "wg" / "site.pub")
    monkeypatch.setattr(module, "NET", net)
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    (tmp_path / "site.json").write_text('{"private": true}')
    return module, calls, files, routes, tmp_path


LAB_STATE = {
    "lab_peer": {
        "public_key": KEY_B,
        "endpoint": "140.113.1.2:31300",
        "allowed_ips": ["10.200.3.0/24", "10.200.0.4/32"],
    }
}


def test_the_site_key_is_made_once_and_is_private(lab_node):
    module, calls, files, _, tmp = lab_node
    assert module.lab({}) == {"public_key": "PUBLIC"}
    key = tmp / "wg" / "site.key"
    assert key.read_text() == "PRIVATE\n"
    assert key.stat().st_mode & 0o777 == 0o600
    assert files[str(tmp / "wg" / "site.pub")] == "PUBLIC\n"
    module.lab({})
    assert [c for c in calls if c[:2] == ("wg", "genkey")] == [("wg", "genkey")]


def test_without_a_peer_there_is_a_key_and_no_interface(lab_node):
    module, calls, _, _, _ = lab_node
    module.lab({})
    assert not any(c[:2] == ("ip", "link") for c in calls)


def test_the_interface_comes_up_and_its_routes_follow(lab_node):
    module, calls, files, routes, tmp = lab_node
    routes.append({"dst": "10.9.9.0/24"})  # a lab address the site no longer has
    assert module.lab(LAB_STATE) == {"public_key": "PUBLIC"}
    text = [" ".join(map(str, c)) for c in calls]
    assert "ip link add wg-lab type wireguard" in text
    assert any(t.startswith("ip link set wg-lab master vrf_tenants") for t in text)
    assert "ip route replace 10.200.0.4/32 dev wg-lab vrf vrf_tenants" in text
    assert "ip route replace 10.200.3.0/24 dev wg-lab vrf vrf_tenants" in text
    assert "ip route del 10.9.9.0/24 dev wg-lab vrf vrf_tenants" in text
    conf = files[str(tmp / "wg" / "wg-lab.conf")]
    assert f"PublicKey = {KEY_B}" in conf
    assert "Endpoint = 140.113.1.2:31300" in conf
    assert "AllowedIPs = 10.200.0.4/32, 10.200.3.0/24" in conf
    assert "PersistentKeepalive = 25" in conf


def test_a_peer_that_goes_takes_the_interface_with_it(lab_node):
    module, calls, _, _, _ = lab_node
    module.lab(LAB_STATE)
    module.lab({})
    assert ("ip", "link", "del", "wg-lab") in calls


def test_a_bad_peer_is_reported_not_raised(lab_node):
    module, _, _, _, _ = lab_node
    bad = {"lab_peer": {**LAB_STATE["lab_peer"], "endpoint": "nope"}}
    assert "error" in module.lab(bad)


def test_a_lab_node_does_nothing(lab_node):
    module, calls, _, _, tmp = lab_node
    (tmp / "site.json").write_text('{"public": {}}')
    assert module.lab(LAB_STATE) == {}
    assert calls == []
    assert not (tmp / "wg").exists()
