import importlib.util
import json
from pathlib import Path

import pytest

HUB = "H" * 42 + "A="
PEER = {"public_key": HUB, "endpoint": "140.113.1.2:31300", "allowed_ips": ["10.200.3.0/24", "10.200.0.4/32"]}


def load():
    path = Path(__file__).parent.parent / "scripts" / "node-agent.py"
    spec = importlib.util.spec_from_file_location("node_agent_link", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def link(monkeypatch, tmp_path):
    module = load()
    calls, files, routes = [], {}, []
    net = tmp_path / "net"
    net.mkdir()
    (tmp_path / "site.json").write_text(json.dumps({"private": True}))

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
        Path(path).write_text(data)
        return True

    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(module, "write", write)
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(module, "VPN_KEYS", tmp_path / "wg")
    monkeypatch.setattr(module, "SITE_OWN_KEY", tmp_path / "wg" / "site.key")
    monkeypatch.setattr(module, "SITE_OWN_PUB", tmp_path / "wg" / "site.pub")
    monkeypatch.setattr(module, "NET", net)
    return module, calls, files, routes, net, tmp_path


def test_the_site_brings_up_its_tunnel_to_the_lab(link):
    module, calls, files, routes, _, tmp = link
    routes.append({"dst": "10.200.9.0/24"})  # an address the site lost
    assert module.site_link({"lab_peer": PEER}) == {"linked": True}
    order = [" ".join(map(str, c)) for c in calls]
    assert order.index("ip link add wg-lab type wireguard") < order.index("ip link set wg-lab up")
    assert "ip route replace 10.200.3.0/24 dev wg-lab vrf vrf_tenants" in order
    assert "ip route replace 10.200.0.4/32 dev wg-lab vrf vrf_tenants" in order
    assert "ip route del 10.200.9.0/24 dev wg-lab vrf vrf_tenants" in order
    conf = files[str(tmp / "wg" / "wg-lab.conf")]
    assert "ListenPort = 31300\n" in conf
    assert "Endpoint = 140.113.1.2:31300" in conf and "AllowedIPs = 10.200.0.4/32, 10.200.3.0/24" in conf
    assert (tmp / "wg" / "site.key").stat().st_mode & 0o777 == 0o600
    assert (tmp / "wg" / "site.pub").read_text() == "PUBLIC\n"


def test_the_jump_host_route_survives_cleanup(link):
    # iproute2 prints a host route without /32: it must not be deleted as stale.
    module, calls, _, routes, _, _ = link
    routes.extend([{"dst": "10.200.0.4"}, {"dst": "10.200.3.0/24"}])
    assert module.site_link({"lab_peer": PEER}) == {"linked": True}
    order = [" ".join(map(str, c)) for c in calls]
    assert not [c for c in order if c.startswith("ip route del")]


def test_before_the_lab_answers_the_key_exists_and_no_link(link):
    module, calls, _, _, net, tmp = link
    module.site_link({"lab_peer": PEER})
    calls.clear()
    assert module.site_link({}) == {}
    assert (tmp / "wg" / "site.pub").exists() and not (net / "wg-lab").exists()
    assert ("ip", "link", "del", "wg-lab") in calls
    # The key is made once.
    assert ("wg", "genkey") not in calls


@pytest.mark.parametrize(
    "bad",
    [
        {"endpoint": "10.0.0.1:31300"},
        {"endpoint": "127.0.0.1:31300"},
        {"endpoint": "169.254.1.1:31300"},
        {"endpoint": "0.0.0.0:31300"},
        {"endpoint": "140.113.1.2:0"},
        {"public_key": "nope"},
        {"allowed_ips": ["10.200.0.0/24"]},
        {"allowed_ips": ["10.0.0.0/8"]},
        {"allowed_ips": ["10.200.0.0/16"]},
        {"allowed_ips": ["10.1.3.0/24"]},
    ],
)
def test_a_bad_lab_peer_is_reported(link, bad):
    module, *_ = link
    assert "error" in module.site_link({"lab_peer": {**PEER, **bad}})


def test_a_lab_node_does_nothing(link):
    module, calls, files, *_, tmp = link
    (tmp / "site.json").write_text(json.dumps({"exit_nodes": ["pve1"]}))
    assert module.site_link({"lab_peer": PEER}) == {}
    assert calls == [] and files == {}


def test_a_staging_endpoint_is_accepted(link):
    # Staging's public address is in 198.18.0.0/15, which is not global.
    module, *_ = link
    assert module.site_link({"lab_peer": {**PEER, "endpoint": "198.18.61.1:31300"}}) == {"linked": True}


def test_the_entry_address_is_a_lab_address_the_site_takes(link):
    # #1102: sent only while the site has an approved lab port.
    module = link[0]
    peer = module.lab_peer({"lab_peer": {**PEER, "allowed_ips": [*PEER["allowed_ips"], "10.200.0.5/32"]}})
    assert "10.200.0.5/32" in peer["allowed"]
    with pytest.raises(ValueError):
        module.lab_peer({"lab_peer": {**PEER, "allowed_ips": [*PEER["allowed_ips"], "10.200.0.6/32"]}})


def test_the_gateway_address_is_a_lab_address_the_site_takes(link):
    module = link[0]
    peer = module.lab_peer({"lab_peer": {**PEER, "allowed_ips": [*PEER["allowed_ips"], "10.200.0.2/32"]}})
    assert "10.200.0.2/32" in peer["allowed"]
