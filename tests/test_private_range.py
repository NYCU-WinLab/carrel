import json

import pytest
from test_ipv6_off_golden import CONFIG, load, machine

STATE = {"peers": [], "ports": [], "domains": [], "vips": []}


@pytest.fixture
def agent(monkeypatch, tmp_path):
    module = load("node-agent.py")
    site = tmp_path / "site.json"
    site.write_text(json.dumps({"private": True}))
    monkeypatch.setattr(module, "SITE", site)
    monkeypatch.setattr(module, "SITE_PREFIX", tmp_path / "site-prefix")
    (tmp_path / "site-prefix").write_text("10.7.0.0/16\n")
    return module


def private(**kw):
    return machine(ip="10.7.17.11", **kw)


def test_a_private_node_places_machines_in_its_own_range(agent):
    assert agent.tenant_base() == "10.7"
    agent.machine(private())
    with pytest.raises(ValueError, match="address does not match tenant"):
        agent.machine(machine())
    assert agent.nameserver(17) == "10.7.17.1"


def test_a_private_guest_reaches_its_gateway_for_dns_and_reports(agent):
    rules = agent.guest_firewall(private(), STATE, CONFIG).splitlines()
    drop = rules.index("OUT DROP -dest 10.7.17.1")
    for r in ("OUT ACCEPT -dest 10.7.17.1 -p udp -dport 53", "OUT ACCEPT -dest 10.7.17.1 -p tcp -dport 8080"):
        assert rules.index(r) < drop
    assert "OUT ACCEPT -dest 10.7.17.0/24" in rules
    assert "IN ACCEPT -source 10.7.17.0/24" in rules and "IN ACCEPT -source 10.200.17.0/24" in rules
    assert rules.index("OUT ACCEPT -dest 10.200.17.0/24") < rules.index("OUT DROP -dest 10.0.0.0/8")
    assert "IN ACCEPT -source 10.7.17.1 -p tcp -dport 22" in rules
    assert not any("10.200.0.2" in r for r in rules)
    restricted = agent.guest_firewall(private(network_access="restricted"), STATE, CONFIG)
    assert (
        "IN ACCEPT -source 10.200.17.0/24" not in restricted
        and "IN ACCEPT -source 10.7.17.0/24" not in restricted
    )


def test_a_private_guest_gets_its_gateway_and_resolver(agent, monkeypatch):
    files = {}
    monkeypatch.setattr(agent, "write", lambda path, data, mode=0o644: files.update({path: data}) or True)
    agent.network_file(private())
    text = "".join(files.values()).replace(" ", "")
    assert '"via":"10.7.17.1"' in text and '"addresses":["10.7.17.1"]' in text
    assert "10.200" not in text


def test_a_private_node_without_its_prefix_refuses(agent):
    agent.SITE_PREFIX.unlink()
    with pytest.raises(ValueError, match="no prefix yet"):
        agent.tenant_base()


@pytest.mark.parametrize(
    "prefix", ["10.10.0.0/16", "10.200.0.0/16", "10.0.0.0/16", "10.7.0.0/24", "192.168.0.0/16", "x"]
)
def test_a_bad_site_prefix_is_refused(agent, prefix):
    with pytest.raises(ValueError):
        agent.checked_site_prefix(prefix)


def test_a_lab_node_keeps_the_lab_range(agent, tmp_path):
    (tmp_path / "site.json").write_text(json.dumps({"exit_nodes": ["pve1"]}))
    assert agent.tenant_base() == "10.200" and agent.nameserver(17) == "10.200.0.2"
    agent.machine(machine())


def test_private_guest_firewall_golden(agent):
    from test_ipv6_off_golden import GOLDEN

    state = {
        "peers": [{"source": "10.7.17.12/32", "target": "10.7.17.11", "port": 5432, "proto": "tcp"}],
        "ports": [],
        "domains": [],
        "vips": [],
    }
    config = {"protected_addresses": ["192.168.1.2/32"], "public_entries": []}
    assert (
        agent.guest_firewall(private(), state, config) == (GOLDEN / "guest-firewall-private.fw").read_text()
    )


def test_a_lab_machine_reaches_its_owners_private_sites(monkeypatch, tmp_path):
    # Lab to site was dropped by the 10/8 rule (staging run, #568).
    state = {
        "peers": [],
        "ports": [],
        "domains": [],
        "vips": [],
        "site_peers": [
            {
                "site": 1,
                "prefix": "10.1.17.0/24",
                "owner_lab_prefix": "10.200.17.0/24",
                "network_access": "tenant",
            },
            {
                "site": 2,
                "prefix": "10.2.18.0/24",
                "owner_lab_prefix": "10.200.18.0/24",
                "network_access": "tenant",
            },
            {
                "site": 3,
                "prefix": "10.3.17.0/24",
                "owner_lab_prefix": "10.200.17.0/24",
                "network_access": "restricted",
            },
            {
                "site": 4,
                "prefix": "10.200.5.0/24",
                "owner_lab_prefix": "10.200.17.0/24",
                "network_access": "tenant",
            },
            {
                "site": 5,
                "prefix": "10.4.0.0/16",
                "owner_lab_prefix": "10.200.17.0/24",
                "network_access": "tenant",
            },
            {"site": 6, "prefix": "nope", "owner_lab_prefix": "10.200.17.0/24", "network_access": "tenant"},
            # No network_access: never read as tenant (#1146).
            {"site": 7, "prefix": "10.7.17.0/24", "owner_lab_prefix": "10.200.17.0/24"},
        ],
    }
    from test_ipv6_off_golden import machine

    agent = load("node-agent.py")
    monkeypatch.setattr(agent, "SITE", tmp_path / "absent.json")
    rules = agent.guest_firewall(
        machine(ip="10.200.17.11"), state, {"protected_addresses": [], "public_entries": []}
    ).splitlines()
    assert "OUT ACCEPT -dest 10.1.17.0/24" in rules and "IN ACCEPT -source 10.1.17.0/24" in rules
    assert rules.index("OUT ACCEPT -dest 10.1.17.0/24") < rules.index("OUT DROP -dest 10.0.0.0/8")
    for other in ("10.2.18.0/24", "10.3.17.0/24", "10.200.5.0/24", "10.4.0.0/16", "nope"):
        assert f"OUT ACCEPT -dest {other}" not in rules and f"IN ACCEPT -source {other}" not in rules


def test_a_private_machine_takes_its_lab_port_from_the_entry_address_only(agent):
    # #1102: the exit node SNATs public flows to 10.200.0.5.
    from test_ipv6_off_golden import machine

    state = {
        "peers": [],
        "domains": [],
        "vips": [],
        "ports": [
            {
                "tenant_n": 17,
                "vmid": 11710,
                "ip": "10.7.17.11",
                "port": 22,
                "proto": "tcp",
                "public_port": 20170,
            }
        ],
    }
    rules = agent.guest_firewall(
        machine(ip="10.7.17.11"), state, {"protected_addresses": [], "public_entries": []}
    ).splitlines()
    assert "IN ACCEPT -source 10.200.0.5 -p tcp -dport 22" in rules
    assert "IN ACCEPT -p tcp -dport 22" not in rules
