"""Site files drive the underlay filter, SDN peers and exit nodes (PLAN 6.3, 15.15)."""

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


def test_underlay_accepts_only_peers_on_the_underlay_to_this_node():
    rules = load("install-network.py").underlay_rules(
        "vmbr0", "192.168.19.102", ["192.168.19.101", "192.168.19.103"]
    )
    assert rules[:2] == [
        'iifname "vmbr0" ip saddr { 192.168.19.101, 192.168.19.103 } ip daddr 192.168.19.102 udp dport 4789 accept',
        'iifname "vmbr0" ip saddr { 192.168.19.101, 192.168.19.103 } ip daddr 192.168.19.102 tcp dport 179 accept',
    ]
    assert rules[2:] == ["udp dport 4789 counter drop", "tcp dport 179 counter drop"]


def single_node_table():
    module = load("install-network.py")
    return module.tenant_host_nft(module.underlay_rules("vmbr0", "", []))


def test_single_node_table_drops_vxlan_and_bgp_everywhere():
    nft = single_node_table()
    assert "accept\n  udp dport 4789" not in nft
    assert "udp dport 4789 counter drop" in nft and "tcp dport 179 counter drop" in nft
    assert "4789 accept" not in nft and "179 accept" not in nft


def test_b09_layout_peers_every_other_node_and_protects_the_public_address():
    layout = load("install-network.py").site_layout("carrel02", SITE)
    assert layout["address"] == "192.168.19.102"
    assert layout["peers"] == ["192.168.19.101", "192.168.19.103", "192.168.19.104"]
    assert layout["all"] == ["192.168.19.101", "192.168.19.102", "192.168.19.103", "192.168.19.104"]
    assert layout["exit_nodes"] == ["carrel01"]
    assert "140.113.60.184/32" in layout["protected"] and "192.168.19.104/32" in layout["protected"]
    assert "140.113.60.189/32" in layout["protected"]
    assert layout["entries"] == [
        {"address": "140.113.60.184/32", "port": 443},
        {"address": "140.113.194.229/32", "port": 443},
    ]


@pytest.mark.parametrize(
    "address", ["140.113.194.0/24", "140.113.1.1/32", "10.0.0.1/32", "192.168.19.101/32"]
)
def test_a_site_public_entry_must_be_a_protected_host(address):
    site = {**SITE, "public_entries": [{"address": address, "port": 443}]}
    with pytest.raises(SystemExit):
        load("install-network.py").site_layout("carrel02", site)


@pytest.mark.parametrize(
    "address",
    [
        "10.200.0.5/24",
        "10.1.2.3/24",
        "172.20.0.5/24",
        "192.168.1.5/24",
        "100.64.0.9/24",
        "127.0.0.1/8",
        "169.254.1.1/16",
    ],
)
def test_a_site_public_address_in_a_private_range_is_refused(address):
    site = {**SITE, "public": {**SITE["public"], "address": address}}
    with pytest.raises(SystemExit):
        load("install-network.py").site_layout("carrel01", site)


@pytest.mark.parametrize("address", ["198.18.61.10/24", "140.113.194.229/24"])
def test_a_site_public_address_may_be_global_or_staging(address):
    site = {**SITE, "public": {**SITE["public"], "address": address}}
    assert (
        load("install-network.py").site_layout("carrel01", site)["entries"][0]["address"]
        == address.split("/")[0] + "/32"
    )


def test_a_node_outside_the_site_file_is_refused():
    with pytest.raises(SystemExit):
        load("install-network.py").site_layout("carrel09", SITE)


def test_bootstrap_infra_firewall_uses_the_same_underlay_rule():
    module = load("bootstrap-platform.py")
    expected = load("install-network.py").underlay_rules(
        "vmbr0", "192.168.19.101", ["192.168.19.102", "192.168.19.103", "192.168.19.104"]
    )
    assert module.underlay(SITE, "carrel01") == expected


@pytest.mark.parametrize("node,serves", [("carrel01", True), ("carrel02", False)])
def test_private_dhcp_runs_on_the_first_exit_node_only(monkeypatch, tmp_path, node, serves):
    module = load("node-agent.py")
    monkeypatch.setattr(module, "NODE", node)
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    (tmp_path / "site.json").write_text(json.dumps(SITE))
    assert module.first_exit_node() is serves


def test_infra_sources_are_trusted_only_from_the_infra_bridge():
    nft = single_node_table()
    assert 'iifname "vmbr98" ip saddr { 10.200.0.2, 10.200.0.3 } accept' in nft
    assert "\n  ip saddr { 10.200.0.2, 10.200.0.3 } accept" not in nft


@pytest.mark.parametrize("first", [True, False])
def test_only_the_first_exit_node_writes_the_cluster_wide_guest_firewall(monkeypatch, tmp_path, first):
    written = reconcile_writes(monkeypatch, tmp_path, first)
    assert ("/etc/pve/firewall/10300.fw" in written) is first


def test_vxlan_ports_share_the_guest_conntrack_zone(monkeypatch, tmp_path):
    written = reconcile_writes(monkeypatch, tmp_path, True)
    conntrack = written["/etc/carrel/conntrack.nft"]
    assert 'iifname { "tap10300i0", "vxlan_t003", "vrfvx_tenants" } ct zone set 1' in conntrack
    assert 'iifname { "xvrfp_tenants", "vrf_tenants", "vrfbr_tenants" } ct zone set 1' in conntrack


def reconcile_writes(monkeypatch, tmp_path, first):
    module = load("node-agent.py")
    written = {}
    monkeypatch.setattr(
        module, "write", lambda path, data, mode=0o640: written.__setitem__(str(path), data) or True
    )
    monkeypatch.setattr(module, "run", lambda *args, **kwargs: "clsact")
    monkeypatch.setattr(module, "api", lambda *args, **kwargs: None)
    monkeypatch.setattr(module, "pool_adopt", list)
    monkeypatch.setattr(
        module, "topology_read", lambda: ([{"vnet": "t003", "zone": "tenants"}], {"t003": [{}]})
    )
    monkeypatch.setattr(module, "private_dhcp", lambda state, serve=True: None)
    monkeypatch.setattr(module, "first_exit_node", lambda: first)
    monkeypatch.setattr(module, "public_ingress", lambda: None)
    monkeypatch.setattr(module, "CONFIG", tmp_path / "node.json")
    monkeypatch.setattr(module, "STATE", tmp_path)
    (tmp_path / "node.json").write_text('{"protected_addresses": []}')
    real = Path

    def local(path):
        text = str(path)
        if text.startswith("/sys/class/net/t003"):
            return tmp_path
        return real(path) if text.startswith(str(tmp_path)) else tmp_path / "absent" / text.lstrip("/")

    monkeypatch.setattr(module, "Path", local)
    machine = {
        "tenant_n": 3,
        "vmid": 10300,
        "host": 10,
        "name": "web",
        "kind": "vm",
        "ip": "10.200.3.10",
        "mac": "02:ca:03:00:00:01",
        "nics": [],
    }
    state = {
        "tenants": [{"n": 3, "slug": "zyx1121"}],
        "networks": [],
        "machines": [machine],
        "domains": [],
        "ports": [],
        "peers": [],
    }
    module.reconcile(state)
    return written


def test_the_jump_host_reaches_dns_and_tenant_tcp_only(monkeypatch):
    module = load("bootstrap-platform.py")
    written = {}
    monkeypatch.setattr(
        module, "write", lambda path, data, mode=0o644: written.__setitem__(path, data) or True
    )
    monkeypatch.setattr(module, "run", lambda *a, **k: None)
    config = {"nodes": [{"name": "carrel01", "address": "192.168.19.101"}], "underlay_interface": "vmbr0"}
    module.infra_firewall(config, "carrel01")
    rules = [line.strip() for line in written["/etc/carrel/infra.nft"].splitlines()]
    dns = rules.index(
        'iifname "vmbr98" ip saddr 10.200.0.4 ip daddr 10.200.0.2 meta l4proto { tcp, udp } th dport 53 accept'
    )
    infra = rules.index(
        'iifname "vmbr98" ip saddr 10.200.0.4 ip daddr { 10.200.0.0/24, 10.200.255.0/24 } drop'
    )
    # Talos ports too, not SSH only (issue #125); never the infra or fetch network.
    assert dns < infra < rules.index('iifname "vmbr98" ip daddr 10.200.0.0/16 accept')
    assert not [r for r in rules if "10.200.0.4" in r and "dport != 22" in r]
    assert rules.index(
        'iifname "vmbr98" ip saddr 10.200.0.4 ip daddr 10.200.0.0/16 meta l4proto != tcp drop'
    ) < rules.index('iifname "vmbr98" ip daddr 10.200.0.0/16 accept')
    assert 'iifname "xvrfp_tenants" ip saddr 10.200.0.4 counter drop' in rules
    assert dns < rules.index(
        'iifname "vmbr98" ip saddr 10.200.0.4 ip daddr 10.200.0.0/16 meta l4proto != tcp drop'
    )


@pytest.mark.parametrize("port", [True, 443.9, "443", 0, 65536])
def test_a_site_public_entry_port_must_be_an_integer_port(port):
    site = {**SITE, "public_entries": [{"address": "140.113.194.229/32", "port": port}]}
    with pytest.raises(SystemExit):
        load("install-network.py").site_layout("carrel02", site)


def test_local_storage_takes_iso_and_import_only_for_a_site_with_fetch():
    local_content = load("install-network.py").local_content
    base = {"images", "rootdir", "vztmpl"}
    assert local_content({}, base) == base | {"snippets"}
    assert local_content({"fetch": True}, base) == base | {"snippets", "iso", "import"}
    # A kind the site keeps on its own storage stays off "local".
    nfs = {"fetch": True, "content_storage": {"import": "nfs"}}
    assert local_content(nfs, base) == base | {"snippets", "iso"}


def test_a_site_with_several_nodes_keeps_imports_on_shared_storage():
    fetch_storages = load("install-network.py").fetch_storages
    two = [{"name": "a", "address": "10.0.0.1"}, {"name": "b", "address": "10.0.0.2"}]
    # One node: local is fine, nothing to check.
    assert fetch_storages({"fetch": True, "nodes": two[:1]}) == []
    # No fetcher: no files to place.
    assert fetch_storages({"nodes": two}) == []
    with pytest.raises(SystemExit, match="shared"):
        fetch_storages({"fetch": True, "nodes": two})
    with pytest.raises(SystemExit, match="shared"):
        fetch_storages({"fetch": True, "nodes": two, "content_storage": {"iso": "nfs"}})
    shared = {"fetch": True, "nodes": two, "content_storage": {"iso": "nfs", "import": "nfs"}}
    assert fetch_storages(shared) == ["nfs"]
    assert fetch_storages(SITE) == ["rs822rp1"]


def _site_with_mac(mac):
    site = json.loads(json.dumps(SITE))
    site["nodes"][0]["mac"] = mac
    return site


def test_a_node_mac_reaches_the_layout_as_a_peer_map():
    layout = load("install-network.py").site_layout("carrel02", _site_with_mac("aa:bb:cc:dd:ee:ff"))
    assert layout["peer_macs"] == {"192.168.19.101": "aa:bb:cc:dd:ee:ff"}
    own = load("install-network.py").site_layout("carrel01", _site_with_mac("aa:bb:cc:dd:ee:ff"))
    assert own["peer_macs"] == {}


@pytest.mark.parametrize("mac", ["AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee", "aa-bb-cc-dd-ee-ff", "", 5])
def test_an_invalid_node_mac_is_refused(mac):
    with pytest.raises(SystemExit, match="invalid mac"):
        load("install-network.py").site_layout("carrel02", _site_with_mac(mac))
    with pytest.raises(SystemExit, match="invalid mac"):
        load("bootstrap-platform.py").underlay(_site_with_mac(mac), "carrel02")


def test_a_site_without_macs_is_unchanged():
    layout = load("install-network.py").site_layout("carrel02", SITE)
    assert layout["peer_macs"] == {}
    assert layout["peers"] == ["192.168.19.101", "192.168.19.103", "192.168.19.104"]


def _all_macs_site():
    site = json.loads(json.dumps(SITE))
    for i, n in enumerate(site["nodes"]):
        n["mac"] = f"aa:bb:cc:dd:ee:0{i}"
    return site


def test_every_peer_mac_gives_one_accept_rule_per_peer_and_drops_stay_last():
    rules = load("install-network.py").underlay_rules(
        "vmbr0",
        "192.168.19.102",
        ["192.168.19.101", "192.168.19.103"],
        {"192.168.19.101": "aa:bb:cc:dd:ee:01", "192.168.19.103": "aa:bb:cc:dd:ee:03"},
    )
    assert rules[:4] == [
        'iifname "vmbr0" ether saddr aa:bb:cc:dd:ee:01 ip saddr 192.168.19.101 ip daddr 192.168.19.102 udp dport 4789 accept',
        'iifname "vmbr0" ether saddr aa:bb:cc:dd:ee:03 ip saddr 192.168.19.103 ip daddr 192.168.19.102 udp dport 4789 accept',
        'iifname "vmbr0" ether saddr aa:bb:cc:dd:ee:01 ip saddr 192.168.19.101 ip daddr 192.168.19.102 tcp dport 179 accept',
        'iifname "vmbr0" ether saddr aa:bb:cc:dd:ee:03 ip saddr 192.168.19.103 ip daddr 192.168.19.102 tcp dport 179 accept',
    ]
    assert rules[4:] == ["udp dport 4789 counter drop", "tcp dport 179 counter drop"]
    assert not any("saddr {" in r for r in rules)


def test_a_missing_peer_mac_keeps_todays_rule_and_warns(capsys):
    n = load("install-network.py")
    peers = ["192.168.19.101", "192.168.19.103"]
    rules = n.underlay_rules("vmbr0", "192.168.19.102", peers, {"192.168.19.101": "aa:bb:cc:dd:ee:01"})
    assert rules == n.underlay_rules("vmbr0", "192.168.19.102", peers)
    assert "warning" in capsys.readouterr().err


def test_no_macs_is_silent_and_identical_to_today(capsys):
    n = load("install-network.py")
    layout = n.site_layout("carrel02", SITE)
    assert n.underlay_rules(
        "vmbr0", layout["address"], layout["peers"], layout["peer_macs"]
    ) == n.underlay_rules("vmbr0", layout["address"], layout["peers"])
    assert capsys.readouterr().err == ""


def test_bootstrap_underlay_matches_install_network_with_macs():
    site = _all_macs_site()
    layout = load("install-network.py").site_layout("carrel02", site)
    expected = load("install-network.py").underlay_rules(
        site["underlay_interface"], layout["address"], layout["peers"], layout["peer_macs"]
    )
    assert any("ether saddr" in r for r in expected)
    assert load("bootstrap-platform.py").underlay(site, "carrel02") == expected


def test_the_jump_host_reaches_the_control_plane_login_check_on_one_port():
    module = load("bootstrap-platform.py")
    rules = module.JUMP_FIREWALL.splitlines()
    accept = "OUT ACCEPT -dest 10.200.0.3 -p tcp -dport 8080"
    assert rules.index(accept) < rules.index("OUT DROP -dest 10.200.0.0/24")
