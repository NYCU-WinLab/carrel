"""A whole reconcile and boot replay on a private site's node (PLAN 8.4).

Every other private-node test drives one function; this one runs the full
pass with only the Proxmox API and commands stubbed, so a lab-only read
(exit_nodes, public) on the private path shows up here first."""

import json
from pathlib import Path

from test_pve_operations import pve_api, script

KEY = "K" * 42 + "A="


def private_node(tmp_path, monkeypatch):
    module = script("node-agent.py")
    monkeypatch.setattr(module, "pool_adopt", list)

    def local(path):
        path = Path(path)
        return path if path.is_relative_to(tmp_path) else tmp_path / str(path).lstrip("/")

    monkeypatch.setattr(module, "Path", local)
    for name in (
        "STATE",
        "CONFIG",
        "SITE",
        "SITE_PREFIX",
        "PENDING",
        "PRIVATE_HOSTS",
        "VPN_KEYS",
        "SITE_OWN_KEY",
        "SITE_OWN_PUB",
        "NET",
        "SITE_KEY",
    ):
        if hasattr(module, name):
            monkeypatch.setattr(module, name, local(getattr(module, name)))
    module.SITE.parent.mkdir(parents=True, exist_ok=True)
    module.SITE.write_text(
        json.dumps(
            {
                "private": True,
                "underlay_interface": "vmbr0",
                "nodes": [{"name": module.NODE, "address": "192.168.1.2"}],
            }
        )
    )
    module.CONFIG.parent.mkdir(parents=True, exist_ok=True)
    module.CONFIG.write_text('{"protected_addresses": []}')
    local("/sys/class/net/t001").mkdir(parents=True)
    responses = {
        "/cluster/sdn/vnets": [{"vnet": "t001", "zone": "tenants"}],
        "/cluster/sdn/vnets/t001/subnets": [],
    }
    calls, mutations = [], []

    def run(*args, **kwargs):
        calls.append(args)
        if args[:2] == ("ip", "-j"):
            return "[]"
        return {"genkey": "PRIVATE", "pubkey": KEY}.get(str(args[1]) if len(args) > 1 else "", "clsact")

    monkeypatch.setattr(module, "run", run)
    monkeypatch.setattr(module, "pve_get", pve_api(responses, []))
    monkeypatch.setattr(module, "api", lambda *a, **kw: mutations.append((a, kw)))
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/" + name)
    serves = []
    monkeypatch.setattr(module, "private_dhcp", lambda state, serve=True: serves.append(serve))
    return module, calls, mutations, serves


STATE = {
    "tenants": [{"n": 1, "slug": "alice", "status": "active"}],
    "networks": [],
    "machines": [],
    "domains": [],
    "peers": [],
    "ports": [],
    "site_prefix": "10.7.0.0/16",
    "lab_peer": {
        "public_key": KEY,
        "endpoint": "140.113.60.184:31300",
        "allowed_ips": ["10.200.1.0/24", "10.200.0.4/32"],
    },
}


def test_a_private_node_runs_a_whole_reconcile(tmp_path, monkeypatch):
    module, calls, mutations, serves = private_node(tmp_path, monkeypatch)
    out = module.reconcile(STATE)
    assert out["changed"] == ["subnet-1"], out
    # The tenant subnet is in the site's own range.
    create = next(kw for a, kw in mutations if a == ("create", "/cluster/sdn/vnets/t001/subnets"))
    assert create["subnet"] == "10.7.1.0/24" and create["gateway"] == "10.7.1.1"
    # No lab exit-node work, and the site's own pieces ran.
    assert "vpn" not in out and "sites" not in out
    assert out.get("lab_link") == {"linked": True}, out
    assert "resolver" not in out
    text = [" ".join(map(str, c)) for c in calls]
    assert not any("carrel_site" in t or "wg-sites" in t for t in text)
    assert any("wg-lab" in t for t in text)
    # The site's first node serves its private networks' DHCP.
    assert serves == [True]
    # The node's own packets into the VRF share the guests' conntrack zone:
    # the relay's SYN-ACK and the SSH probe's SYN are not new to the guest.
    tracking = (tmp_path / "etc/carrel/conntrack.nft").read_text()
    assert (
        'chain output { type filter hook output priority -300; policy accept;\n  oifname "vrf_tenants" ct zone set 1'
        in tracking
    )
    assert 'iifname { "wg-sites", "wg-lab" } ct zone set 1' in tracking


def test_a_private_node_replays_at_boot(tmp_path, monkeypatch):
    module, calls, _, serves = private_node(tmp_path, monkeypatch)
    module.reconcile(STATE)
    calls.clear()
    serves.clear()
    out = module.replay()
    assert out["replayed"] is True, out
    # The site's first node serves its private networks' DHCP.
    assert serves == [True]


def test_a_site_paired_again_moves_its_subnet_to_the_new_prefix(tmp_path, monkeypatch):
    # A revoked site paired again gets a new 10.O; the old /24 stayed and the
    # guests had no gateway (staging run, #568).
    module, _, mutations, _ = private_node(tmp_path, monkeypatch)
    old = [{"subnet": "tenants-10.1.1.0-24", "cidr": "10.1.1.0/24"}]
    monkeypatch.setattr(
        module,
        "pve_get",
        pve_api(
            {
                "/cluster/sdn/vnets": [{"vnet": "t001", "zone": "tenants"}],
                "/cluster/sdn/vnets/t001/subnets": old,
            },
            [],
        ),
    )
    out = module.reconcile(STATE)
    done = [
        (a, kw.get("subnet")) for a, kw in mutations if a[1].startswith("/cluster/sdn/vnets/t001/subnets")
    ]
    assert done == [
        (("delete", "/cluster/sdn/vnets/t001/subnets/tenants-10.1.1.0-24"), None),
        (("create", "/cluster/sdn/vnets/t001/subnets"), "10.7.1.0/24"),
    ], done
    assert "removed-tenants-10.1.1.0-24" in out["changed"] and "subnet-1" in out["changed"]


def test_a_subnet_in_the_current_prefix_stays(tmp_path, monkeypatch):
    module, _, mutations, _ = private_node(tmp_path, monkeypatch)
    now = [{"subnet": "tenants-10.7.1.0-24", "cidr": "10.7.1.0/24"}]
    monkeypatch.setattr(
        module,
        "pve_get",
        pve_api(
            {
                "/cluster/sdn/vnets": [{"vnet": "t001", "zone": "tenants"}],
                "/cluster/sdn/vnets/t001/subnets": now,
            },
            [],
        ),
    )
    module.reconcile(STATE)
    assert not [a for a, kw in mutations if a[1].startswith("/cluster/sdn/vnets/t001/subnets")]


def test_a_private_node_ignores_lab_public_addresses(tmp_path, monkeypatch):
    # #568 review: a private site has no "public" in site.json; a lab
    # binding in its state must not fail its whole reconcile.
    module, *_ = private_node(tmp_path, monkeypatch)
    bound = {"tenant_n": 1, "vmid": 10110, "address": "140.113.60.170", "ports": ["all"]}
    assert module.public_bindings({**STATE, "public_ips": [bound]}) == []
