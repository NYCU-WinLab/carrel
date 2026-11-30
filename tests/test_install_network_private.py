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
