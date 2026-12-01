import json
import shutil
import subprocess
from pathlib import Path

import pytest
from test_ipv6_off_golden import load

GOLDEN = Path(__file__).resolve().parent / "golden"
STATE = {
    "tenants": [{"n": 17, "slug": "alice", "status": "active"}],
    "machines": [
        {"tenant_n": 17, "name": "web", "ip": "10.7.17.12"},
        {"tenant_n": 17, "name": "db", "ip": "10.7.17.11"},
        {"tenant_n": 18, "name": "other", "ip": "10.7.18.10"},
    ],
}


@pytest.fixture
def agent(monkeypatch, tmp_path):
    module = load("node-agent.py")
    site = tmp_path / "site.json"
    site.write_text(json.dumps({"private": True}))
    calls = []
    monkeypatch.setattr(module, "SITE", site)
    monkeypatch.setattr(module, "PRIVATE_HOSTS", tmp_path / "private-hosts")
    monkeypatch.setattr(module, "run", lambda *a, **k: calls.append(a) or "")
    return module, calls, tmp_path


def test_the_resolver_gets_the_sites_names(agent):
    module, calls, tmp = agent
    assert module.resolver(STATE) == {}
    assert (
        tmp / "private-hosts"
    ).read_text() == "10.7.17.11 db.alice.internal\n10.7.17.12 web.alice.internal\n"
    assert calls == [("systemctl", "reload-or-restart", "carrel-resolver")]
    # Unchanged names reload nothing.
    module.resolver(STATE)
    assert len(calls) == 1


def test_a_bad_name_is_reported(agent):
    module, _, _ = agent
    bad = {**STATE, "machines": [{"tenant_n": 17, "name": "x\n1.2.3.4 evil", "ip": "10.7.17.11"}]}
    assert "error" in module.resolver(bad)


def test_a_lab_node_writes_no_names(agent):
    module, calls, tmp = agent
    (tmp / "site.json").write_text(json.dumps({"exit_nodes": ["pve1"]}))
    assert module.resolver(STATE) == {}
    assert calls == [] and not (tmp / "private-hosts").exists()


@pytest.mark.skipif(not shutil.which("dnsmasq"), reason="dnsmasq is not installed")
def test_dnsmasq_accepts_the_resolver_config():
    subprocess.run(["dnsmasq", "--test", f"--conf-file={GOLDEN / 'private-resolver.conf'}"], check=True)


def test_the_resolver_runs_inside_the_tenant_vrf():
    # Outside the VRF it cannot bind the guests' gateway addresses (staging run, #568).
    mod = load("install-network.py")
    start = next(l for l in mod.RESOLVER_UNIT.splitlines() if l.startswith("ExecStart="))
    assert start.startswith("ExecStart=/usr/bin/ip vrf exec vrf_tenants /usr/sbin/dnsmasq ")
