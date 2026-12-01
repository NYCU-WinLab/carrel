"""A private site's guests report to their gateway and are probed by the node (#1099)."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def agent():
    spec = importlib.util.spec_from_file_location("node_agent", ROOT / "scripts/node-agent.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def guest_json(monkeypatch, extra):
    module = agent()
    files = {}
    monkeypatch.setattr(module, "write", lambda path, data, mode: files.update({path: data}))
    monkeypatch.setattr(
        module,
        "Path",
        lambda path: (
            ROOT / "scripts/guest-report.py"
            if path == "/usr/local/lib/carrel/guest-report.py"
            else Path(path)
        ),
    )
    module.cloud_init(
        {
            "name": "home",
            "vmid": 10110,
            "tenant_n": 1,
            "host": 10,
            "mac": "02:ca:01:00:00:01",
            "ip": "10.1.1.10",
            "ssh_keys": [
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGoldenGoldenGoldenGoldenGoldenGoldenGold golden"
            ],
            "readiness_token": "test-only",
            "swap_mb": 0,
            **extra,
        }
    )
    config = json.loads(files["/var/lib/vz/snippets/carrel-10110-user.json"].split("\n", 1)[1])
    return json.loads(
        next(f["content"] for f in config["write_files"] if f["path"] == "/etc/carrel/guest.json")
    )


def test_a_private_guest_reports_to_its_gateway(monkeypatch):
    assert (
        guest_json(monkeypatch, {"report_base": "http://10.1.1.1:8080"})["report_base"]
        == "http://10.1.1.1:8080"
    )
    assert "report_base" not in guest_json(monkeypatch, {})


@pytest.mark.parametrize(
    "base",
    [
        "http://10.200.0.3:8080",
        "http://10.1.1.2:8080",
        "https://10.1.1.1:8080",
        "http://10.1.1.1:8080/x",
        "http://evil/",
        7,
    ],
)
def test_a_report_base_off_a_private_gateway_is_refused(monkeypatch, base):
    with pytest.raises(ValueError):
        guest_json(monkeypatch, {"report_base": base})


@pytest.mark.parametrize("ip", ["10.200.1.10", "192.168.1.1", "127.0.0.1", "nope"])
def test_probe_ssh_dials_only_tenant_addresses(ip):
    with pytest.raises(ValueError):
        agent().probe_ssh({"vmid": 10110, "ip": ip})


def test_probe_ssh_binds_the_tenant_vrf(monkeypatch):
    module = agent()
    seen = {}

    class Sock:
        def __init__(self, *a):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def setsockopt(self, level, opt, value):
            seen["device"] = value

        def settimeout(self, t):
            pass

        def connect(self, addr):
            seen["addr"] = addr

        def recv(self, n):
            return b"SSH-"

    monkeypatch.setattr(module.socket, "socket", Sock)
    assert module.probe_ssh({"vmid": 10110, "ip": "10.1.1.10"}) == {"open": True}
    assert seen == {"device": b"vrf_tenants", "addr": ("10.1.1.10", 22)}


def test_the_reporter_uses_the_report_base():
    source = (ROOT / "scripts/guest-report.py").read_text()
    assert 'config.get("report_base", "http://10.200.0.3:8080") + "/internal/guest-status"' in source
