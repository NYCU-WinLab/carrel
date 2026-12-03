"""gateway-sync.py, the infra gateway's forced command in CT 101 (PLAN 6.4).

The control plane renders the Caddyfile and checks the certificates (Go tests);
this script only writes the files, validates with Caddy and reloads.
"""

import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_gateway_sync_writes_certificates_for_caddy_and_removes_stale_ones(tmp_path, monkeypatch):
    module = load("gateway-sync.py")
    monkeypatch.setattr(module, "CERTS", tmp_path / "certs")
    owners = []
    monkeypatch.setattr(
        module.shutil, "chown", lambda path, user, group: owners.append((Path(path).name, group))
    )
    (tmp_path / "certs" / "gone").mkdir(parents=True)
    digest, stale = module.certificates({"zyx1121": {"fullchain": "A", "privkey": "B"}})
    assert (tmp_path / "certs/zyx1121/privkey.pem").read_text() == "B"
    assert oct((tmp_path / "certs/zyx1121/privkey.pem").stat().st_mode & 0o777) == "0o640"
    # Stale directories wait until Caddy accepted the new routes.
    assert stale == [tmp_path / "certs" / "gone"] and (tmp_path / "certs/gone").exists()
    assert ("privkey.pem.carrel-next", "caddy") in owners
    assert digest != module.certificates({"zyx1121": {"fullchain": "A", "privkey": "C"}})[0]
    # A special domain grant's lineage (PLAN 6.10).
    module.certificates({"_grant-0123456789abcdef": {"fullchain": "A", "privkey": "B"}})
    assert (tmp_path / "certs/_grant-0123456789abcdef/fullchain.pem").read_text() == "A"
    for bad in (
        {"../x": {"fullchain": "A", "privkey": "B"}},
        {"zyx1121": {"fullchain": "A"}},
        {"origin": {"fullchain": "A", "privkey": "B"}, "_x": {}},
        {"_grant-../../etc": {"fullchain": "A", "privkey": "B"}},
        {"_grant-0123456789ABCDEF": {"fullchain": "A", "privkey": "B"}},
    ):
        with pytest.raises(ValueError):
            module.certificates(bad)


def test_gateway_sync_accepts_certificates_only_as_an_extra_key():
    module = load("gateway-sync.py")
    with pytest.raises(ValueError):
        module.apply({"hosts": "", "caddy": "", "path": "/etc/shadow"})
    with pytest.raises(ValueError):
        module.apply(json.loads('{"hosts": "", "caddy": 1}'))


def test_the_forced_command_answers_sync_and_status_only(tmp_path, monkeypatch, capsys):
    module = load("gateway-sync.py")
    monkeypatch.setattr(module, "STATE", tmp_path)
    monkeypatch.setattr(module, "CERTS", tmp_path / "certs")
    applied = []
    monkeypatch.setattr(module, "apply", lambda state: applied.append(state) or {"changed": []})

    def call(request):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(json.dumps(request).encode())))
        return module.main()

    assert call({"op": "sync", "hosts": "", "caddy": ""}) == {"changed": []}
    assert applied == [{"hosts": "", "caddy": ""}]
    (tmp_path / "caddy.sha256").write_text("abc")
    assert call({"op": "status"}) == {"hosts": None, "caddy": "abc", "certificates": {}}
    # The digest of each fullchain the gateway holds, for the control plane to compare.
    (tmp_path / "certs/zyx1121").mkdir(parents=True)
    (tmp_path / "certs/zyx1121/fullchain.pem").write_text("A")
    (tmp_path / "certs/empty").mkdir()
    assert call({"op": "status"})["certificates"] == {"zyx1121": hashlib.sha256(b"A").hexdigest()}
    for bad in ({"hosts": "", "caddy": ""}, {"op": "reload"}, {"op": "status", "path": "/etc/shadow"}, []):
        with pytest.raises((ValueError, AttributeError)):
            call(bad)


def resolver(module, tmp_path, monkeypatch, caddy_installed):
    """CT 101 with its files under tmp_path and its commands recorded."""
    commands = []
    monkeypatch.setattr(module, "run", lambda *args: commands.append(args))
    monkeypatch.setattr(module, "STATE", tmp_path / "state")
    monkeypatch.setattr(module, "HOSTS", tmp_path / "hosts")
    monkeypatch.setattr(module, "CADDY", tmp_path / "Caddyfile")
    monkeypatch.setattr(module, "CERTS", tmp_path / "certs")
    monkeypatch.setattr(module, "CADDY_BIN", tmp_path / "caddy")
    if caddy_installed:
        (tmp_path / "caddy").write_text("")
    return commands


def test_a_container_with_no_caddy_takes_the_hosts_alone(tmp_path, monkeypatch):
    # Issue #991: the resolver of a site with no gateway.
    module = load("gateway-sync.py")
    commands = resolver(module, tmp_path, monkeypatch, caddy_installed=False)
    assert module.apply({"hosts": "10.200.1.10 web.alice.internal\n"}) == {"changed": ["hosts"]}
    assert (tmp_path / "hosts").read_text() == "10.200.1.10 web.alice.internal\n"
    assert commands == [("systemctl", "restart", "carrel-dns")]
    assert not (tmp_path / "Caddyfile").exists() and not (tmp_path / "certs").exists()
    # The same hosts again start the resolver and touch nothing else.
    commands.clear()
    assert module.apply({"hosts": "10.200.1.10 web.alice.internal\n"}) == {"changed": []}
    assert commands == [("systemctl", "start", "carrel-dns")]
    assert module.status() == {
        "hosts": (tmp_path / "state/hosts.sha256").read_text(),
        "caddy": None,
        "certificates": {},
    }
    # Routes or certificates are for a gateway this container is not.
    for request in (
        {"hosts": "", "caddy": ""},
        {"hosts": "", "caddy": "", "certificates": {}},
        {"hosts": 1},
        {},
    ):
        with pytest.raises(ValueError):
            module.apply(request)
    assert commands == [("systemctl", "start", "carrel-dns")]


def test_a_gateway_refuses_the_hosts_alone(tmp_path, monkeypatch):
    # The shape is this container's fact: the caller cannot switch Caddy off.
    module = load("gateway-sync.py")
    commands = resolver(module, tmp_path, monkeypatch, caddy_installed=True)
    with pytest.raises(ValueError):
        module.apply({"hosts": ""})
    assert commands == [] and not (tmp_path / "hosts").exists()
    assert module.apply({"hosts": "", "caddy": "{\n}\n"}) == {"changed": ["hosts", "caddy"]}
    assert (str(tmp_path / "caddy"), "validate", "--adapter", "caddyfile") == commands[1][:4]
