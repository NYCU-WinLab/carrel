"""The freeze plugin's token: the privileges its Probe checks for, and files the plugin can read (#720)."""

import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "configure_freeze_plugin", ROOT / "scripts" / "configure-freeze-plugin.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def node(monkeypatch, tmp_path):
    m = load()
    pve = tmp_path / "pve"
    (pve / "priv").mkdir(parents=True)
    (pve / "nodes" / "pve").mkdir(parents=True)
    (pve / "local").symlink_to("nodes/pve")
    (pve / "pve-root-ca.pem").write_text("CA\n")
    (tmp_path / "site.json").write_text('{"site": "b09"}')
    monkeypatch.setattr(m, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(m, "SECRET", pve / "priv" / "carrel-freeze.json")
    monkeypatch.setattr(m, "LOCAL", pve / "local")
    monkeypatch.setattr(m, "CLUSTER_CA", pve / "pve-root-ca.pem")
    monkeypatch.setattr(m, "PLUGIN_ENV", tmp_path / "plugins")
    monkeypatch.setattr(m, "ENV", tmp_path / "plugins" / "freeze.env")
    monkeypatch.setattr(m, "CA", tmp_path / "plugins" / "freeze-ca.pem")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    state = {"tokens": [], "roles": {}, "acl": [], "calls": [], "secrets": 0}

    def pveum(*args, optional=False):
        state["calls"].append(args)
        if args[:3] == ("user", "token", "list"):
            return json.dumps([{"tokenid": t} for t in state["tokens"]])
        if args[:3] == ("user", "token", "add"):
            state["tokens"].append(args[4])
            state["secrets"] += 1
            return json.dumps({"value": f"secret-{state['secrets']}"})
        if args[:3] == ("user", "token", "remove"):
            state["tokens"].remove(args[4])
        if args[:2] == ("role", "list"):
            return json.dumps([{"roleid": r} for r in state["roles"]])
        if args[:2] in (("role", "add"), ("role", "modify")):
            state["roles"][args[2]] = args[4]
        if args[:2] == ("role", "delete"):
            state["roles"].pop(args[2], None)
        if args[:2] == ("acl", "modify"):
            entry = {"path": args[2], "ugid": args[4], "roleid": args[6]}
            if entry not in state["acl"]:
                state["acl"].append(entry)
        if args[:2] == ("acl", "delete"):
            state["acl"] = [
                a for a in state["acl"] if (a["path"], a["ugid"], a["roleid"]) != (args[2], args[4], args[6])
            ]
        if args[:2] == ("acl", "list"):
            return json.dumps(state["acl"])
        return ""

    monkeypatch.setattr(m, "pveum", pveum)
    return m, state, tmp_path


def run(m, monkeypatch, *args):
    monkeypatch.setattr("sys.argv", ["configure-freeze-plugin.py", *args])
    m.main()


def paths(state):
    return {a["path"]: a["roleid"] for a in state["acl"]}


def test_the_token_holds_what_the_probe_checks(node, monkeypatch, capsys):
    m, state, tmp = node
    run(m, monkeypatch, "--backup-storage", "pbs-qct-7", "--guest-storage", "rs822rp1")
    out = json.loads(capsys.readouterr().out)
    assert out["freeze_token"] == "created" and out["node"] == "pve"
    assert "secret" not in json.dumps(out)
    assert state["roles"] == {
        "CarrelFreezeVM": "VM.Audit VM.Backup VM.Allocate VM.Config.Options",
        "CarrelFreezeBackup": "Datastore.Audit Datastore.AllocateSpace Datastore.Allocate",
        "CarrelFreezeGuest": "Datastore.AllocateSpace",
        "CarrelFreezeNode": "Sys.Audit",
    }
    assert paths(state) == {
        "/vms": "CarrelFreezeVM",
        "/storage/pbs-qct-7": "CarrelFreezeBackup",
        "/storage/rs822rp1": "CarrelFreezeGuest",
        "/nodes/pve": "CarrelFreezeNode",
    }
    assert all(a["ugid"] == "root@pam!carrel-freeze" for a in state["acl"])
    env = tmp / "plugins" / "freeze.env"
    assert env.stat().st_mode & 0o777 == 0o600
    text = env.read_text()
    assert 'CARREL_PVE_NODE="pve"' in text
    assert 'CARREL_PVE_TOKEN="PVEAPIToken=root@pam!carrel-freeze=secret-1"' in text
    assert 'CARREL_BACKUP_STORAGE="pbs-qct-7"' in text and 'CARREL_GUEST_STORAGE="rs822rp1"' in text
    assert 'CARREL_SITE="b09"' in text
    assert f'CARREL_PVE_CA="{tmp / "plugins" / "freeze-ca.pem"}"' in text
    ca = tmp / "plugins" / "freeze-ca.pem"
    assert ca.read_text() == "CA\n" and ca.stat().st_mode & 0o777 == 0o644


def test_one_storage_for_both_needs_one_storage_acl(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "local", "--guest-storage", "local")
    assert paths(state) == {
        "/vms": "CarrelFreezeVM",
        "/storage/local": "CarrelFreezeBackup",
        "/nodes/pve": "CarrelFreezeNode",
    }


def test_a_new_storage_drops_the_old_storage_acl_but_not_another_nodes(node, monkeypatch, capsys):
    m, state, _ = node
    state["acl"].append(
        {"path": "/nodes/carrel02", "ugid": "root@pam!carrel-freeze", "roleid": "CarrelFreezeNode"}
    )
    run(m, monkeypatch, "--backup-storage", "pbs-old", "--guest-storage", "rs822rp1")
    run(m, monkeypatch, "--backup-storage", "pbs-new", "--guest-storage", "rs822rp1")
    assert "/storage/pbs-old" not in paths(state)
    assert paths(state)["/storage/pbs-new"] == "CarrelFreezeBackup"
    assert paths(state)["/nodes/carrel02"] == "CarrelFreezeNode"


def test_a_second_run_keeps_the_token_and_one_without_its_secret_replaces_it(node, monkeypatch, capsys):
    m, state, tmp = node
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["freeze_token"] == "preserved"
    assert state["secrets"] == 1
    m.SECRET.unlink()
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert json.loads(capsys.readouterr().out)["freeze_token"] == "created"
    assert state["secrets"] == 2 and state["tokens"] == ["carrel-freeze"]
    assert "secret-2" in (tmp / "plugins" / "freeze.env").read_text()


@pytest.mark.parametrize(
    "args", [[], ["--backup-storage", "pbs"], ["--backup-storage", "a b", "--guest-storage", "x"]]
)
def test_storage_names_are_required_and_checked(node, monkeypatch, args):
    m, state, _ = node
    with pytest.raises(SystemExit):
        run(m, monkeypatch, *args)
    assert state["tokens"] == [] and not m.ENV.exists()


def test_remove_leaves_nothing(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    run(m, monkeypatch, "--remove")
    assert state["tokens"] == [] and state["roles"] == {} and state["acl"] == []
    assert not m.SECRET.exists() and not m.ENV.exists() and not m.CA.exists()


def test_a_site_file_without_a_site_stops_before_the_token(node, monkeypatch):
    m, state, tmp = node
    (tmp / "site.json").write_text("{}")
    with pytest.raises(SystemExit, match="names no site"):
        run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert state["tokens"] == [] and not m.ENV.exists()
