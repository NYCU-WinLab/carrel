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
    monkeypatch.setattr(m, "NODES", pve / "priv" / "carrel-freeze-nodes.json")
    monkeypatch.setattr(m, "LOCK", pve / "priv" / "lock" / "carrel-freeze")
    monkeypatch.setattr(m, "LOCK_WAIT", 0)
    monkeypatch.setattr(m, "LOCAL", pve / "local")
    monkeypatch.setattr(m, "CLUSTER_CA", pve / "pve-root-ca.pem")
    monkeypatch.setattr(m, "PLUGIN_ENV", tmp_path / "plugins")
    monkeypatch.setattr(m, "ENV", tmp_path / "plugins" / "freeze.env")
    monkeypatch.setattr(m, "CA", tmp_path / "plugins" / "freeze-ca.pem")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(m, "ensure_pool", lambda: None)
    monkeypatch.setattr(
        m, "pvesh_storages", lambda: {"pbs", "pbs-qct-7", "pbs-old", "pbs-new", "local", "rs822rp1"}
    )
    state = {"tokens": [], "roles": {}, "acl": [], "calls": [], "secrets": 0, "privsep": {}, "expire": {}}

    def pveum(*args, optional=False):
        state["calls"].append(args)
        if args[:3] == ("user", "token", "list"):
            return json.dumps(
                [
                    {"tokenid": t, "privsep": state["privsep"].get(t, 1), "expire": state["expire"].get(t, 0)}
                    for t in state["tokens"]
                ]
            )
        if args[:3] == ("user", "token", "modify"):
            state["privsep"][args[4]] = int(args[args.index("--privsep") + 1])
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


SDN = {
    "/sdn/zones/tenants": "CarrelFreezeSDN",
    "/sdn/zones/private": "CarrelFreezeSDN",
}


def test_the_token_holds_what_the_probe_checks(node, monkeypatch, capsys):
    m, state, tmp = node
    pools = []
    monkeypatch.setattr(m, "ensure_pool", lambda: pools.append(m.POOL))
    run(m, monkeypatch, "--backup-storage", "pbs-qct-7", "--guest-storage", "rs822rp1")
    out = json.loads(capsys.readouterr().out)
    assert out["freeze_token"] == "created" and out["node"] == "pve"
    # The pool exists before the env names it (#984).
    assert pools == ["carrel-tenants"]
    assert "secret" not in json.dumps(out)
    assert state["roles"] == {
        "CarrelFreezeVM": "VM.Audit VM.Backup VM.Allocate VM.Config.Options",
        "CarrelFreezeBackup": "Datastore.Audit Datastore.AllocateSpace Datastore.Allocate",
        "CarrelFreezeGuest": "Datastore.AllocateSpace",
        "CarrelFreezeNode": "Sys.Audit",
        "CarrelFreezeSDN": "SDN.Use",
    }
    # No grant on /pool/...: PVE checks VM.Allocate, not Pool.Allocate, for a restore naming a pool,
    # and Pool.Allocate would let the token edit the pool's members or delete it (#984).
    assert paths(state) == {
        **SDN,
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
    assert 'CARREL_SITE="b09"' in text and 'CARREL_TENANT_POOL="carrel-tenants"' in text
    assert f'CARREL_PVE_CA="{tmp / "plugins" / "freeze-ca.pem"}"' in text
    ca = tmp / "plugins" / "freeze-ca.pem"
    assert ca.read_text() == "CA\n" and ca.stat().st_mode & 0o777 == 0o644


def test_one_storage_for_both_needs_one_storage_acl(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "local", "--guest-storage", "local")
    assert paths(state) == {
        **SDN,
        "/vms": "CarrelFreezeVM",
        "/storage/local": "CarrelFreezeBackup",
        "/nodes/pve": "CarrelFreezeNode",
    }


def test_a_rerun_keeps_what_some_node_needs_and_drops_any_other(node, monkeypatch, capsys):
    """Each node adds its own /nodes and storage ACLs: a rerun keeps another node's, drops a retired storage's (#944)."""
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs-old", "--guest-storage", "local")
    nodes = json.loads(m.NODES.read_text())
    nodes["carrel02"] = {"backup": "pbs-old", "guest": "rs822rp1"}
    m.NODES.write_text(json.dumps(nodes))
    token = "root@pam!carrel-freeze"
    state["acl"] += [
        {"path": "/nodes/carrel02", "ugid": token, "roleid": "CarrelFreezeNode"},
        {"path": "/storage/rs822rp1", "ugid": token, "roleid": "CarrelFreezeGuest"},
        {"path": "/", "ugid": token, "roleid": "PVEAdmin"},
        {"path": "/storage", "ugid": token, "roleid": "CarrelFreezeBackup"},
        {"path": "/vms", "ugid": token, "roleid": "PVEAdmin"},
        {"path": "/nodes/pve", "ugid": token, "roleid": "Administrator"},
        {"path": "/nodes/gone", "ugid": token, "roleid": "CarrelFreezeNode"},
        {"path": "/vms/100", "ugid": token, "roleid": "NoAccess"},
    ]
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    held = {(a["path"], a["roleid"]) for a in state["acl"]}
    assert {
        ("/nodes/carrel02", "CarrelFreezeNode"),
        ("/storage/rs822rp1", "CarrelFreezeGuest"),
        ("/vms/100", "NoAccess"),
    } <= held
    assert ("/storage/pbs-old", "CarrelFreezeBackup") in held  # carrel02 still backs up there
    gone = {
        ("/", "PVEAdmin"),
        ("/storage", "CarrelFreezeBackup"),
        ("/vms", "PVEAdmin"),
        ("/nodes/pve", "Administrator"),
    }
    assert not held & gone and ("/nodes/gone", "CarrelFreezeNode") not in held
    assert ("/vms", "CarrelFreezeVM") in held and ("/storage/pbs", "CarrelFreezeBackup") in held


def test_a_storage_no_node_uses_loses_its_acl(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs-old", "--guest-storage", "rs822rp1")
    run(
        m,
        monkeypatch,
        "--backup-storage",
        "pbs-new",
        "--guest-storage",
        "rs822rp1",
        "--forget-backup-storage",
        "pbs-old",
    )
    assert "/storage/pbs-old" not in paths(state) and paths(state)["/storage/pbs-new"] == "CarrelFreezeBackup"


@pytest.mark.parametrize("name", ["pbs-olf", "pbs-new"])
def test_forgetting_a_storage_that_is_not_former_is_refused(node, monkeypatch, name):
    # A typo, or the current storage (#1263).
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs-old", "--guest-storage", "rs822rp1")
    with pytest.raises(SystemExit, match="Not a former backup storage of this node: " + name):
        run(
            m,
            monkeypatch,
            "--backup-storage",
            "pbs-new",
            "--guest-storage",
            "rs822rp1",
            "--forget-backup-storage",
            name,
        )
    assert "/storage/pbs-old" in paths(state)


def test_an_expiring_token_is_replaced(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    state["expire"]["carrel-freeze"] = 1700000000
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["freeze_token"] == "created"
    assert state["secrets"] == 2 and "--expire" not in sum(
        (c for c in state["calls"] if c[:3] == ("user", "token", "modify")), ()
    )


def test_a_token_without_privilege_separation_is_separated(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    state["privsep"]["carrel-freeze"] = 0
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["freeze_token"] == "preserved, separated"
    assert state["privsep"]["carrel-freeze"] == 1


def test_an_unknown_or_uppercase_storage_stops_before_the_token(node, monkeypatch):
    m, state, _ = node
    for args in (
        ["--backup-storage", "pbs-typo", "--guest-storage", "local"],
        ["--backup-storage", "PBS", "--guest-storage", "local"],
    ):
        with pytest.raises(SystemExit):
            run(m, monkeypatch, *args)
    assert state["tokens"] == [] and not m.ENV.exists()


def test_a_left_temporary_file_is_never_written_through(node, monkeypatch, capsys):
    m, _, tmp = node
    (tmp / "plugins").mkdir()
    left = tmp / "plugins" / "freeze.env.tmp"
    left.write_text("old")
    left.chmod(0o644)
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert m.ENV.stat().st_mode & 0o777 == 0o600 and not left.exists()
    assert (tmp / "plugins").stat().st_mode & 0o777 == 0o755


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
    assert not m.SECRET.exists() and not m.NODES.exists() and not m.ENV.exists() and not m.CA.exists()


def test_a_site_file_without_a_site_stops_before_the_token(node, monkeypatch):
    m, state, tmp = node
    (tmp / "site.json").write_text("{}")
    with pytest.raises(SystemExit, match="names no site"):
        run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert state["tokens"] == [] and not m.ENV.exists()


def test_a_broken_nodes_file_stops_before_any_acl_changes(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    before = list(state["acl"])
    m.NODES.write_text("{broken")
    with pytest.raises(SystemExit, match="does not parse"):
        run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert state["acl"] == before


def test_a_run_holding_the_lock_stops_the_next_and_releases_it(node, monkeypatch, capsys):
    m, state, _ = node
    m.LOCK.mkdir(parents=True)
    with pytest.raises(SystemExit, match="Another run holds"):
        run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    with pytest.raises(SystemExit, match="Another run holds"):
        run(m, monkeypatch, "--remove")
    assert state["calls"] == []
    m.LOCK.rmdir()
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert not m.LOCK.exists()
    run(m, monkeypatch, "--remove")
    assert not m.LOCK.exists()


def test_a_stale_lock_is_taken_after_asking_pmxcfs_to_drop_it(node, monkeypatch, capsys):
    m, state, _ = node
    m.LOCK.mkdir(parents=True)
    monkeypatch.setattr(m, "LOCK_WAIT", 5)
    monkeypatch.setattr(m.time, "sleep", lambda s: None)
    asked = []

    def utime(path, times):
        # pmxcfs removes an expired lock when a contender sets its times to 0.
        asked.append((Path(path), times))
        Path(path).rmdir()

    monkeypatch.setattr(m.os, "utime", utime)
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert asked == [(m.LOCK, (0, 0))]
    assert state["tokens"] == ["carrel-freeze"]
    assert not m.LOCK.exists()


def test_the_lock_is_released_when_the_run_fails_or_runs_too_long(node, monkeypatch, capsys):
    m, _, _ = node
    alarms = []
    monkeypatch.setattr(m.signal, "alarm", lambda s: alarms.append(s))
    monkeypatch.setattr(m, "pvesh_storages", lambda: (_ for _ in ()).throw(RuntimeError("pvesh failed")))
    with pytest.raises(RuntimeError, match="pvesh failed"):
        run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert alarms == [m.LOCK_HOLD, 0]
    assert m.LOCK_HOLD < 120
    assert not m.LOCK.exists()

    def stall():
        m.signal.getsignal(m.signal.SIGALRM)(m.signal.SIGALRM, None)

    monkeypatch.setattr(m, "pvesh_storages", stall)
    with pytest.raises(SystemExit, match="held .* for 60 seconds"):
        run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert not m.LOCK.exists()


def test_the_tenant_pool_is_created_when_missing(monkeypatch):
    m = load()
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        return type("R", (), {"stdout": "[]"})()

    monkeypatch.setattr(m.subprocess, "run", fake)
    m.ensure_pool()
    assert calls[-1] == ["pvesh", "create", "/pools", "--poolid", "carrel-tenants"]
    calls.clear()
    monkeypatch.setattr(
        m.subprocess,
        "run",
        lambda cmd, **kw: calls.append(cmd) or type("R", (), {"stdout": '[{"poolid": "carrel-tenants"}]'})(),
    )
    m.ensure_pool()
    assert len(calls) == 1


def test_a_new_backup_storage_keeps_the_old_one_for_frozen_machines(node, monkeypatch, capsys):
    m, state, tmp = node
    run(m, monkeypatch, "--backup-storage", "pbs-old", "--guest-storage", "rs822rp1")
    run(m, monkeypatch, "--backup-storage", "pbs-new", "--guest-storage", "rs822rp1")
    acl = paths(state)
    assert acl["/storage/pbs-new"] == "CarrelFreezeBackup" and acl["/storage/pbs-old"] == "CarrelFreezeBackup"
    text = (tmp / "plugins" / "freeze.env").read_text()
    assert 'CARREL_BACKUP_STORAGE="pbs-new"' in text and 'CARREL_FORMER_BACKUP_STORAGES="pbs-old"' in text
    # A rerun keeps it; forgetting it drops its grant and its name.
    run(m, monkeypatch, "--backup-storage", "pbs-new", "--guest-storage", "rs822rp1")
    assert "/storage/pbs-old" in paths(state)
    run(
        m,
        monkeypatch,
        "--backup-storage",
        "pbs-new",
        "--guest-storage",
        "rs822rp1",
        "--forget-backup-storage",
        "pbs-old",
    )
    assert "/storage/pbs-old" not in paths(state)
    assert 'CARREL_FORMER_BACKUP_STORAGES=""' in (tmp / "plugins" / "freeze.env").read_text()
    capsys.readouterr()


def test_a_former_backup_storage_that_is_the_guest_storage_keeps_the_backup_role(node, monkeypatch, capsys):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "local", "--guest-storage", "local")
    run(m, monkeypatch, "--backup-storage", "pbs-new", "--guest-storage", "local")
    # The backup role holds the guest role's privilege too, and thaws read the storage.
    assert paths(state)["/storage/local"] == "CarrelFreezeBackup"
    assert paths(state)["/storage/pbs-new"] == "CarrelFreezeBackup"
    capsys.readouterr()


@pytest.mark.parametrize("former", ["pbs-old", None, 7, {"a": 1}])
def test_a_malformed_former_entry_counts_as_none(node, monkeypatch, capsys, former):
    m, state, _ = node
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    nodes = json.loads(m.NODES.read_text())
    nodes["pve"]["former"] = former
    m.NODES.write_text(json.dumps(nodes))
    run(m, monkeypatch, "--backup-storage", "pbs", "--guest-storage", "local")
    assert set(paths(state)) == {*SDN, "/vms", "/storage/pbs", "/storage/local", "/nodes/pve"}
    capsys.readouterr()


def test_a_new_node_takes_the_former_storages_of_the_others(node, monkeypatch, capsys):
    m, _, tmp = node
    m.NODES.write_text(
        json.dumps({"carrel01": {"backup": "pbs-new", "guest": "local", "former": ["pbs-old"]}})
    )
    run(m, monkeypatch, "--backup-storage", "pbs-new", "--guest-storage", "local")
    assert json.loads(m.NODES.read_text())["pve"]["former"] == ["pbs-old"]
    assert 'CARREL_FORMER_BACKUP_STORAGES="pbs-old"' in (tmp / "plugins" / "freeze.env").read_text()
    capsys.readouterr()
