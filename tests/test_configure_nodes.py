"""CT 100 reaches the node adapter on every site node (PLAN 15.15 gap 5)."""

import fcntl
import hashlib
import importlib.util
import io
import json
import signal as signals
import subprocess
import sys
import tarfile
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SITE = json.loads((ROOT / "sites/b09/cluster.json").read_text())
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIControlPlaneKey"


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_first_exit_node_keeps_the_carrel_node_alias():
    nodes = load("configure-nodes.py").targets(SITE, "carrel01")
    assert nodes[0] == {
        "name": "carrel01",
        "target": "carrel-node",
        "host": "10.200.0.1",
        "address": "192.168.19.101",
    }
    assert [n["target"] for n in nodes[1:]] == ["carrel02", "carrel03", "carrel04"]
    assert nodes[2]["host"] == "192.168.19.103"


def test_one_authorized_line_serves_every_node_and_replaces_older_ones():
    module = load("configure-nodes.py")
    line = module.authorized_line(KEY, "192.168.19.101")
    assert (
        line
        == f'from="10.200.0.3,192.168.19.101",restrict,command="/usr/local/lib/carrel/node-agent.py" {KEY}'
    )
    existing = "\n".join(
        [
            "ssh-rsa AAAA root@carrel02",
            f'from="10.200.0.3",restrict,command="/usr/local/lib/carrel/node-agent.py" {KEY}',
        ]
    )
    merged = module.merge_authorized(existing, line, KEY).splitlines()
    assert merged == ["ssh-rsa AAAA root@carrel02", line]
    other = 'restrict,command="/usr/local/lib/carrel/node-agent.py",from="10.200.0.3" ssh-ed25519 OLDKEY'
    assert module.merge_authorized(other + "\n" + "\n".join(merged), line, KEY).splitlines() == merged
    assert module.merge_authorized("\n".join(merged), line, KEY).splitlines() == merged


def test_ssh_config_replaces_the_hand_written_node_block_and_keeps_other_hosts():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    legacy = "Host *\n  User root\nHost carrel-node\n  HostName 10.200.0.1\nHost carrel-backup\n  HostName 140.113.194.229\n  Port 1121\n"
    first = module.ssh_config(legacy, nodes)
    assert (
        first.count("Host carrel-node\n") == 1
        and "Host carrel-backup\n  HostName 140.113.194.229\n  Port 1121" in first
    )
    assert "Host carrel04\n  HostName 192.168.19.104" in first
    assert module.ssh_config(first, nodes) == first
    fresh = module.ssh_config("", nodes)
    assert fresh.startswith("Host *\n  User root\n  IdentityFile /etc/carrel/node_key")


def test_known_hosts_pins_each_node_and_keeps_other_hosts():
    module = load("configure-nodes.py")
    existing = "10.200.0.1 ssh-ed25519 OLD\n[140.113.194.229]:1121 ssh-ed25519 BACKUP\n"
    merged = module.known_hosts(
        existing, [("10.200.0.1", "ssh-ed25519 NEW"), ("192.168.19.102", "ssh-ed25519 TWO")]
    )
    assert merged.splitlines() == [
        "[140.113.194.229]:1121 ssh-ed25519 BACKUP",
        "10.200.0.1 ssh-ed25519 NEW",
        "192.168.19.102 ssh-ed25519 TWO",
    ]


def test_infra_firewall_lets_the_control_plane_reach_peer_ssh():
    module = load("bootstrap-platform.py")
    assert module.peer_ssh(SITE, "carrel01") == [
        'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr { 192.168.19.102, 192.168.19.103, 192.168.19.104 } tcp dport 22 accept'
    ]


def test_infra_firewall_lets_the_control_plane_reach_import_sources_only():
    module = load("bootstrap-platform.py")
    assert module.import_sources(SITE) == []
    site = {**SITE, "import_sources": ["192.168.20.5", "10.10.11.114:8007"]}
    assert module.import_sources(site) == [
        'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr 192.168.20.5 tcp dport 8006 accept',
        'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr 10.10.11.114 tcp dport 8007 accept',
    ]
    rules = module.infra_nft(site, "carrel01")
    # Before the private-range drop, which would take them otherwise.
    assert rules.index("ip daddr 192.168.20.5 tcp dport 8006 accept") < rules.index("ip daddr { 10.0.0.0/8,")
    assert "IMPORT_SOURCES" not in module.infra_nft(SITE, "carrel01")
    # The drop is written from INFRA_DROPPED, the list backup_target checks (#1236).
    drop = 'iifname "vmbr98" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } drop'
    assert drop in rules and "INFRA_DROPPED" not in rules
    for bad in (["not-an-address"], ["10.0.0.1:0"], ["10.0.0.1/24"]):
        with pytest.raises((SystemExit, ValueError)):
            module.import_sources({**SITE, "import_sources": bad})


def test_authorized_keys_are_replaced_by_rename(tmp_path):
    module = load("configure-nodes.py")
    target = tmp_path / "authorized_keys"
    target.write_text("old\n")
    link = tmp_path / "link"
    link.symlink_to(target)
    module.replace_file(link, "new\n", 0o600)
    assert target.read_text() == "new\n" and link.is_symlink()
    assert (
        oct(target.stat().st_mode & 0o777) == "0o600"
        and not (tmp_path / "authorized_keys.carrel-next").exists()
    )


def test_a_node_name_cannot_inject_ssh_options():
    import pytest

    site = {**SITE, "nodes": [*SITE["nodes"], {"name": "x\n  ProxyCommand sh", "address": "192.168.19.105"}]}
    with pytest.raises(SystemExit):
        load("configure-nodes.py").targets(site, "carrel01")


def test_bootstrap_runs_only_on_the_first_exit_node_of_the_site(monkeypatch, tmp_path):
    module = load("bootstrap-platform.py")
    (tmp_path / "site.json").write_text(json.dumps(SITE))
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(module, "run", lambda *args, **kwargs: "carrel02")
    monkeypatch.setattr(sys, "argv", ["bootstrap-platform.py", "--admin-key", "k"])
    try:
        module.main()
    except AssertionError as e:
        assert "first exit node" in str(e)
    else:
        raise AssertionError("bootstrap ran on a node that is not the first exit node")


def test_infra_containers_match_the_infra_bridge_mtu(monkeypatch):
    module = load("bootstrap-platform.py")
    calls = []
    monkeypatch.setattr(module, "run", lambda *args, **kwargs: calls.append(args) or "status: running")
    real = Path
    # No existing CT config and no cached template; everything else is real.
    monkeypatch.setattr(
        module,
        "Path",
        lambda p: (
            real("/nonexistent") / str(p).lstrip("/")
            if str(p).startswith(("/etc/pve", "/var/lib/vz"))
            else real(p)
        ),
    )
    module.ct(
        101, "carrel-gateway", "10.200.0.2", "vmbr98", "10.200.0.1", 512, "k", "local-zfs", "local:vztmpl/t"
    )
    net = next(a[a.index("--net0") + 1] for a in calls if "--net0" in a)
    assert net.endswith(",mtu=1450")


def test_the_gateway_takes_the_control_planes_keys_as_a_forced_command(monkeypatch):
    module = load("configure-nodes.py")
    calls = []

    def run(*args, input=None):
        calls.append((args, input))
        if args[-1] == "cat /root/.ssh/authorized_keys 2>/dev/null || true":
            return 'ssh-ed25519 ADMIN admin\nfrom="10.200.0.3",restrict,command="/usr/local/lib/carrel/gateway-sync.py" ssh-ed25519 OLD\n'
        if args[-1] == "/etc/ssh/ssh_host_ed25519_key.pub":
            return "ssh-ed25519 HOSTKEY root@carrel-gateway\n"
        return ""

    monkeypatch.setattr(module, "run", run)
    assert module.gateway("ssh-ed25519 NEW") == "ssh-ed25519 HOSTKEY"
    written = next(i for a, i in calls if i and "authorized_keys.carrel-next" in a[-1])
    lines = written.splitlines()
    assert lines[0] == "ssh-ed25519 ADMIN admin"
    assert lines[1:] == [
        'from="10.200.0.3",restrict,command="/usr/local/lib/carrel/gateway-sync.py" ssh-ed25519 NEW'
    ]
    assert ("pct", "push", "101", module.GATEWAY_SYNC, module.GATEWAY_SYNC, "--perms", "755") in [
        a for a, _ in calls
    ]
    sshd = next(i for a, i in calls if i and "sshd_config.d/carrel.conf" in a[-1])
    assert "PasswordAuthentication no" in sshd.splitlines()
    assert "reload" not in next(a[-1] for a, i in calls if i == sshd)
    config = module.ssh_config("", [*module.targets(SITE, "carrel01"), module.GATEWAY])
    assert "Host carrel-gateway\n  HostName 10.200.0.2" in config
    # The service key and, until #604, the node key: both lines replace the old one.
    calls.clear()
    module.gateway("ssh-ed25519 SERVICE", "ssh-ed25519 NODE")
    written = next(i for a, i in calls if i and "authorized_keys.carrel-next" in a[-1])
    assert written.splitlines()[1:] == [
        'from="10.200.0.3",restrict,command="/usr/local/lib/carrel/gateway-sync.py" ssh-ed25519 SERVICE',
        'from="10.200.0.3",restrict,command="/usr/local/lib/carrel/gateway-sync.py" ssh-ed25519 NODE',
    ]


def test_the_pinned_caddy_replaces_the_running_package_caddy(monkeypatch, tmp_path):
    module = load("bootstrap-platform.py")
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as tar:
        info = tarfile.TarInfo("caddy")
        info.size = 4
        tar.addfile(info, io.BytesIO(b"\x7fELF"))
    data = archive.getvalue()
    monkeypatch.setattr(module, "CADDY_SHA512", hashlib.sha512(data).hexdigest())
    monkeypatch.setattr(module.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(data))
    calls = []
    monkeypatch.setattr(module, "run", lambda *args, **kwargs: calls.append(args))
    module.caddy(101)
    pushes = [a[4] for a in calls if a[:2] == ("pct", "push")]
    assert "/usr/local/bin/caddy" not in pushes and "/usr/local/bin/caddy.carrel-next" in pushes
    steps = [a[4:] for a in calls if a[:2] == ("pct", "exec")]
    assert ("mv", "-f", "/usr/local/bin/caddy.carrel-next", "/usr/local/bin/caddy") in steps
    assert steps.index(("systemctl", "daemon-reload")) < steps.index(("systemctl", "restart", "caddy"))
    # Issue #1006: a unit the operator disabled comes back across a reboot.
    assert steps.index(("systemctl", "enable", "caddy")) < steps.index(("systemctl", "restart", "caddy"))


def test_has_caddy_tells_a_missing_file_from_a_command_that_did_not_run(monkeypatch):
    module = load("bootstrap-platform.py")
    for code, want in ((0, True), (1, False)):
        monkeypatch.setattr(
            module.subprocess, "run", lambda *a, _c=code, **k: types.SimpleNamespace(returncode=_c)
        )
        assert module.has_caddy(101) is want
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=255))
    with pytest.raises(SystemExit, match="pct exec exited 255"):
        module.has_caddy(101)


def test_infra_cts_keep_mtu_1450_and_reruns_repair_existing_ones(monkeypatch, tmp_path):
    module = load("bootstrap-platform.py")
    calls = []

    def run(*args, capture=False):
        calls.append(args)
        return "status: running" if args[:2] == ("pct", "status") else None

    monkeypatch.setattr(module, "run", run)
    conf = tmp_path / "101.conf"
    conf.write_text("hostname: carrel-gateway\ntags: carrel-infra\n")
    monkeypatch.setattr(module, "Path", lambda p: conf if p == "/etc/pve/lxc/101.conf" else Path(p))
    module.ct(101, "carrel-gateway", "10.200.0.2", "vmbr98", "10.200.0.1", 512, "k", "local", "t")
    script = next(c[-1] for c in calls if c[:2] == ("pct", "exec") and c[4:6] == ("sh", "-c"))
    assert ("pct", "exec", "101", "--", "ip", "link", "set", "eth0", "mtu", "1450") in calls
    # The shell edit itself: adds the line once, under the eth0 stanza.
    interfaces = tmp_path / "interfaces"
    interfaces.write_text("auto eth0\niface eth0 inet static\n\taddress 10.200.0.2/24\n")
    for _ in range(2):
        subprocess.run(["sh", "-c", script.replace("/etc/network/interfaces", str(interfaces))], check=True)
    assert (
        interfaces.read_text() == "auto eth0\niface eth0 inet static\n\tmtu 1450\n\taddress 10.200.0.2/24\n"
    )


def test_infra_mtu_skips_other_bridges_and_stopped_cts(monkeypatch):
    module = load("bootstrap-platform.py")
    calls = []
    monkeypatch.setattr(module, "run", lambda *a, capture=False: calls.append(a) or "status: stopped")
    module.infra_mtu(103, "vmbr0")
    assert calls == []
    module.infra_mtu(103, "t255")
    assert calls == [("pct", "status", "103")]


def apply_jump_certs(
    tmp_path,
    text="new\n",
    sshd_ok=True,
    systemctl_ok=True,
    rm_fails=False,
    mv_fails=False,
    sshd_results=None,
    unit_state=False,
):
    # Stub sshd and systemctl: a log of calls, and each fails on demand.
    # sshd_results: the exit status of the nth `sshd -t` (the last one repeats).
    # unit_state: systemctl tracks the unit; try-restart fails and leaves it
    # stopped, only `restart` starts it again.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "calls"
    state = tmp_path / "unit"
    state.write_text("running\n")
    results = sshd_results or [0 if sshd_ok else 1]
    case = "".join(f"{i}) exit {r};; " for i, r in enumerate(results[:-1])) + f"*) exit {results[-1]};;"
    sshd = bin_dir / "sshd"
    sshd.write_text(
        f'#!/bin/sh\necho "sshd $*" >> {log}\nn=$(grep -c "^sshd " {log})\ncase $((n - 1)) in {case} esac\n'
    )
    systemctl = bin_dir / "systemctl"
    if unit_state:
        body = (
            f'case "$1" in try-restart) echo stopped > {state}; exit 1;; '
            f"restart) echo running > {state}; exit 0;; esac\nexit 0\n"
        )
    else:
        body = f"exit {0 if systemctl_ok else 1}\n"
    systemctl.write_text(f'#!/bin/sh\necho "systemctl $*" >> {log}\n{body}')
    for stub in (sshd, systemctl):
        stub.chmod(0o755)
    f = tmp_path / "carrel-jump-certs.conf"
    if rm_fails:
        # Fails only for the rollback's `rm -f <drop-in>`, not for the .next and .prev cleanups.
        rm = bin_dir / "rm"
        rm.write_text(
            '#!/bin/sh\nfor last; do :; done\ncase "$last" in *.next|*.prev) exec /bin/rm "$@";; esac\nexit 1\n'
        )
        rm.chmod(0o755)
    if mv_fails:
        # Fails only for the rollback's `mv <drop-in>.prev <drop-in>`, not the staging `mv .next`.
        mv = bin_dir / "mv"
        mv.write_text('#!/bin/sh\ncase "$1" in *.prev) exit 1;; esac\nexec /bin/mv "$@"\n')
        mv.chmod(0o755)
    script = load("configure-nodes.py").jump_cert_apply(f)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
    result = subprocess.run(
        ["sh", "-c", script], input=text, text=True, env=env, capture_output=True, check=False
    )
    calls = log.read_text().splitlines() if log.exists() else []
    return result.returncode, f, calls, result


def test_jump_certs_replace_the_drop_in_and_restart_ssh(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    code, f, calls, _ = apply_jump_certs(tmp_path)
    assert code == 0
    assert f.read_text() == "new\n"
    assert calls == ["sshd -t", "systemctl try-restart ssh.service"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["bin", "calls", f.name, "unit"]


def test_a_failed_staging_step_leaves_the_live_jump_drop_in_alone(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    (tmp_path / "carrel-jump-certs.conf.prev").write_text("stale\n")
    (tmp_path / "carrel-jump-certs.conf.next").mkdir()  # cat > .next fails
    code, f, calls, _ = apply_jump_certs(tmp_path)
    assert code == 1
    assert f.read_text() == "old\n"
    assert calls == []
    assert not (tmp_path / "carrel-jump-certs.conf.prev").exists()


def test_a_failed_check_restores_this_runs_jump_drop_in_not_a_stale_one(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    (tmp_path / "carrel-jump-certs.conf.prev").write_text("stale\n")
    code, f, calls, _ = apply_jump_certs(tmp_path, sshd_ok=False)
    assert code == 1
    assert f.read_text() == "old\n"
    assert calls == ["sshd -t"]  # the running sshd is left alone
    assert not (tmp_path / "carrel-jump-certs.conf.prev").exists()


def test_a_failed_check_without_a_previous_jump_drop_in_removes_the_new_one(tmp_path):
    code, f, calls, _ = apply_jump_certs(tmp_path, sshd_ok=False)
    assert code == 1
    assert not f.exists()
    assert calls == ["sshd -t"]


def test_a_failed_restart_restores_the_jump_drop_in_and_checks_before_restarting(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    code, f, calls, _ = apply_jump_certs(tmp_path, systemctl_ok=False)
    assert code == 1
    assert f.read_text() == "old\n"
    assert calls == [
        "sshd -t",
        "systemctl try-restart ssh.service",
        "sshd -t",
        "systemctl reset-failed ssh.service",
        "systemctl restart ssh.service",
    ]
    assert not (tmp_path / "carrel-jump-certs.conf.prev").exists()


def test_a_failed_restart_brings_sshd_back_when_the_unit_is_left_stopped(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    code, f, _, _ = apply_jump_certs(tmp_path, unit_state=True)
    assert code == 1
    assert f.read_text() == "old\n"
    assert (tmp_path / "unit").read_text() == "running\n"


def test_a_restored_file_that_fails_the_check_gets_no_restart(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    # The new file passes sshd -t, the restart fails, the restored file fails sshd -t.
    code, f, calls, _ = apply_jump_certs(tmp_path, systemctl_ok=False, sshd_results=[0, 1])
    assert code == 1
    assert f.read_text() == "old\n"
    assert calls == ["sshd -t", "systemctl try-restart ssh.service", "sshd -t"]


def test_a_failed_rollback_step_stops_without_calling_systemd(tmp_path):
    code, _, calls, result = apply_jump_certs(tmp_path, systemctl_ok=False, rm_fails=True)
    assert code == 1
    assert calls == ["sshd -t", "systemctl try-restart ssh.service"]  # no second check, no restart
    assert "rollback failed" in result.stderr and "unknown state" in result.stderr


def test_a_failed_restore_of_an_existing_drop_in_stops_without_calling_systemd(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    code, _, calls, result = apply_jump_certs(tmp_path, systemctl_ok=False, mv_fails=True)
    assert code == 1
    assert calls == ["sshd -t", "systemctl try-restart ssh.service"]
    assert "rollback failed" in result.stderr and "unknown state" in result.stderr


def test_a_failed_check_with_a_failed_rollback_reports_and_leaves_sshd_alone(tmp_path):
    code, _, calls, result = apply_jump_certs(tmp_path, sshd_ok=False, rm_fails=True)
    assert code == 1
    assert calls == ["sshd -t"]
    assert "rollback failed" in result.stderr and "unknown state" in result.stderr


def test_a_failed_check_with_a_failed_restore_of_an_existing_drop_in_reports(tmp_path):
    (tmp_path / "carrel-jump-certs.conf").write_text("old\n")
    code, _, calls, result = apply_jump_certs(tmp_path, sshd_ok=False, mv_fails=True)
    assert code == 1
    assert calls == ["sshd -t"]
    assert "rollback failed" in result.stderr and "unknown state" in result.stderr


def test_ksmtuned_is_disabled_masked_and_ksm_stopped_on_every_node(monkeypatch):
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    calls = []
    monkeypatch.setattr(module, "run", lambda *args, **kwargs: calls.append(args))
    for n in nodes:
        module.ksm_off(n, n is nodes[0])
    assert calls[0] == ("sh", "-c", module.KSM_OFF)
    assert [c[-2] for c in calls[1:]] == [f"root@{n['address']}" for n in nodes[1:]]
    assert all(c[-1] == module.KSM_OFF for c in calls[1:])
    assert "systemctl disable --now ksmtuned.service || true" in module.KSM_OFF
    assert "systemctl mask ksmtuned.service" in module.KSM_OFF
    assert "echo 0 > /sys/kernel/mm/ksm/run" in module.KSM_OFF


def test_the_ksm_command_succeeds_on_a_second_run_and_when_the_unit_is_absent(tmp_path):
    module = load("configure-nodes.py")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "systemctl").write_text('#!/bin/sh\n[ "$1" = disable ] && exit 5\nexit 0\n')
    (bin_dir / "systemctl").chmod(0o755)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
    run_file = tmp_path / "run"
    run_file.write_text("1\n")
    command = module.KSM_OFF.replace("/sys/kernel/mm/ksm/run", str(run_file))
    for _ in range(2):
        done = subprocess.run(["sh", "-c", command], env=env, capture_output=True, text=True, check=False)
        assert done.returncode == 0, done.stderr
        assert run_file.read_text() == "0\n"
    # No KSM in the kernel: nothing to write, still fine.
    run_file.unlink()
    done = subprocess.run(["sh", "-c", command], env=env, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def test_any_site_node_may_run_the_agent():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    assert module.agent_nodes({}, nodes) == set()
    assert module.agent_nodes({"agent_nodes": ["carrel01", "carrel02"]}, nodes) == {"carrel01", "carrel02"}
    try:
        module.agent_nodes({"agent_nodes": ["pve9"]}, nodes)
    except SystemExit as e:
        assert "not a site node" in str(e)
    else:
        raise AssertionError("pve9")


def test_an_agent_node_carries_its_transport_and_the_others_stay_on_ssh():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    entries = module.node_entries(
        nodes, {"carrel01", "carrel02"}, {"carrel01": "ab" * 32, "carrel02": "cd" * 32}
    )
    assert entries[0] == {
        "name": "carrel01",
        "target": "carrel-node",
        "transport": "agent",
        "agent_token_sha256": "ab" * 32,
        "agent_source": "10.200.0.1",
    }
    # Another node is seen at its own underlay address, with its own token.
    assert entries[1] == {
        "name": "carrel02",
        "target": "carrel02",
        "transport": "agent",
        "agent_token_sha256": "cd" * 32,
        "agent_source": nodes[1]["address"],
    }
    assert entries[2] == {"name": "carrel03", "target": "carrel03"}
    assert module.node_entries(nodes, set(), {}) == [
        {"name": n["name"], "target": n["target"]} for n in nodes
    ]


def test_another_node_routes_to_the_listener_through_the_first_node_from_its_own_address():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    unit = module.peer_unit(nodes[0], nodes[1])
    route = f"ExecStartPre=/usr/sbin/ip route replace 10.200.0.3/32 via {nodes[0]['address']} src {nodes[1]['address']}"
    assert route in unit and unit.index(route) < unit.index("ExecStart=/usr/local")


def test_infra_firewall_admits_the_agent_port_from_the_other_nodes_only():
    module = load("bootstrap-platform.py")
    [rule] = module.peer_agent(SITE, "carrel01")
    assert rule.startswith(
        f'iifname "{SITE["underlay_interface"]}" oifname "vmbr98" ip saddr {{ 192.168.19.102,'
    )
    assert "192.168.19.101" not in rule and rule.endswith("ip daddr 10.200.0.3 tcp dport 8443 accept")


def test_the_agent_token_is_made_once_and_its_digest_matches(tmp_path, monkeypatch):
    module = load("configure-nodes.py")
    monkeypatch.setattr(module, "AGENT_TOKEN", tmp_path / "agent-token")
    first = module.agent_token()
    token = (tmp_path / "agent-token").read_text()
    assert len(token) >= 40 and (tmp_path / "agent-token").stat().st_mode & 0o777 == 0o600
    assert first == hashlib.sha256(token.encode()).hexdigest()
    assert module.agent_token() == first and (tmp_path / "agent-token").read_text() == token


def test_the_agent_certificates_chain_to_the_ca_and_a_second_run_keeps_them(tmp_path):
    module = load("configure-nodes.py")
    script = module.AGENT_CERTIFICATES.replace(str(module.AGENT_CA), str(tmp_path / "ca"))
    subprocess.run(["sh", "-c", script], check=True, capture_output=True)
    d = tmp_path / "ca"
    files = {name: (d / name).read_bytes() for name in ("ca.key", "ca.pem", "server.key", "server.pem")}
    assert (d / "ca.key").stat().st_mode & 0o777 == 0o600
    subprocess.run(
        ["openssl", "verify", "-CAfile", d / "ca.pem", d / "server.pem"], check=True, capture_output=True
    )
    text = subprocess.run(
        ["openssl", "x509", "-in", d / "server.pem", "-noout", "-text"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "IP Address:10.200.0.3" in text and "TLS Web Server Authentication" in text
    subprocess.run(["sh", "-c", script], check=True, capture_output=True)
    assert {name: (d / name).read_bytes() for name in files} == files
    assert sorted(p.name for p in d.iterdir()) == sorted(files)
    # A new CA makes a new listener certificate under it.
    (d / "ca.key").unlink()
    subprocess.run(["sh", "-c", script], check=True, capture_output=True)
    assert (d / "server.pem").read_bytes() != files["server.pem"]
    subprocess.run(
        ["openssl", "verify", "-CAfile", d / "ca.pem", d / "server.pem"], check=True, capture_output=True
    )


def test_the_agent_unit_lets_running_jobs_finish():
    unit = load("configure-nodes.py").AGENT_SERVICE
    assert "KillMode=mixed" in unit and "TimeoutStopSec=4h30min" in unit
    assert "ExecStart=/usr/local/lib/carrel/carrel-agent -config /etc/carrel/agent.json" in unit


def test_the_agent_service_follows_the_site_file_without_blocking(tmp_path, monkeypatch):
    module = load("configure-nodes.py")
    calls = []
    monkeypatch.setattr(module, "run", lambda *a, **kw: calls.append(a) or "")
    monkeypatch.setattr(module.socket, "gethostname", lambda: "carrel01")
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(module, "AGENT_JSON", tmp_path / "agent.json")
    monkeypatch.setattr(module, "AGENT_UNIT", tmp_path / "carrel-agent.service")
    ssh_only = {k: v for k, v in SITE.items() if k not in ("agent_nodes", "agent_identity")}
    assert module.SITE.write_text(json.dumps(ssh_only)) and module.agent_service() == "absent"
    assert calls == []
    module.SITE.write_text(json.dumps({**ssh_only, "agent_nodes": ["carrel01"]}))
    assert module.agent_service() == "started"
    assert json.loads((tmp_path / "agent.json").read_text()) == {
        "control": "https://10.200.0.3:8443",
        "ca_file": "/etc/carrel/agent-ca/ca.pem",
        "token_file": "/etc/carrel/agent-token",
        "node": "carrel01",
    }
    assert ("systemctl", "restart", "--no-block", "carrel-agent.service") in calls
    calls.clear()
    module.SITE.write_text(json.dumps(ssh_only))
    assert module.agent_service() == "stopped"
    assert calls == [("systemctl", "disable", "--now", "--no-block", "carrel-agent.service")]


def test_a_token_rotates_only_when_asked_and_the_old_one_stays_until_then(tmp_path, monkeypatch):
    module = load("configure-nodes.py")
    monkeypatch.setattr(module, "AGENT_TOKEN", tmp_path / "agent-token")
    monkeypatch.setattr(module, "AGENT_ROTATE", tmp_path / "agent-token.rotate")
    first = module.agent_token()
    assert module.agent_token() == first
    (tmp_path / "agent-token.rotate").touch()
    second = module.agent_token()
    assert second != first and not (tmp_path / "agent-token.rotate").exists()
    assert (tmp_path / "agent-token").stat().st_mode & 0o777 == 0o600


def test_a_peer_agent_that_never_connects_is_named(tmp_path, monkeypatch):
    module = load("configure-nodes.py")
    site = {**SITE, "agent_nodes": ["carrel02", "carrel03"]}
    (tmp_path / "site.json").write_text(json.dumps(site))
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(module.socket, "gethostname", lambda: "carrel01")
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    nodes = module.targets(SITE, "carrel01")
    seen = []

    def fake(args, **kw):
        seen.append(args)
        connected = args[-2] == "root@" + nodes[1]["address"]
        assert (
            "ConnectTimeout=5" in args and args[-1] == "journalctl -u carrel-agent --since @1700000000 -o cat"
        )
        return subprocess.CompletedProcess(args, 0, '{"msg":"agent_connected"}' if connected else "", "")

    monkeypatch.setattr(module.subprocess, "run", fake)
    assert module.peers_connected(1700000000, wait=3) == ["carrel03"]
    # carrel02 is asked once, carrel03 on every round.
    assert sum(a[-2].endswith(nodes[1]["address"]) for a in seen) == 1
    assert sum(a[-2].endswith(nodes[2]["address"]) for a in seen) == 3


def test_the_handbook_names_the_rotate_files_the_code_reads():
    module = load("configure-nodes.py")
    handbook = (ROOT / "docs/operator-handbook.md").read_text()
    assert f"`{module.AGENT_ROTATE}`" in handbook
    assert f"`{module.AGENT_TOKENS}/<node>.rotate`" in handbook
    assert "bootstrap-platform.py --firewall" in handbook and "8443" in handbook


def test_ssh_config_gives_the_gateway_and_backup_the_service_key():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    legacy = "Host *\n  User root\n  IdentityFile /etc/carrel/node_key\nHost carrel-backup\n  HostName 140.113.194.229\n  Port 1121\n"
    config = module.ssh_config(legacy, [*nodes, module.GATEWAY, module.BACKUP])
    assert "Host carrel-gateway\n  HostName 10.200.0.2\n  IdentityFile /etc/carrel/service_key\n" in config
    # The hand-written address of the backup target stays; only its key is added.
    assert "Host carrel-backup\n  HostName 140.113.194.229\n  Port 1121\n" in config
    assert "Host carrel-backup\n  IdentityFile /etc/carrel/service_key\n" in config
    # Nodes keep the node key of "Host *" and get no service key.
    assert "Host carrel-node\n  HostName 10.200.0.1\nHost" in config
    assert module.ssh_config(config, [*nodes, module.GATEWAY, module.BACKUP]) == config
    # #1395: nothing connects to the jump host any more, so its entry of an earlier deploy goes.
    earlier = config.replace(
        "Host carrel-gateway\n",
        "Host carrel-jump\n  HostName 10.200.0.4\n  IdentityFile /etc/carrel/service_key\nHost carrel-gateway\n",
    )
    assert "carrel-jump" in earlier
    assert module.ssh_config(earlier, [*nodes, module.GATEWAY, module.BACKUP]) == config


def test_the_site_file_places_the_backup_target():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDfi0jmLoWN6gbNVlwexNr2qYZo5rUmEXa1EXQZFX79x comment"
    bare = {k: v for k, v in SITE.items() if k != "backup_target"}
    assert module.backup_target(bare) == (module.BACKUP, None)
    # B09's site file names its target.
    assert module.backup_target(SITE)[0]["port"] == 1121
    site = {**SITE, "backup_target": {"address": "140.113.194.229", "port": 1121, "host_key": host_key}}
    backup, pinned = module.backup_target(site)
    # Pinned under the alias alone: a node at the same address keeps its own line.
    assert pinned == (
        "carrel-backup",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDfi0jmLoWN6gbNVlwexNr2qYZo5rUmEXa1EXQZFX79x",
    )
    stanza = (
        "Host carrel-backup\n  HostName 140.113.194.229\n  Port 1121\n  HostKeyAlias carrel-backup\n"
        "  StrictHostKeyChecking yes\n  UserKnownHostsFile /etc/carrel/known_hosts\n  IdentityFile /etc/carrel/service_key\n"
    )
    # Hand-written backup entries go, above and below the block; everything else stays.
    legacy = (
        "Host *\n  User root\nHost carrel-backup\n  HostName 192.0.2.9\n  Port 2222\n"
        "host carrel-backup mirror\n  User mirror\n"
        "Match originalhost audit\n  HostName 192.0.2.7\n"
    )
    first = module.ssh_config(legacy, [*nodes, module.GATEWAY, module.BACKUP])
    # A hand-written entry for another managed target above the block stays as it was.
    first = first.replace(module.BEGIN, "Host carrel-gateway\n  User admin\n" + module.BEGIN)
    first += "Host=carrel-backup\n  Port 2222\nMatch originalhost late\n  HostName 192.0.2.8\n"
    config = module.ssh_config(first, [*nodes, module.GATEWAY, backup])
    assert (
        config.count("Host carrel-backup\n") == 1
        and stanza in config
        and "2222" not in config
        and "192.0.2.9" not in config
    )
    for kept in (
        "Host carrel-gateway\n  User admin\n",
        "Host mirror\n  User mirror\n",
        "Match originalhost audit\n  HostName 192.0.2.7\n",
        "Match originalhost late\n  HostName 192.0.2.8\n",
    ):
        assert kept in config, kept
    assert module.ssh_config(config, [*nodes, module.GATEWAY, backup]) == config
    # A file with no managed block yet keeps the other patterns of a shared Host line too.
    fresh = module.ssh_config(
        "Host *\n  User root\nHost carrel-backup mirror\n  User mirror\n", [*nodes, backup]
    )
    assert "Host mirror\n  User mirror\n" in fresh and fresh.count("Host carrel-backup\n") == 1
    for bad in (
        {"address": "backup.example", "host_key": host_key},
        {"address": "2001:db8::1", "host_key": host_key},
        {"address": "10.0.0.1", "port": 0, "host_key": host_key},
        {"address": "10.0.0.1", "port": True, "host_key": host_key},
        {"address": "10.0.0.1", "port": "22", "host_key": host_key},
        {"address": "10.0.0.1", "host_key": "ssh-rsa AAAA"},
        {"address": "10.0.0.1", "host_key": "ssh-ed25519 AAAAnot-a-key"},
        {"address": "10.0.0.1"},
    ):
        with pytest.raises(SystemExit):
            module.backup_target({**SITE, "backup_target": bad})


def test_infra_firewall_lets_the_control_plane_reach_a_private_backup_target():
    module = load("bootstrap-platform.py")
    # B09's target has a public address: no opening.
    assert module.backup_target(SITE) == []
    site = {**SITE, "backup_target": {"address": "10.10.11.112"}}
    assert module.backup_target(site) == [
        'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr 10.10.11.112 tcp dport 22 accept'
    ]
    rules = module.infra_nft(site, "carrel01")
    assert rules.index("ip daddr 10.10.11.112 tcp dport 22 accept") < rules.index("ip daddr { 10.0.0.0/8,")
    # Every range the infra firewall drops, the tailnet's too.
    assert module.backup_target({**SITE, "backup_target": {"address": "100.64.1.10", "port": 2222}}) == [
        'iifname "vmbr98" ip saddr 10.200.0.3 ip daddr 100.64.1.10 tcp dport 2222 accept'
    ]
    for bad in ({"address": "2001:db8::1"}, {"address": "10.0.0.1", "port": True}):
        with pytest.raises((SystemExit, ValueError)):
            module.backup_target({**SITE, "backup_target": bad})


def jump_calls(monkeypatch, authorized):
    module = load("configure-nodes.py")
    calls = []

    def run(*args, input=None):
        calls.append((args, input))
        if args[-1] == "cat /root/.ssh/authorized_keys 2>/dev/null || true":
            return authorized
        return ""

    monkeypatch.setattr(module, "run", run)
    assert module.jump("TOKEN") is None
    return module, calls


def test_the_jump_host_gets_the_login_check_and_loses_the_pushed_path(monkeypatch):
    sync = 'from="10.200.0.3",restrict,command="/usr/local/lib/carrel/jump-sync.py" ssh-ed25519 '
    module, calls = jump_calls(monkeypatch, f"ssh-ed25519 ADMIN admin\n{sync}SERVICE\n{sync}NODE\n")
    # The login check: the script, the url, and the token on stdin (never in the arguments).
    assert ("pct", "push", "102", module.JUMP_ACCESS, module.JUMP_ACCESS, "--perms", "755") in [
        a for a, _ in calls
    ]
    token = next((a, i) for a, i in calls if i == "TOKEN\n")
    assert "TOKEN" not in " ".join(token[0]) and "access-token" in token[0][-1]
    assert module.JUMP_ACCESS_URL in next(a[-1] for a, _ in calls if "access-url" in a[-1])
    # #1396: only jump-access.py is pushed, and sshd reads no keys file for the two users.
    assert [a[3] for a, _ in calls if a[:2] == ("pct", "push")] == [module.JUMP_ACCESS]
    assert "AuthorizedKeysFile none" in module.JUMP_CERT_SSHD.split("Match User jump,ca", 1)[1]
    # The pushed files go after sshd has the drop-in, then the control plane's lines in root's keys.
    steps = [a for a, _ in calls]
    drop_in = next(i for i, (a, x) in enumerate(calls) if x == module.JUMP_CERT_SSHD)
    removed = steps.index(("pct", "exec", "102", "--", "rm", "-f", *module.JUMP_RETIRED))
    written = next(i for i, (a, x) in enumerate(calls) if x and "authorized_keys.carrel-next" in a[-1])
    assert drop_in < removed < written
    assert calls[written][1] == "ssh-ed25519 ADMIN admin\n"
    for path in (
        "/usr/local/lib/carrel/jump-sync.py",
        "/usr/local/lib/carrel/jump-cert.py",
        "/etc/carrel-jump/jump",
        "/etc/carrel-jump/certs.json",
        "/var/lib/carrel-jump/keys.gen",
        "/var/lib/carrel-jump/certs.gen",
    ):
        assert path in module.JUMP_RETIRED
    # What the login check uses stays.
    for kept in (module.JUMP_ACCESS, "/etc/carrel-jump/access-url", "/etc/carrel-jump/access-token"):
        assert kept not in module.JUMP_RETIRED


def test_the_jump_host_keys_file_is_left_alone_when_it_has_no_pushed_lines(monkeypatch):
    _, calls = jump_calls(monkeypatch, "ssh-ed25519 ADMIN admin\n")
    assert not any("authorized_keys.carrel-next" in a[-1] for a, _ in calls)


CA = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEypPi2e="


def node_sshd_run(tmp_path, site, reload_fails=0, sshd_t="0", in_force=True, signal=None):
    """The node sshd script, its drop-in and environment against files under
    tmp_path with stub sshd and systemctl. reload_fails: how many reloads
    fail before one works. signal: sent to the script by the first reload."""
    module = load("configure-nodes.py")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "log"
    log.unlink(missing_ok=True)
    ca = tmp_path / "ca.pub"
    shown = "passwordauthentication no\\n" + (f"trustedusercakeys {ca}\\n" if in_force else "")
    (bin_dir / "sshd").write_text(
        f'#!/bin/sh\necho "sshd $*" >> {log}\n[ "$1" = -T ] && printf "{shown}"\n[ "$1" = -t ] && exit {sshd_t}\nexit 0\n'
    )
    send = f'[ "$n" = 1 ] && kill -{signal} $PPID\n' if signal else ""
    (bin_dir / "systemctl").write_text(
        f'#!/bin/sh\necho "systemctl $*" >> {log}\nn=$(grep -c "^systemctl reload" {log})\n{send}[ "$n" -le {reload_fails} ] && exit 1\nexit 0\n'
    )
    for stub in ("sshd", "systemctl"):
        (bin_dir / stub).chmod(0o755)
    conf, script = module.node_sshd_apply(
        site, str(tmp_path / "drop.conf"), str(ca), str(tmp_path / "principals"), str(bin_dir / "lock")
    )
    return conf, ["sh", "-c", script], {"PATH": f"{bin_dir}:/usr/bin:/bin"}


def default_signals():
    # A test process started as a background job or by a harness can have INT
    # ignored, and a shell cannot trap a signal that was ignored on entry.
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        signals.signal(getattr(signals, name), signals.SIG_DFL)


def apply_node_sshd(tmp_path, site, **stubs):
    conf, command, env = node_sshd_run(tmp_path, site, **stubs)
    result = subprocess.run(
        command, input=conf, text=True, capture_output=True, check=False, env=env, preexec_fn=default_signals
    )
    log = tmp_path / "log"
    calls = log.read_text().splitlines() if log.exists() else []
    return result.returncode, conf, calls


def files(tmp_path):
    return sorted(
        str(p.relative_to(tmp_path))
        for p in tmp_path.rglob("*")
        if p.is_file() and "bin" not in p.parts and p.name != "log"
    )


def test_node_root_takes_lab_certificates_for_the_principals_the_site_names(tmp_path):
    module = load("configure-nodes.py")
    (tmp_path / "drop.conf").write_text(module.NODE_SSHD)
    site = {
        "node_ssh_ca": {"key": CA + " lab-ssh-ca", "principals": ["zyx1121", "svc:carrel-admin", "zyx1121"]}
    }
    code, conf, _ = apply_node_sshd(tmp_path, site)
    assert code == 0
    assert conf.startswith(module.NODE_SSHD)
    assert f"TrustedUserCAKeys {tmp_path}/ca.pub\n" in conf
    assert f"AuthorizedPrincipalsFile {tmp_path}/principals/%u\n" in conf
    assert (tmp_path / "drop.conf").read_text() == conf
    assert (tmp_path / "ca.pub").read_text() == CA + "\n"
    assert (tmp_path / "principals/root").read_text() == "svc:carrel-admin\nzyx1121\n"
    assert files(tmp_path) == ["ca.pub", "drop.conf", "principals/root"]
    # The site drops the setting: the files go and the drop-in has keys only.
    code, conf, _ = apply_node_sshd(tmp_path, {})
    assert code == 0 and conf == module.NODE_SSHD
    assert files(tmp_path) == ["drop.conf"]
    assert (tmp_path / "drop.conf").read_text() == module.NODE_SSHD


def test_a_failed_node_sshd_apply_puts_the_previous_policy_back(tmp_path):
    module = load("configure-nodes.py")
    before = {
        "drop.conf": "previous drop-in\n",
        "ca.pub": "previous ca\n",
        "principals/root": "alice\n",
        "principals/other": "bob\n",
    }

    def seed():
        for name in ["drop.conf", "ca.pub"]:
            (tmp_path / name).write_text(before[name])
        (tmp_path / "principals").mkdir(exist_ok=True)
        for name in ["principals/root", "principals/other"]:
            (tmp_path / name).write_text(before[name])

    site = {"node_ssh_ca": {"key": CA, "principals": ["zyx1121"]}}
    for case in [{"reload_fails": 1}, {"sshd_t": "1"}, {"in_force": False}, {}]:
        seed()
        removing = case == {}
        if removing:
            # Removing the setting, with sshd -t failing: nothing is removed.
            code, _, _ = apply_node_sshd(tmp_path, {}, sshd_t="1")
        else:
            code, _, calls = apply_node_sshd(tmp_path, site, **case)
            # After a reload, the restored policy is loaded again.
            reloads = calls.count("systemctl reload ssh.service")
            assert reloads == (0 if case.get("sshd_t") else 2), (case, calls)
        assert code == 1, case
        assert files(tmp_path) == sorted(before), case
        for name, text in before.items():
            assert (tmp_path / name).read_text() == text, (case, name)
    assert module.NODE_SSHD not in (tmp_path / "drop.conf").read_text()


PREVIOUS = {
    "drop.conf": "previous drop-in\n",
    "ca.pub": "previous ca\n",
    "principals/root": "alice\n",
}


def seed_previous(tmp_path):
    (tmp_path / "principals").mkdir(exist_ok=True)
    for name, text in PREVIOUS.items():
        (tmp_path / name).write_text(text)


def assert_previous(tmp_path):
    assert files(tmp_path) == sorted(PREVIOUS)
    for name, text in PREVIOUS.items():
        assert (tmp_path / name).read_text() == text, name


def test_a_signal_during_the_node_sshd_apply_puts_the_previous_policy_back(tmp_path):
    seed_previous(tmp_path)
    site = {"node_ssh_ca": {"key": CA, "principals": ["zyx1121"]}}
    for signal in ["INT", "TERM", "HUP"]:
        code, _, calls = apply_node_sshd(tmp_path, site, signal=signal)
        assert code == 1, signal
        assert calls.count("systemctl reload ssh.service") == 2, (signal, calls)
        assert_previous(tmp_path)


def test_a_killed_node_sshd_apply_is_put_back_by_the_next_run(tmp_path):
    seed_previous(tmp_path)
    site = {"node_ssh_ca": {"key": CA, "principals": ["zyx1121"]}}
    # KILL cannot be trapped: the new policy is written and the copy is left.
    code, _, _ = apply_node_sshd(tmp_path, site, signal="KILL")
    assert code != 0
    assert (tmp_path / "principals/root").read_text() == "zyx1121\n"
    assert (tmp_path / "drop.conf.apply/complete").exists()
    # The next run puts the copy back first, then applies its own policy.
    code, _, calls = apply_node_sshd(tmp_path, site)
    assert code == 0
    assert calls.count("systemctl reload ssh.service") == 2, calls
    assert (tmp_path / "principals/root").read_text() == "zyx1121\n"
    assert not (tmp_path / "drop.conf.apply").exists()
    # Killed again, then a run that fails its own check: its restore goes back
    # to the policy before the killed run, not to the killed run's policy.
    seed_previous(tmp_path)
    apply_node_sshd(tmp_path, site, signal="KILL")
    code, _, _ = apply_node_sshd(tmp_path, site, in_force=False)
    assert code == 1
    assert_previous(tmp_path)


def test_a_copy_without_its_marker_is_never_put_back(tmp_path):
    # A kill while the copy is removed leaves part of it with no marker.
    seed_previous(tmp_path)
    (tmp_path / "drop.conf.apply").mkdir()
    (tmp_path / "drop.conf.apply/drop-in").write_text("part of a copy\n")
    site = {"node_ssh_ca": {"key": CA, "principals": ["zyx1121"]}}
    code, _, _ = apply_node_sshd(tmp_path, site, in_force=False)
    assert code == 1
    assert_previous(tmp_path)


def test_a_node_sshd_apply_waits_for_the_one_before_it(tmp_path):
    seed_previous(tmp_path)
    site = {"node_ssh_ca": {"key": CA, "principals": ["zyx1121"]}}
    conf, command, env = node_sshd_run(tmp_path, site)
    with open(tmp_path / "bin" / "lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        run = subprocess.Popen(command, stdin=subprocess.PIPE, text=True, env=env)
        run.stdin.write(conf)
        run.stdin.close()
        with pytest.raises(subprocess.TimeoutExpired):
            run.wait(timeout=1)
        # Nothing changed while the other run holds the lock.
        assert_previous(tmp_path)
    assert run.wait(timeout=10) == 0
    assert (tmp_path / "principals/root").read_text() == "zyx1121\n"
    assert not (tmp_path / "drop.conf.apply").exists()


def test_a_new_node_sshd_drop_in_that_fails_is_removed(tmp_path):
    code, _, calls = apply_node_sshd(tmp_path, {}, sshd_t="1")
    assert code == 1
    assert files(tmp_path) == []
    assert "systemctl reload ssh.service" not in calls


def test_a_bad_node_ca_setting_is_refused():
    module = load("configure-nodes.py")
    for ca in [
        {"key": "not a key", "principals": ["zyx1121"]},
        {"key": CA, "principals": []},
        {"key": CA, "principals": "zyx1121"},
        {"key": CA, "principals": ["a b"]},
        {"key": CA, "principals": ["zyx1121\nroot"]},
        {"key": CA, "principals": ["$(reboot)"]},
        {"key": CA, "principals": ["svc:"]},
        {"key": CA, "principals": ["project:robotics"]},
    ]:
        try:
            module.node_ssh_ca({"node_ssh_ca": ca})
        except SystemExit:
            continue
        raise AssertionError(ca)
    for value in ["ssh-ed25519 AAAA", ["x"]]:
        try:
            module.node_ssh_ca({"node_ssh_ca": value})
        except SystemExit:
            continue
        raise AssertionError(value)
    # Only the key type and the key are kept, never a line after them.
    key, _ = module.node_ssh_ca(
        {"node_ssh_ca": {"key": CA + "\nPermitRootLogin yes", "principals": ["zyx1121"]}}
    )
    assert key == CA


def test_the_b09_site_node_ca_setting_is_valid():
    module = load("configure-nodes.py")
    key, principals = module.node_ssh_ca(SITE)
    assert key.startswith("ecdsa-sha2-nistp256 ") and principals


IDENTITY = {
    "ca_url": "https://ca.winlab.tw",
    "lab_root": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    "provisioner": "5Ys6ZRy1hvsI-FHi_831uQptxvkKQ3vtGxyz-TzbwGw",
    "certificate_nodes": ["carrel02"],
    "domain": "agent.carrel.winlab.tw",
}


def test_agent_identity_is_checked_before_anything_changes():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    agents = {"carrel01", "carrel02"}
    assert module.agent_identity({**SITE, "agent_identity": IDENTITY}, nodes, agents) == IDENTITY
    no_identity = {k: v for k, v in SITE.items() if k != "agent_identity"}
    assert module.agent_identity(no_identity, nodes, agents) is None
    # The B09 site file's own identity passes the same checks.
    assert module.agent_identity(SITE, nodes, set(SITE["agent_nodes"]))["certificate_nodes"] == sorted(
        SITE["agent_nodes"]
    )
    for bad, says in [
        ({**IDENTITY, "ca_url": "http://ca.winlab.tw"}, "https URL"),
        ({**IDENTITY, "ca_url": "https://ca.winlab.tw/x"}, "https URL"),
        ({**IDENTITY, "provisioner": "short"}, "key id"),
        ({**IDENTITY, "lab_root": "not a certificate"}, "PEM"),
        ({**IDENTITY, "lab_root": IDENTITY["lab_root"] * 2}, "PEM"),
        ({**IDENTITY, "certificate_nodes": ["carrel03"]}, "not in agent_nodes"),
        ({**IDENTITY, "token": "x"}, "takes ca_url"),
        ({**IDENTITY, "certificate_nodes": "carrel02"}, "must be a list"),
        ({k: v for k, v in IDENTITY.items() if k != "domain"}, "domain is required"),
    ]:
        try:
            module.agent_identity({**SITE, "agent_identity": bad}, nodes, agents)
        except SystemExit as e:
            assert says in str(e), (bad, e)
        else:
            raise AssertionError(bad)


def test_a_certificate_node_carries_its_name_and_no_token():
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    entries = module.node_entries(
        nodes,
        {"carrel01", "carrel02"},
        {"carrel01": "ab" * 32, "carrel02": "cd" * 32},
        {"carrel02": module.agent_certificate_name(SITE, "carrel02")},
    )
    assert entries[0]["agent_token_sha256"] == "ab" * 32 and "agent_certificate" not in entries[0]
    assert entries[1] == {
        "name": "carrel02",
        "target": "carrel02",
        "transport": "agent",
        "agent_source": nodes[1]["address"],
        "agent_certificate": "carrel02.b09.agent.carrel.winlab.tw",
    }


def test_the_agent_config_names_its_certificate_with_agent_identity(tmp_path, monkeypatch):
    module = load("configure-nodes.py")
    calls = []
    monkeypatch.setattr(module, "run", lambda *a, **kw: calls.append(a) or "")
    monkeypatch.setattr(module.socket, "gethostname", lambda: "carrel01")
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(module, "AGENT_JSON", tmp_path / "agent.json")
    monkeypatch.setattr(module, "AGENT_UNIT", tmp_path / "carrel-agent.service")
    monkeypatch.setattr(module, "AGENT_LAB_ROOT", tmp_path / "lab-root.pem")
    monkeypatch.setattr(module, "AGENT_IDENTITY", tmp_path / "agent-identity")
    module.SITE.write_text(
        json.dumps(
            {**SITE, "agent_nodes": ["carrel01"], "agent_identity": {**IDENTITY, "certificate_nodes": []}}
        )
    )
    assert module.agent_service() == "started"
    assert json.loads((tmp_path / "agent.json").read_text()) == {
        "control": "https://10.200.0.3:8443",
        "ca_file": "/etc/carrel/agent-ca/ca.pem",
        "token_file": "/etc/carrel/agent-token",
        "node": "carrel01",
        "cert_file": str(tmp_path / "agent-identity/agent.crt"),
        "key_file": str(tmp_path / "agent-identity/agent.key"),
        "certificate_name": "carrel01.b09.agent.carrel.winlab.tw",
        "ca_url": "https://ca.winlab.tw",
        "lab_root_file": str(tmp_path / "lab-root.pem"),
    }
    assert (tmp_path / "lab-root.pem").read_text() == IDENTITY["lab_root"]
    assert (tmp_path / "agent-identity").stat().st_mode & 0o777 == 0o700


def test_the_listener_gets_the_lab_root_and_drops_it_without_agent_identity(monkeypatch):
    module = load("configure-nodes.py")
    calls = []
    monkeypatch.setattr(module, "run", lambda *a, **kw: calls.append((a, kw.get("input"))) or "")
    assert module.listener_identity(SITE, None) == (
        {"agent_client_ca_file": None, "agent_provisioner": None},
        {},
    )
    assert calls == []
    client, names = module.listener_identity(SITE, IDENTITY)
    assert client == {
        "agent_client_ca_file": "/etc/carrel/agent/lab-root.pem",
        "agent_provisioner": IDENTITY["provisioner"],
    }
    assert names == {"carrel02": "carrel02.b09.agent.carrel.winlab.tw"}
    [(args, given)] = calls
    assert args[:4] == ("pct", "exec", "100", "--") and given == IDENTITY["lab_root"]


def test_a_failed_deploy_puts_the_listeners_lab_root_back():
    assert "etc/carrel/agent/lab-root.pem" in load("install-control.py").CONFIGURED


def plugin(name="snap", version="1.0.0", body=b"#!/bin/sh\necho hi\n", **flags):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        info = tarfile.TarInfo("plugin")
        info.size, info.mode = len(body), 0o777
        tar.addfile(info, io.BytesIO(body))
    blob = data.getvalue()
    return {
        "name": name,
        "version": version,
        "url": f"https://example.org/{name}.tar.gz",
        "sha256": hashlib.sha256(blob).hexdigest(),
        **flags,
    }, blob


@pytest.mark.parametrize(
    "bad",
    [
        {"name": "Snap"},
        {"name": "a b"},
        {"name": "../x"},
        {"version": "1.0"},
        {"version": "1.0.0;rm"},
        {"sha256": "ABC"},
        {"url": "http://example.org/x"},
        {"url": "https://x/'a"},
        {"network": "yes"},
        {"memory_max": "lots"},
        {"tasks_max": "0"},
        {"cpu_quota": "100"},
        {"extra": 1},
    ],
)
def test_a_bad_plugin_entry_stops_the_deploy(bad):
    module = load("configure-nodes.py")
    p, _ = plugin()
    with pytest.raises(SystemExit):
        module.plugin_list({"plugins": [{**p, **bad}]})


def test_plugin_names_are_unique():
    module = load("configure-nodes.py")
    p, _ = plugin()
    with pytest.raises(SystemExit):
        module.plugin_list({"plugins": [p, p]})
    assert module.plugin_list({}) == []


def test_the_stage_must_hold_each_artifact_with_its_checksum(tmp_path):
    module = load("configure-nodes.py")
    p, blob = plugin()
    with pytest.raises(SystemExit, match="not in the stage"):
        module.plugin_check_stage([p], tmp_path)
    (tmp_path / module.plugin_artifact(p)).write_bytes(blob + b"x")
    with pytest.raises(SystemExit, match="does not match"):
        module.plugin_check_stage([p], tmp_path)
    (tmp_path / module.plugin_artifact(p)).write_bytes(blob)
    module.plugin_check_stage([p], tmp_path)


def test_the_units_keep_the_sandbox_and_open_only_what_a_plugin_asks_for():
    module = load("configure-nodes.py")
    sock, service = module.plugin_units(plugin()[0])
    assert "SocketMode=0600" in sock and "SocketUser=root" in sock and "RemoveOnStop=yes" in sock
    assert "DynamicUser=yes" in service and "IPAddressDeny=any" in service
    assert "RestrictAddressFamilies=AF_UNIX\n" in service and "EnvironmentFile" not in service
    _, service = module.plugin_units(plugin(network=True, env_file=True)[0])
    assert "IPAddressDeny" not in service and "AF_INET6" in service
    assert "EnvironmentFile=/etc/carrel/plugins/snap.env" in service


def test_the_service_has_resource_limits_a_site_file_can_raise():
    module = load("configure-nodes.py")
    _, service = module.plugin_units(plugin()[0])
    assert "TasksMax=256\n" in service and "MemoryMax=512M\n" in service and "CPUQuota=100%\n" in service
    p = {**plugin()[0], "tasks_max": 1024, "memory_max": "2G", "cpu_quota": "200%"}
    assert module.plugin_list({"plugins": [p]}) == [p]
    _, service = module.plugin_units(p)
    assert "TasksMax=1024\n" in service and "MemoryMax=2G\n" in service and "CPUQuota=200%\n" in service


def apply(module, tmp_path, plugins):
    units, lib, artifacts = (tmp_path / d for d in ("units", "lib", "artifacts"))
    for d in (units, lib, artifacts):
        d.mkdir(exist_ok=True)
    for p, blob in plugins:
        (artifacts / module.plugin_artifact(p)).write_bytes(blob)
    log = tmp_path / "systemctl.log"
    systemctl = tmp_path / "systemctl"
    systemctl.write_text(f'#!/bin/sh\necho "$*" >> {log}\n')
    systemctl.chmod(0o755)
    log.write_text("")
    # The checker fails for any plugin named in <tmp>/fail as "name version".
    checker = tmp_path / "checker"
    checker.write_text(
        f'#!/bin/sh\necho "$2 $4" >> {tmp_path}/checks.log\n! grep -qx "$2 $4" {tmp_path}/fail 2>/dev/null\n'
    )
    checker.chmod(0o755)
    script = module.plugin_apply(
        [p for p, _ in plugins], str(units), str(lib), str(artifacts), str(systemctl), str(checker)
    )
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
    return result, log.read_text().splitlines(), units, lib, artifacts


def test_apply_installs_upgrades_and_removes_plugins(tmp_path):
    module = load("configure-nodes.py")
    snap, freeze = plugin(), plugin("freeze")
    result, calls, units, lib, artifacts = apply(module, tmp_path, [snap, freeze])
    assert result.returncode == 0, result.stderr
    assert (lib / "snap/current").resolve() == lib / "snap/1.0.0"
    assert oct((lib / "snap/1.0.0/plugin").stat().st_mode & 0o777) == "0o755"
    assert (units / "carrel-plugin-freeze.socket").read_text() == module.plugin_units(freeze[0])[0]
    assert (
        "enable --now carrel-plugin-snap.socket" in calls
        and "try-restart carrel-plugin-snap.service" in calls
    )

    # The same list again changes nothing and restarts nothing.
    result, calls, *_ = apply(module, tmp_path, [snap, freeze])
    assert result.returncode == 0 and not [c for c in calls if "restart" in c]

    # A new version of one plugin, the other dropped.
    snap2 = plugin(version="1.1.0", body=b"#!/bin/sh\necho two\n")
    result, calls, units, lib, artifacts = apply(module, tmp_path, [snap2])
    assert result.returncode == 0, result.stderr
    assert (lib / "snap/current").resolve() == lib / "snap/1.1.0"
    assert not (lib / "snap/1.0.0").exists() and not (lib / "freeze").exists()
    assert not (units / "carrel-plugin-freeze.socket").exists()
    assert sorted(f.name for f in artifacts.iterdir()) == ["plugin-snap-1.1.0.tar.gz"]
    assert "disable --now carrel-plugin-freeze.socket carrel-plugin-freeze.service" in calls
    assert "try-restart carrel-plugin-snap.service" in calls

    # An empty list removes everything carrel installed.
    result, calls, units, lib, _ = apply(module, tmp_path, [])
    assert result.returncode == 0 and not list(units.iterdir()) and not list(lib.iterdir())


def test_apply_keeps_the_old_version_when_the_new_one_does_not_answer(tmp_path):
    module = load("configure-nodes.py")
    snap = plugin()
    result, *_ = apply(module, tmp_path, [snap])
    assert result.returncode == 0, result.stderr
    snap2 = plugin(version="1.1.0", body=b"#!/bin/sh\necho two\n")
    (tmp_path / "fail").write_text("snap 1.1.0\n")
    result, calls, _, lib, _ = apply(module, tmp_path, [snap2])
    assert result.returncode != 0 and "did not answer: kept 1.0.0" in result.stderr
    assert (lib / "snap/current").resolve() == lib / "snap/1.0.0"
    assert (lib / "snap/1.0.0").exists() and (lib / "snap/1.1.0").exists()
    assert calls.count("try-restart carrel-plugin-snap.service") == 2

    # The next run checks the new version again, and prunes once it answers.
    (tmp_path / "fail").write_text("")
    result, _, _, lib, _ = apply(module, tmp_path, [snap2])
    assert result.returncode == 0, result.stderr
    assert (lib / "snap/current").resolve() == lib / "snap/1.1.0"
    assert not (lib / "snap/1.0.0").exists()


def test_apply_reports_a_first_install_that_does_not_answer(tmp_path):
    module = load("configure-nodes.py")
    (tmp_path / "fail").write_text("snap 1.0.0\n")
    result, *_ = apply(module, tmp_path, [plugin()])
    assert result.returncode != 0 and "no earlier version" in result.stderr


def test_apply_checks_only_a_plugin_that_changed(tmp_path):
    module = load("configure-nodes.py")
    snap = plugin()
    apply(module, tmp_path, [snap])
    checks = (tmp_path / "checks.log").read_text().splitlines()
    assert checks == ["snap 1.0.0"]
    apply(module, tmp_path, [snap])
    assert (tmp_path / "checks.log").read_text().splitlines() == checks


def test_apply_changes_nothing_when_an_artifact_is_wrong(tmp_path):
    module = load("configure-nodes.py")
    snap = plugin()
    apply(module, tmp_path, [snap])
    bad = ({**plugin("freeze")[0]}, b"not the artifact")
    result, calls, units, *_ = apply(module, tmp_path, [snap, bad])
    assert result.returncode != 0 and "does not match" in result.stderr
    assert calls == [] and not (units / "carrel-plugin-freeze.socket").exists()


def test_apply_refuses_an_artifact_without_a_top_level_program(tmp_path):
    module = load("configure-nodes.py")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        info = tarfile.TarInfo("bin/plugin")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"hi"))
    blob = data.getvalue()
    p = {**plugin()[0], "sha256": hashlib.sha256(blob).hexdigest()}
    result, _, units, *_ = apply(module, tmp_path, [(p, blob)])
    assert result.returncode != 0 and "no plugin program" in result.stderr
    assert not (units / "carrel-plugin-snap.socket").exists()
    assert not (tmp_path / "lib/snap/1.0.0.next").exists()


def test_apply_leaves_units_whose_name_is_not_a_plugin_name(tmp_path):
    module = load("configure-nodes.py")
    apply(module, tmp_path, [plugin()])
    (tmp_path / "units/carrel-plugin-.socket").write_text("x")
    (tmp_path / "units/carrel-plugin-A_b.socket").write_text("x")
    result, _, units, lib, _ = apply(module, tmp_path, [])
    assert result.returncode == 0 and lib.exists() and not (lib / "snap").exists()
    assert sorted(f.name for f in units.iterdir()) == ["carrel-plugin-.socket", "carrel-plugin-A_b.socket"]


def artifact(members):
    """A .tar.gz of (name, type, data or link target) members."""
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name, kind, value in members:
            info = tarfile.TarInfo(name)
            if kind == "link":
                info.type, info.linkname = tarfile.SYMTYPE, value
                tar.addfile(info)
            else:
                info.size = len(value)
                tar.addfile(info, io.BytesIO(value))
    blob = data.getvalue()
    return {**plugin()[0], "sha256": hashlib.sha256(blob).hexdigest()}, blob


def test_apply_refuses_a_link_in_the_artifact_and_touches_nothing_outside(tmp_path):
    module = load("configure-nodes.py")
    secret = tmp_path / "secret"
    secret.write_text("key")
    secret.chmod(0o600)
    for members in (
        [("plugin", "link", str(secret))],
        [("plugin", "file", b"#!/bin/sh\n"), ("lib", "link", "/etc")],
    ):
        result, calls, units, *_ = apply(module, tmp_path, [artifact(members)])
        assert result.returncode != 0 and "only files and directories" in result.stderr
        assert oct(secret.stat().st_mode & 0o777) == "0o600" and calls == []
        assert not (units / "carrel-plugin-snap.socket").exists()
        assert not (tmp_path / "lib/snap/1.0.0.next").exists()


def test_a_failed_restart_is_reported_and_keeps_the_mark(tmp_path):
    module = load("configure-nodes.py")
    snap = plugin()
    apply(module, tmp_path, [snap])
    systemctl = tmp_path / "systemctl"
    systemctl.write_text('#!/bin/sh\ncase "$1" in try-restart) exit 1;; esac\n')
    again = plugin(body=b"#!/bin/sh\necho fixed\n")
    (tmp_path / "artifacts" / module.plugin_artifact(again[0])).write_bytes(again[1])
    script = module.plugin_apply(
        [again[0]],
        str(tmp_path / "units"),
        str(tmp_path / "lib"),
        str(tmp_path / "artifacts"),
        str(systemctl),
        str(tmp_path / "checker"),
    )
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False)
    assert result.returncode != 0 and "the restart failed" in result.stderr
    assert (tmp_path / "lib/snap/.restart").exists()


def test_a_run_that_fails_halfway_still_restarts_the_next_time(tmp_path):
    module = load("configure-nodes.py")
    snap, freeze = plugin(), plugin("freeze")
    apply(module, tmp_path, [snap, freeze])
    snap2 = plugin(version="1.1.0", body=b"#!/bin/sh\necho two\n")
    broken = artifact([("bin/plugin", "file", b"x")])
    broken = ({**broken[0], "name": "freeze", "version": "2.0.0"}, broken[1])
    result, calls, *_ = apply(module, tmp_path, [snap2, broken])
    assert result.returncode != 0 and calls == []
    # The broken plugin is fixed: snap, unpacked last time, still restarts.
    result, calls, _, lib, _ = apply(module, tmp_path, [snap2, freeze])
    assert result.returncode == 0, result.stderr
    assert "try-restart carrel-plugin-snap.service" in calls
    assert not (lib / "snap/.restart").exists()


def test_a_release_replaced_under_the_same_version_is_installed(tmp_path):
    module = load("configure-nodes.py")
    apply(module, tmp_path, [plugin()])
    again = plugin(body=b"#!/bin/sh\necho fixed\n")
    result, calls, _, lib, _ = apply(module, tmp_path, [again])
    assert result.returncode == 0, result.stderr
    assert (lib / "snap/1.0.0/plugin").read_bytes() == b"#!/bin/sh\necho fixed\n"
    assert "try-restart carrel-plugin-snap.service" in calls


def test_ssh_config_keeps_the_node_key_line_for_older_releases():
    # A release from before #604 keeps "Host *" as it finds it, so the line
    # stays after the key goes: ssh skips a missing file (#604 review).
    module = load("configure-nodes.py")
    nodes = module.targets(SITE, "carrel01")
    infra = [*nodes, module.GATEWAY, module.BACKUP]
    legacy = "Host *\n  User root\n  IdentityFile /etc/carrel/node_key\n  IdentitiesOnly yes\n"
    config = module.ssh_config(legacy, infra)
    assert config.count("  IdentityFile /etc/carrel/node_key\n") == 1
    assert module.ssh_config(config, infra) == config


def test_no_node_agent_line_once_every_node_uses_the_agent():
    module = load("configure-nodes.py")
    line = module.authorized_line(KEY, "192.168.19.101")
    existing = "ssh-ed25519 ADMIN admin\n" + line + "\n"
    assert module.merge_authorized(existing, None, KEY) == "ssh-ed25519 ADMIN admin\n"


SSH_CONFIG = (
    "Host *\n  User root\n  IdentityFile /etc/carrel/node_key\n  IdentitiesOnly yes\n"
    "# carrel nodes begin\nHost carrel-gateway\n  HostName 10.200.0.2\n"
    "  IdentityFile /etc/carrel/service_key\n# carrel nodes end\n"
)


def retire_fakes(monkeypatch, tmp_path, site, live=None, answers=None):
    """answers: per ssh call, whether the host answers ok; default always."""
    module = load("configure-nodes.py")
    monkeypatch.setattr(module.socket, "gethostname", lambda: "carrel01")
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    module.SITE.write_text(json.dumps(site))
    monkeypatch.setattr(module, "AUTHORIZED", tmp_path / "authorized_keys")
    module.AUTHORIZED.write_text(
        "ssh-ed25519 ADMIN admin\n" + module.authorized_line(KEY, "192.168.19.101") + "\n"
    )
    names = [n["name"] for n in module.targets(site, "carrel01")]
    live = live if live is not None else [{"name": n, "transport": "agent"} for n in names]
    state = {
        "key": True,
        "ssh_config": SSH_CONFIG,
        "probe": None,
        "101": f'from="10.200.0.3",restrict,command="{module.GATEWAY_SYNC}" ssh-ed25519 SERVICE\n'
        f'from="10.200.0.3",restrict,command="{module.GATEWAY_SYNC}" {KEY} root@ct100\n',
    }
    answers = list(answers or [])
    order = []

    def ct(*args, input=None):
        command = " ".join(args)
        if command.startswith("sh -c test -f"):
            return "yes\n" if state["key"] else ""
        if args == ("cat", "/etc/carrel/config.json"):
            return json.dumps({"nodes": live})
        if args == ("cat", module.NODE_KEY + ".pub"):
            return KEY + " root@ct100\n"
        if args == ("cat", "/etc/carrel/ssh_config"):
            return state["ssh_config"]
        if "ssh_config.retire" in command and args[0] == "sh":
            state["probe"] = input
            return ""
        if args[:2] == ("ssh", "-F"):
            config = state["probe"] if args[2].endswith(".retire") else state["ssh_config"]
            order.append(f"check {args[-1]} {'probe' if args[2].endswith('.retire') else 'live'}")
            assert "node_key" not in config or not args[2].endswith(".retire")
            if answers and not answers.pop(0):
                raise SystemExit("ssh failed")
            return json.dumps({"ok": True})
        if args[0] == "rm":
            if module.NODE_KEY in args:
                order.append("rm key")
                state["key"] = False
            return ""
        raise AssertionError(args)

    def run(*args, input=None):
        container = args[2]
        if "cat /root/.ssh/authorized_keys" in args[-1]:
            return state[container]
        order.append("drop " + container)
        state[container] = input
        return ""

    monkeypatch.setattr(module, "ct", ct)
    monkeypatch.setattr(module, "run", run)
    return module, state, order


ALL_AGENT = {**SITE, "agent_nodes": ["carrel01", "carrel02", "carrel03", "carrel04"], "ssh_jump": True}


def test_retiring_the_node_key_probes_first_and_removes_it_last(monkeypatch, tmp_path):
    module, state, order = retire_fakes(monkeypatch, tmp_path, ALL_AGENT)
    assert module.retire_node_key() == {"node_key": "removed"}
    assert order == [
        "check carrel-gateway probe",
        "drop 101",
        "check carrel-gateway live",
        "rm key",
    ]
    # ssh_config keeps its line; the key is gone from every authorized_keys.
    assert state["ssh_config"] == SSH_CONFIG
    assert KEY.split()[1] not in state["101"] and "ssh-ed25519 SERVICE" in state["101"]
    assert module.AUTHORIZED.read_text() == "ssh-ed25519 ADMIN admin\n"
    assert module.retire_node_key() == {"node_key": "absent"}


def test_a_failed_service_key_probe_changes_nothing(monkeypatch, tmp_path):
    module, state, order = retire_fakes(monkeypatch, tmp_path, ALL_AGENT, answers=[False])
    with pytest.raises(
        SystemExit, match="carrel-gateway did not answer with the service key alone; the node key is kept"
    ):
        module.retire_node_key()
    assert order == ["check carrel-gateway probe"]
    assert state["key"] and KEY.split()[1] in state["101"]
    assert KEY in module.AUTHORIZED.read_text()


def test_the_node_key_stays_while_a_node_uses_ssh(monkeypatch, tmp_path):
    site = {**SITE, "agent_nodes": ["carrel01", "carrel02", "carrel03"]}
    module, state, order = retire_fakes(monkeypatch, tmp_path, site)
    assert module.retire_node_key() == {"node_key": "kept"} and order == []
    # The site file says agent, but the running control plane still uses SSH for one.
    live = [{"name": n, "transport": "agent"} for n in ("carrel01", "carrel02", "carrel03")]
    module, state, order = retire_fakes(monkeypatch, tmp_path, ALL_AGENT, live=[*live, {"name": "carrel04"}])
    assert module.retire_node_key() == {"node_key": "kept"} and order == []
    assert state["key"] and KEY in module.AUTHORIZED.read_text()


def test_a_failed_deploy_retires_the_key_it_made_though_the_site_still_asks_for_ssh(monkeypatch, tmp_path):
    """#934: the site file puts carrel04 on SSH, undo() restored an all-agent config.json."""
    site = {**SITE, "agent_nodes": ["carrel01", "carrel02", "carrel03"], "ssh_jump": True}
    module, state, order = retire_fakes(monkeypatch, tmp_path, site)
    assert module.retire_node_key(restored=True) == {"node_key": "removed"}
    assert order[-1] == "rm key" and not state["key"]
    assert KEY.split()[1] not in state["101"] and "ssh-ed25519 SERVICE" in state["101"]
    assert module.AUTHORIZED.read_text() == "ssh-ed25519 ADMIN admin\n"


def test_a_restored_config_that_still_uses_ssh_keeps_the_key(monkeypatch, tmp_path):
    site = {**SITE, "agent_nodes": ["carrel01", "carrel02", "carrel03"], "ssh_jump": True}
    live = [{"name": n, "transport": "agent"} for n in ("carrel01", "carrel02", "carrel03")]
    module, state, order = retire_fakes(monkeypatch, tmp_path, site, live=[*live, {"name": "carrel04"}])
    assert module.retire_node_key(restored=True) == {"node_key": "kept"} and order == []
    assert state["key"] and KEY in module.AUTHORIZED.read_text()
    assert KEY.split()[1] in state["101"]


def test_a_deploy_retires_the_node_key_after_the_agents_and_a_rollback_does_not():
    source = (ROOT / "scripts/install-control.py").read_text()
    deploy = source.index("    agents(stage)\n")
    assert source.rindex('"--retire-node-key"') > deploy
    # Only undo() of a failed deploy retires one early, for a key that run made (#934).
    assert source.index('"--retire-node-key"') < source.index("def host(")
    assert (
        "--retire-node-key" not in source[source.index("def agents(") : source.index("def previous_stage(")]
    )


def test_the_probe_drops_every_spelling_of_the_node_key(monkeypatch, tmp_path):
    module, state, _ = retire_fakes(monkeypatch, tmp_path, ALL_AGENT)
    state["ssh_config"] = SSH_CONFIG.replace(
        "  IdentityFile /etc/carrel/node_key\n",
        '  identityfile="/etc/carrel/node_key"\n  IdentityFile=/etc/carrel/node_key\n',
    )
    assert module.retire_node_key() == {"node_key": "removed"}
    assert "node_key" not in state["probe"]


def test_a_failed_check_after_the_drop_puts_the_lines_back(monkeypatch, tmp_path):
    module, state, _ = retire_fakes(monkeypatch, tmp_path, ALL_AGENT, answers=[True, False])
    before = state["101"]
    with pytest.raises(
        SystemExit, match="carrel-gateway did not answer after its node-key line went; the node key is kept"
    ):
        module.retire_node_key()
    assert state["101"] == before
    assert state["key"] and KEY in module.AUTHORIZED.read_text()


def bootstrap_calls(monkeypatch, tmp_path, site, has_caddy=False):
    """What bootstrap-platform.py does on the first exit node of site."""
    module = load("bootstrap-platform.py")
    (tmp_path / "site.json").write_text(json.dumps(site))
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(module, "run", lambda *args, **kwargs: site["exit_nodes"][0])
    calls = []
    for name in ("ct", "packages", "caddy", "dns", "infra_firewall"):
        monkeypatch.setattr(
            module, name, lambda *args, _name=name, **kwargs: calls.append((_name, *args[:2]))
        )
    monkeypatch.setattr(module, "has_caddy", lambda vmid: has_caddy)
    monkeypatch.setattr(module, "write", lambda *args, **kwargs: False)
    monkeypatch.setattr(module, "ct_template_file", lambda *args: "local:vztmpl/t")
    monkeypatch.setattr(sys, "argv", ["bootstrap-platform.py", "--admin-key", "k"])
    module.main()
    return calls


def test_bootstrap_installs_caddy_only_where_the_site_has_a_gateway(monkeypatch, tmp_path):
    # Issue #991: with no_gateway CT 101 is the tenant resolver alone.
    site = {k: v for k, v in SITE.items() if k not in ("ssh_jump", "fetch")}
    for no_gateway in (True, False):
        calls = bootstrap_calls(monkeypatch, tmp_path, {**site, "no_gateway": True} if no_gateway else site)
        assert (("caddy", 101) in calls) == (not no_gateway)
        assert ("packages", 101, "resolver" if no_gateway else "gateway") in calls
        assert ("ct", 101, "carrel-gateway") in calls
        assert [c[:2] for c in calls if c[0] == "dns"] == [("dns", 101)]
    # A gateway from an earlier run: the sync script would refuse the hosts
    # alone, so bootstrap stops and says how to remove it.
    with pytest.raises(SystemExit, match="rm /usr/local/bin/caddy"):
        bootstrap_calls(monkeypatch, tmp_path, {**site, "no_gateway": True}, has_caddy=True)
    assert ("caddy", 101) in bootstrap_calls(monkeypatch, tmp_path, site, has_caddy=True)


def run_sh(script):
    subprocess.run(["sh", "-c", script], check=True, capture_output=True)


def openssl_text(path):
    return subprocess.run(
        ["openssl", "x509", "-in", path, "-noout", "-text"], check=True, capture_output=True, text=True
    ).stdout


def test_the_pairing_certificate_names_the_public_address_and_chains_to_the_agent_ca(tmp_path, monkeypatch):
    # #1147: the private site pins the agent CA and dials the public address.
    module = load("configure-nodes.py")
    d = tmp_path / "ca"
    run_sh(module.AGENT_CERTIFICATES.replace(str(module.AGENT_CA), str(d)))
    monkeypatch.setattr(module, "AGENT_CA", d)
    run_sh(module.pairing_certificate("140.113.60.184"))
    subprocess.run(
        ["openssl", "verify", "-CAfile", d / "ca.pem", d / "pairing.pem"], check=True, capture_output=True
    )
    text = openssl_text(d / "pairing.pem")
    assert "IP Address:140.113.60.184" in text and "TLS Web Server Authentication" in text
    assert "CA:FALSE" in text and "IP Address:10.200.0.3" not in text
    assert (d / "pairing.key").stat().st_mode & 0o777 == 0o600
    kept = (d / "pairing.pem").read_bytes()
    run_sh(module.pairing_certificate("140.113.60.184"))
    assert (d / "pairing.pem").read_bytes() == kept
    assert not any(p.name.endswith((".csr", ".ext", ".next")) for p in d.iterdir())
    # Another address gets a certificate of its own.
    run_sh(module.pairing_certificate("140.113.60.185"))
    assert "IP Address:140.113.60.185" in openssl_text(d / "pairing.pem")
    with pytest.raises(ValueError):
        module.pairing_certificate("140.113.60.184; rm -rf /")


def test_the_private_site_ca_is_made_once_and_is_not_the_agent_ca(tmp_path):
    module = load("configure-nodes.py")
    d = tmp_path / "private"
    script = module.PRIVATE_SITE_CA_CERTIFICATE.replace(module.PRIVATE_SITE_CA, str(d))
    run_sh(script)
    text = openssl_text(d / "ca.pem")
    assert "CA:TRUE, pathlen:0" in text and "Certificate Sign" in text
    assert (d / "ca.key").stat().st_mode & 0o777 == 0o600 and (d / "ca.pem").stat().st_mode & 0o777 == 0o644
    kept = {n: (d / n).read_bytes() for n in ("ca.key", "ca.pem")}
    run_sh(script)
    assert {n: (d / n).read_bytes() for n in kept} == kept
    agent = tmp_path / "agent"
    run_sh(module.AGENT_CERTIFICATES.replace(str(module.AGENT_CA), str(agent)))
    assert (agent / "ca.pem").read_bytes() != kept["ca.pem"]


def test_the_pairing_listener_sets_its_keys_only_when_the_site_turns_it_on(monkeypatch):
    module = load("configure-nodes.py")
    calls = []
    monkeypatch.setattr(module, "run", lambda *a, **kw: calls.append(a) or "")
    off = module.pairing_listener({**SITE, "pairing_listener": False})
    assert off == {k: None for k in module.PAIRING_KEYS} and len(off) == 7 and calls == []
    on = module.pairing_listener({**SITE, "pairing_listener": True})
    assert on == {
        "pairing_listen": "10.200.0.3:8444",
        "pairing_url": "https://140.113.60.184:8444",
        "pairing_cert_file": "/etc/carrel/agent/pairing.pem",
        "pairing_key_file": "/etc/carrel/agent/pairing.key",
        "pairing_ca_file": "/etc/carrel/agent/pairing-ca.pem",
        "private_site_ca_cert_file": "/etc/carrel/private-site-ca/ca.pem",
        "private_site_ca_key_file": "/etc/carrel/private-site-ca/ca.key",
    }
    pushes = [a for a in calls if a[:2] == ("pct", "push")]
    assert [(str(a[3]).rsplit("/", 1)[1], a[4], a[6]) for a in pushes] == [
        ("pairing.pem", "/etc/carrel/agent/pairing.pem.next", "644"),
        ("pairing.key", "/etc/carrel/agent/pairing.key.next", "600"),
        ("ca.pem", "/etc/carrel/agent/pairing-ca.pem.next", "644"),
    ]
    # The agent CA's key never goes to CT 100.
    assert not any("ca.key" in str(x) for a in pushes for x in a)
    assert any(a[-1] == module.PRIVATE_SITE_CA_CERTIFICATE for a in calls)
    assert (
        "pct",
        "exec",
        "100",
        "--",
        "chown",
        "-R",
        "carrel:carrel",
        "/etc/carrel/private-site-ca",
    ) in calls


def test_the_infra_firewall_admits_the_pairing_dnat_to_the_control_plane_only(monkeypatch):
    module = load("bootstrap-platform.py")
    written = {}
    monkeypatch.setattr(
        module, "write", lambda path, data, mode=0o644: written.__setitem__(path, data) or True
    )
    monkeypatch.setattr(module, "run", lambda *a, **k: None)
    module.infra_firewall(SITE, "carrel01")
    rules = [line.strip() for line in written["/etc/carrel/infra.nft"].splitlines()]
    rule = 'oifname "vmbr98" ct status dnat ip daddr 10.200.0.3 tcp dport 8444 accept'
    assert [r for r in rules if "8444" in r] == [rule]
    assert rules.index(rule) < rules.index('oifname "vmbr98" counter drop')


def test_a_private_site_takes_no_ssh_push(monkeypatch, tmp_path, capsys):
    # #1116: install.sh and carrel-agent -pair set a private node up; nothing
    # goes to it over SSH, and no command runs at all.
    module = load("configure-nodes.py")
    (tmp_path / "site.json").write_text(
        json.dumps({"private": True, "nodes": [{"name": "n1", "address": "10.9.0.1"}]})
    )
    monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
    calls = []
    monkeypatch.setattr(module, "run", lambda *a, **k: calls.append(a) or "")
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: calls.append(a))
    module.main()
    assert calls == []
    assert json.loads(capsys.readouterr().out) == {"private": True, "pushed": []}


def test_the_jump_access_token_is_made_once_in_ct_100_and_the_config_names_it(monkeypatch):
    module = load("configure-nodes.py")
    seen = []
    monkeypatch.setattr(module, "ct", lambda *a, **k: seen.append(a) or "abc123\n")
    assert module.jump_access_token() == "abc123"
    script = seen[0][-1]
    assert "if ! [ -s $f ]" in script and module.JUMP_ACCESS_TOKEN in script and "chmod 600" in script
