"""deploy-go.py stages a release; install-control.py installs it. No live host is reached."""

import hashlib
import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def site_file(args, plugins=()):
    """What `ssh host cat /etc/carrel/site.json` prints, for the plugin list."""
    if args[0] == "ssh" and args[-1] == "cat /etc/carrel/site.json":
        return json.dumps({"plugins": list(plugins)})
    return None


def test_deploy_stages_the_release_and_runs_the_installer_on_the_host(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    for name in ("carrel", "carrel-agent", "carrel-deployd", "carrel-fetch"):
        (tmp_path / name).write_bytes(b"static binary fixture")
    calls = []
    monkeypatch.setattr(
        deploy,
        "run",
        lambda args, **kw: (
            calls.append(args) or SimpleNamespace(stdout=site_file(args) or "rev\n", returncode=0)
        ),
    )
    monkeypatch.setattr(
        sys, "argv", ["deploy-go.py", "--host", "root@192.168.19.101", "--artifacts", str(tmp_path)]
    )
    deploy.main()
    copied = next(c for c in calls if c[0] == "scp")
    names = {Path(p).name for p in copied[1:-1]}
    assert {
        "carrel",
        "carrel-agent",
        "carrel-deployd",
        "carrel-fetch",
        "install-control.py",
        "node-agent.py",
        "configure-nodes.py",
        "configure-reader.py",
        "guest-report.py",
        "guest-access.py",
        "gateway-sync.py",
        "jump-access.py",
        "firewall-drift.py",
        "install-network.py",
        "bootstrap-platform.py",
        "hashes.json",
    } == names
    assert copied[-1].startswith("root@192.168.19.101:/var/lib/carrel/go-upgrade-")
    command = next(c for c in calls if c[0] == "ssh" and "install-control.py host" in c[2])
    assert command[:2] == ["ssh", "root@192.168.19.101"] and "install-control.py host --stage" in command[2]
    report = json.loads((tmp_path / "deploy-go.json").read_text())
    assert f"--version {report['version']}" in command[2]
    hashes = json.loads((tmp_path / "hashes.json").read_text())
    assert (
        hashes["node-agent.py"] == hashlib.sha256((ROOT / "scripts/node-agent.py").read_bytes()).hexdigest()
    )


def test_deploy_needs_an_explicit_host(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    for argv in (
        ["--artifacts", str(tmp_path)],
        ["--host", "root@carrel01"],
        ["--host", "root@carrel01", "--artifacts", str(tmp_path), "--release", "v0.11.0"],
        ["--host", "-oProxyCommand=x", "--artifacts", str(tmp_path)],
    ):
        monkeypatch.setattr(sys, "argv", ["deploy-go.py", *argv])
        with pytest.raises(SystemExit):
            deploy.main()


def release_archive(work, tag, extra=None, sums=None):
    """Write what `gh release download` would leave in work: the archive and SHA256SUMS."""
    import io
    import tarfile

    name = f"carrel-{tag}-linux-amd64"
    archive = work / f"{name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        files = {f"{name}/REVISION": b"abc123\n"}
        files.update(
            {
                f"{name}/dist/{b}": b"release binary"
                for b in ("carrel", "carrel-agent", "carrel-deployd", "carrel-fetch")
            }
        )
        files.update({f"{name}/scripts/{s.name}": s.read_bytes() for s in (ROOT / "scripts").glob("*.py")})
        files.update(extra or {})
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    digest = sums or hashlib.sha256(archive.read_bytes()).hexdigest()
    (work / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")


def deploy_release(tmp_path, monkeypatch, **archive):
    deploy = load("deploy-go.py")
    calls = []

    def run(args, **kw):
        calls.append(args)
        if args[:3] == ["gh", "release", "download"]:
            release_archive(Path(args[args.index("-D") + 1]), args[3], **archive)
        return SimpleNamespace(stdout=site_file(args) or "", returncode=0)

    monkeypatch.setattr(deploy, "run", run)
    monkeypatch.setattr(deploy.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["deploy-go.py", "--host", "root@carrel01", "--release", "v0.11.0"])
    deploy.main()
    return calls


def test_a_release_deploy_installs_the_checked_archive(tmp_path, monkeypatch):
    calls = deploy_release(tmp_path, monkeypatch)
    command = next(c for c in calls if c[0] == "ssh" and "install-control.py host" in c[2])
    assert "--version 0.11.0" in command[2]
    report = json.loads((tmp_path / "carrel-v0.11.0-linux-amd64/dist/deploy-go.json").read_text())
    assert report["release"] is True and report["revision"] == "abc123"
    copied = next(c for c in calls if c[0] == "scp")
    assert all("carrel-v0.11.0-linux-amd64" in p for p in copied[1:-1])


RETIRED_HELPERS = {"jump-sync.py", "jump-cert.py"}


def test_an_older_release_still_gets_the_jump_push_helpers_its_installer_installs(tmp_path, monkeypatch):
    # #1396: this checkout ships no jump-sync.py or jump-cert.py, but the installer of 0.38.0 and
    # older installs both, so a deploy of such a release from here must stage them.
    name = "carrel-v0.11.0-linux-amd64"
    extra = {f"{name}/scripts/{helper}": b"old helper" for helper in RETIRED_HELPERS}
    calls = deploy_release(tmp_path, monkeypatch, extra=extra)
    copied = next(c for c in calls if c[0] == "scp")
    assert RETIRED_HELPERS <= {Path(p).name for p in copied[1:-1]}
    hashes = json.loads((tmp_path / name / "dist/hashes.json").read_text())
    assert RETIRED_HELPERS <= set(hashes)


def test_a_release_without_the_jump_push_helpers_stages_none(tmp_path, monkeypatch):
    calls = deploy_release(tmp_path, monkeypatch)
    copied = next(c for c in calls if c[0] == "scp")
    assert not RETIRED_HELPERS & {Path(p).name for p in copied[1:-1]}


def test_a_release_archive_that_does_not_match_its_checksum_is_refused(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="SHA256SUMS"):
        deploy_release(tmp_path, monkeypatch, sums="0" * 64)


def test_a_release_archive_with_a_path_outside_its_folder_is_refused(tmp_path, monkeypatch):
    with pytest.raises(SystemExit, match="Unexpected path"):
        deploy_release(tmp_path, monkeypatch, extra={"carrel-v0.11.0-linux-amd64/../evil": b"x"})


def test_a_release_must_be_a_version_tag(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    monkeypatch.setattr(sys, "argv", ["deploy-go.py", "--host", "root@carrel01", "--release", "main"])
    with pytest.raises(SystemExit):
        deploy.main()


class Node:
    """Records what install-control's host part runs, and can fail one step."""

    restoring = False
    config_refused = False
    carrel_stopped = False
    jump_reachable = True
    jump_configured = True
    jump_answers = True

    def __init__(self, module, monkeypatch, tmp_path, fail_on=None, jump=False, key=True):
        self.calls, self.fail_on, self.key = [], fail_on, key
        self.agent_stdout, self.journal = '{"agent": "absent"}', ""
        self.lib = tmp_path / "lib"
        self.lib.mkdir()
        for name in (
            "node-agent.py",
            "guest-report.py",
            "guest-access.py",
            "gateway-sync.py",
            "jump-sync.py",
            "jump-cert.py",
        ):
            (self.lib / name).write_text("old " + name)
        monkeypatch.setattr(module, "LIB", self.lib)
        monkeypatch.setattr(module, "run", self.run)
        monkeypatch.setattr(
            module, "capture", lambda *a: '{"version": "1.0.0"}' if a[-1] == "-version" else "carrel.test\n"
        )
        monkeypatch.setattr(module.subprocess, "run", lambda args, **kw: self.subprocess_run(args))
        monkeypatch.setattr(module, "templates_for", lambda stage, node, storage: {"debian-13-minimal": {}})
        monkeypatch.setattr(module, "healthy", lambda version, host: {"version": version})
        (tmp_path / "node.json").write_text('{"storage": "local-zfs"}')
        monkeypatch.setattr(module, "NODE_JSON", tmp_path / "node.json")
        (tmp_path / "site.json").write_text(json.dumps({"ssh_jump": jump}))
        monkeypatch.setattr(module, "SITE", tmp_path / "site.json")
        monkeypatch.setattr(module, "TEMPLATES", tmp_path / "templates.json")

    def subprocess_run(self, args):
        self.calls.append(tuple(args))
        failed = not self.key and tuple(args[:5]) == ("pct", "exec", "100", "--", "test")
        # The restore marker (#1237) is there only when a test puts it there.
        failed = failed or (args[-1] == "/var/lib/carrel/restore-in-progress" and not self.restoring)
        failed = failed or (args[-1] == "-check-config" and self.config_refused)
        failed = failed or (args[-3:] == ["is-active", "--quiet", "carrel"] and self.carrel_stopped)
        probe = list(args[:3]) == ["pct", "exec", "102"] and args[-2] == "-c"
        failed = failed or (probe and not self.jump_reachable)
        failed = failed or (args[-1] == "--check" and not self.jump_answers)
        stdout = (
            ("configured\n" if self.jump_configured else "new\n")
            if probe
            else self.agent_stdout
            if "--agent-service" in args
            else self.journal
            if args[0] == "journalctl"
            else ""
        )
        stderr = "domain is required" if failed and args[-1] == "-check-config" else ""
        stderr = (
            "no usable answer from http://10.200.0.3:8080" if failed and args[-1] == "--check" else stderr
        )
        stderr = "CT 102 not running" if failed and probe else stderr
        return SimpleNamespace(returncode=1 if failed else 0, stdout=stdout, stderr=stderr)

    def run(self, *args, **kwargs):
        args = tuple(str(a) for a in args)
        self.calls.append(args)
        if self.fail_on and self.fail_on(args):
            raise RuntimeError("step failed")
        if args[:2] == ("install", "-m"):
            Path(args[4]).write_bytes(Path(args[3]).read_bytes())

    def ct(self):
        return [c[6:] for c in self.calls if c[:5] == ("pct", "exec", "100", "--", "python3")]


def staged(tmp_path, tamper=False):
    stage = tmp_path / "go-upgrade-20261020-000000"
    stage.mkdir()
    hashes = {}
    for name in (
        "carrel",
        "carrel-agent",
        "carrel-deployd",
        "carrel-fetch",
        "install-control.py",
        "node-agent.py",
        "configure-reader.py",
        "configure-nodes.py",
        "guest-report.py",
        "guest-access.py",
        "gateway-sync.py",
        "jump-access.py",
    ):
        (stage / name).write_text("new " + name)
        hashes[name] = hashlib.sha256(("new " + name).encode()).hexdigest()
    if tamper:
        hashes["node-agent.py"] = "0" * 64
    (stage / "hashes.json").write_text(json.dumps(hashes))
    return stage


def test_a_tampered_transfer_stops_before_anything_changes(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    with pytest.raises(SystemExit, match="checksum"):
        module.host(staged(tmp_path, tamper=True), "1.0.0")
    assert node.calls == []


def test_an_upgrade_records_its_release_for_the_node_programs(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    module.host(staged(tmp_path), "1.0.0")
    release = json.loads((node.lib / "release.json").read_text())
    assert release["version"] == "1.0.0"
    assert release["sha256"]["node-agent.py"] == hashlib.sha256(b"new node-agent.py").hexdigest()


def test_a_failed_upgrade_puts_the_previous_release_record_back(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda a: "configure-nodes.py" in a[-1])
    (node.lib / "release.json").write_text('{"version": "0.9.0"}')
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    assert json.loads((node.lib / "release.json").read_text())["version"] == "0.9.0"


def test_a_failed_first_recorded_upgrade_leaves_no_release_record(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda a: "configure-nodes.py" in a[-1])
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    assert not (node.lib / "release.json").exists()


def test_a_failed_backup_keeps_the_existing_release_record(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda a: a[-2:-1] == ("backup",))
    (node.lib / "release.json").write_text('{"version": "0.9.0"}')
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    assert json.loads((node.lib / "release.json").read_text())["version"] == "0.9.0"


def test_an_upgrade_backs_up_then_installs_then_activates(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    for day in range(1, 8):
        (tmp_path / f"go-upgrade-2026100{day}-000000").mkdir()
    module.host(staged(tmp_path), "1.0.0")
    kept = sorted(p.name for p in tmp_path.glob("go-upgrade-*"))
    assert len(kept) == module.KEEP and kept[-1] == "go-upgrade-20261020-000000"
    assert [c[1] for c in node.ct()] == ["setup", "preflight", "preflight", "backup", "activate"]
    assert (node.lib / "node-agent.py").read_text() == "new node-agent.py"
    order = [c for c in node.calls if "configure-nodes.py" in " ".join(c) or c[-1] == "activate"]
    assert "configure-nodes.py" in " ".join(order[0]) and order[1][-1] == "activate"


@pytest.mark.parametrize(
    "step,restored",
    [
        ("configure-nodes.py", "CONFIGURED"),
        ("activate", "ACTIVATED"),
    ],
)
def test_a_failed_upgrade_puts_the_previous_release_back(tmp_path, monkeypatch, step, restored):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda args: args[-1].endswith(step))
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    restore = next(c for c in node.calls if c[6:8] == ("ct", "restore"))
    names = json.loads(restore[9])
    assert set(module.CONFIGURED) <= set(names)
    assert (set(module.ACTIVATED) <= set(names)) is (restored == "ACTIVATED")
    assert (node.lib / "node-agent.py").read_text() == "old node-agent.py"
    assert ("pct", "exec", "100", "--", "systemctl", "start", "carrel") in node.calls


def test_a_failed_restore_leaves_the_service_stopped(tmp_path, monkeypatch):
    """The release a failed restore falls back to may not know the hold (#1237)."""
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda args: args[-1] == "activate")
    node.restoring = True
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    last_restore = max(i for i, c in enumerate(node.calls) if c[6:8] == ("ct", "restore"))
    assert ("pct", "exec", "100", "--", "systemctl", "start", "carrel") not in node.calls[last_restore:]


@pytest.mark.parametrize("key", [True, False])
def test_a_failed_deploy_retires_a_node_key_it_made(tmp_path, monkeypatch, key):
    """A node put back on SSH gets a new key; a failed deploy must not leave it (#934)."""
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda args: args[-1] == "activate", key=key)
    stage = staged(tmp_path)
    with pytest.raises(RuntimeError):
        module.host(stage, "1.0.0")
    retire = ("python3", str(stage / "configure-nodes.py"), "--retire-node-key", "--restored")
    assert (retire in node.calls) is (not key)
    if not key:
        restore = next(i for i, c in enumerate(node.calls) if c[6:8] == ("ct", "restore"))
        start = node.calls.index(("pct", "exec", "100", "--", "systemctl", "start", "carrel"))
        assert restore < node.calls.index(retire) < start


@pytest.mark.parametrize(
    "error", [subprocess.TimeoutExpired("configure-nodes.py", 120), OSError("no python3")]
)
def test_a_retire_that_hangs_or_cannot_start_still_starts_carrel(tmp_path, monkeypatch, capsys, error):
    """carrel is stopped while the key goes: a stall or a failed start must not keep it down (#934)."""
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda args: args[-1] == "activate", key=False)
    plain = module.subprocess.run
    timeouts = []

    def retire_fails(args, **kw):
        if "--retire-node-key" in args:
            timeouts.append((kw.get("timeout"), len(node.calls)))
            raise error
        return plain(args, **kw)

    monkeypatch.setattr(module.subprocess, "run", retire_fails)
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    [(timeout, at)] = timeouts
    assert timeout == module.RETIRE_TIMEOUT
    assert ("pct", "exec", "100", "--", "systemctl", "start", "carrel") in node.calls[at:]
    assert "could not remove the node key a failed deploy made" in capsys.readouterr().err


def test_a_deploy_that_fails_before_configuring_does_not_retire_the_key(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda args: "backup" in args, key=False)
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    assert not any("--retire-node-key" in c for c in node.calls)


@pytest.mark.parametrize("fails", [True, False])
def test_the_installer_leaves_the_jump_host_and_an_older_releases_jump_scripts_alone(
    tmp_path, monkeypatch, fails
):
    """#1396: nothing is pushed to the jump host any more, so a rollback has no generation to
    clear in CT 102. The node's own copies of jump-sync.py and jump-cert.py stay where an older
    release's configure-nodes.py finds them when it is rolled back to."""
    module = load("install-control.py")
    fail_on = (lambda args: args[-1] == "activate") if fails else None
    node = Node(module, monkeypatch, tmp_path, fail_on=fail_on, jump=True)
    if fails:
        with pytest.raises(RuntimeError):
            module.host(staged(tmp_path), "1.0.0")
    else:
        module.host(staged(tmp_path), "1.0.0")
    # In CT 102 it only asks (check_jump, warn_jump) and removes the copy it asked with.
    changes = {c for c in node.calls if c[:3] == ("pct", "exec", "102") and c[4] not in ("sh", "runuser")}
    assert changes == {("pct", "exec", "102", "--", "rm", "-f", module.JUMP_CHECK)}
    for name in ("jump-sync.py", "jump-cert.py"):
        assert (node.lib / name).read_text() == "old " + name
    assert not hasattr(module, "JUMP_GENS")


def frozen_node(module, monkeypatch, tmp_path, flag=True, refuse=False, probe_fails=False):
    """A failed deploy whose binary in CT 100 may know -move-frozen-back (#720)."""
    node = Node(module, monkeypatch, tmp_path, fail_on=lambda args: args[-1] == "activate")
    plain = module.subprocess.run

    def run(args, **kw):
        out = plain(args, **kw)
        if tuple(args[-1:]) == ("-h",) and probe_fails:
            return SimpleNamespace(returncode=255, stdout="", stderr="pct: container 100 not running")
        if tuple(args[-1:]) == ("-h",):
            return SimpleNamespace(
                returncode=0, stdout="", stderr="  -move-frozen-back\n" if flag else "  -version\n"
            )
        if "-move-frozen-back" in args and refuse:
            return SimpleNamespace(
                returncode=1, stdout="", stderr="operation op1 (machine_freeze) is still running"
            )
        return out

    monkeypatch.setattr(module.subprocess, "run", run)
    return node


MOVE_BACK = (
    "pct",
    "exec",
    "100",
    "--",
    "runuser",
    "-u",
    "carrel",
    "--",
    "/usr/local/bin/carrel",
    "-move-frozen-back",
)
START = ("pct", "exec", "100", "--", "systemctl", "start", "carrel")


def test_a_rollback_moves_the_frozen_records_back_before_the_older_binary(tmp_path, monkeypatch):
    """The older release's sweep reads only core rows: it must find them again (#720)."""
    module = load("install-control.py")
    node = frozen_node(module, monkeypatch, tmp_path)
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    stopped = ("pct", "exec", "100", "--", "systemctl", "stop", "carrel")
    stop = max(i for i, c in enumerate(node.calls) if c == stopped)
    restore = next(i for i, c in enumerate(node.calls) if c[6:8] == ("ct", "restore"))
    assert stop < node.calls.index(MOVE_BACK) < restore < node.calls.index(START)


def test_a_rollback_whose_move_back_refuses_keeps_carrel_stopped(tmp_path, monkeypatch, capsys):
    module = load("install-control.py")
    node = frozen_node(module, monkeypatch, tmp_path, refuse=True)
    with pytest.raises(SystemExit, match="move-frozen-back refused.*still running"):
        module.host(staged(tmp_path), "1.0.0")
    # The newer binary stays, so the move back can run once it is fixed.
    assert START not in node.calls
    assert not any(c[6:8] == ("ct", "restore") for c in node.calls)


def test_a_binary_without_the_move_back_has_nothing_to_move(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = frozen_node(module, monkeypatch, tmp_path, flag=False)
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    assert MOVE_BACK not in node.calls and START in node.calls


def test_activation_writes_the_units_and_records_the_templates(tmp_path, monkeypatch):
    module = load("install-control.py")
    etc, units, binary = tmp_path / "etc", tmp_path / "units", tmp_path / "bin"
    for d in (etc, units, binary):
        d.mkdir()
    (etc / "config.json").write_text(json.dumps({"origin": "https://carrel.test"}))
    (etc / "templates.next.json").write_text(
        json.dumps({"debian-13-minimal": {"vmid": 9014, "environment": "minimal"}})
    )
    (binary / "carrel.next").write_text("new")
    monkeypatch.setattr(module, "ETC", etc)
    monkeypatch.setattr(module, "UNIT_DIR", units)
    monkeypatch.setattr(module, "BINARY", binary / "carrel")
    module.ct_activate()
    service = (units / "carrel.service").read_text()
    assert "ExecStart=/usr/local/bin/carrel\n" in service and "PYTHON" not in service
    assert (units / "carrel-backup.timer").exists()
    assert json.loads((etc / "config.json").read_text())["vm_environment"] == {
        "debian-13-minimal": {"environment": "minimal"}
    }
    assert not (etc / "templates.next.json").exists() and (binary / "carrel").read_text() == "new"


def test_activation_renames_the_function_keys_to_service_keys(tmp_path, monkeypatch):
    module = load("install-control.py")
    etc, units, binary = tmp_path / "etc", tmp_path / "units", tmp_path / "bin"
    for d in (etc, units, binary):
        d.mkdir()
    hosts = [{"name": "fn-lab", "router": "10.200.3.11:8090", "token_sha256": "0" * 64}]
    (etc / "config.json").write_text(
        json.dumps(
            {
                "origin": "https://carrel.test",
                "function_hosts": hosts,
                "function_env_key": "new-key",
                "function_env_old_keys": ["old-key"],
                "service_env_old_keys": ["kept"],
            }
        )
    )
    (etc / "templates.next.json").write_text(json.dumps({}))
    (binary / "carrel.next").write_text("new")
    monkeypatch.setattr(module, "ETC", etc)
    monkeypatch.setattr(module, "UNIT_DIR", units)
    monkeypatch.setattr(module, "BINARY", binary / "carrel")
    module.ct_activate()
    config = json.loads((etc / "config.json").read_text())
    assert config["service_hosts"] == hosts and config["service_env_key"] == "new-key"
    # A key already under the new name wins, and no old key is left behind.
    assert config["service_env_old_keys"] == ["kept"]
    assert not [k for k in config if k.startswith("function")]


def test_preflight_refuses_active_operations_and_allows_a_first_install(tmp_path, monkeypatch, capsys):
    module = load("install-control.py")
    monkeypatch.setattr(module, "DATABASE", tmp_path / "carrel.db")
    module.ct_preflight()
    assert json.loads(capsys.readouterr().out)["first_install"]
    db = sqlite3.connect(tmp_path / "carrel.db")
    db.execute("CREATE TABLE objects(kind TEXT, id TEXT, tenant INTEGER, data TEXT)")
    db.execute("CREATE TABLE oauth(kind TEXT, id TEXT, data TEXT, expires INTEGER)")
    db.execute(
        "CREATE TABLE site(kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY(kind, id))"
    )
    db.execute(
        "INSERT INTO objects VALUES('operations','a',1,?)", (json.dumps({"id": "a", "state": "succeeded"}),)
    )
    db.commit()
    module.ct_preflight()
    assert json.loads(capsys.readouterr().out)["active_operations"] == 0
    db.execute(
        "INSERT INTO objects VALUES('operations','b',1,?)", (json.dumps({"id": "b", "state": "running"}),)
    )
    db.commit()
    with pytest.raises(SystemExit, match="Active operations"):
        module.ct_preflight()
    # A restore from the nightly archive lets the service finish them (#571).
    monkeypatch.setattr(module, "RESTORING", tmp_path / "restore-in-progress")
    (tmp_path / "restore-in-progress").touch()
    # A job that changed nothing may have been cancelled after the archive: it is not run again.
    db.execute(
        "INSERT INTO objects VALUES('operations','c',1,?)",
        (json.dumps({"id": "c", "state": "queued", "attempts": 0, "tool": "machine_delete"}),),
    )
    db.execute(
        "INSERT INTO objects VALUES('operations','d',1,?)",
        (
            json.dumps(
                {
                    "id": "d",
                    "state": "waiting",
                    "phase": "waiting_for_machine_operation",
                    "dispatched": False,
                    "resource_changes": False,
                }
            ),
        ),
    )
    db.execute(
        "INSERT INTO objects VALUES('operations','e',1,?)",
        (
            json.dumps(
                {
                    "id": "e",
                    "state": "waiting",
                    "phase": "waiting_for_machine_operation",
                    "dispatched": False,
                    "resource_changes": False,
                }
            ),
        ),
    )
    db.execute("INSERT INTO objects VALUES('machines','100',1,?)", (json.dumps({"operation_id": "e"}),))
    db.execute(
        "INSERT INTO objects VALUES('operations','f',1,?)",
        (json.dumps({"id": "f", "state": "running", "attempts": 1, "tool": "reconcile_run"}),),
    )
    db.commit()
    module.ct_preflight()
    out = json.loads(capsys.readouterr().out)
    assert out["active_operations"] == 2 and out["restoring"]
    assert sorted(out["cancelled_by_restore"]) == ["c", "d", "f"]
    state = {i: json.loads(v) for i, v in db.execute("SELECT id, data FROM objects WHERE kind='operations'")}
    assert state["c"]["state"] == "failed" and state["c"]["phase"] == "cancelled"
    assert state["b"]["state"] == "running" and state["e"]["state"] == "waiting"
    # Every private site waits for reconcile_run with restore_done (#1237).
    assert (
        db.execute("SELECT count(*) FROM site WHERE kind='restore' AND id='private_sites_hold'").fetchone()[0]
        == 1
    )


def test_a_binary_of_another_version_stops_the_install(monkeypatch, tmp_path):
    module = load("install-control.py")
    (tmp_path / "hashes.json").write_text("{}")
    asked = []
    monkeypatch.setattr(module, "capture", lambda *a: asked.append(a) or '{"version": "0.9.0"}')
    # Nothing else on the host runs before the check (issue #56).
    monkeypatch.setattr(module, "run", lambda *a, **k: pytest.fail("ran " + str(a)))
    with pytest.raises(SystemExit, match="0.9.0"):
        module.host(tmp_path, "0.10.0")
    assert asked == [(tmp_path / "carrel", "-version")]


def test_a_failed_upgrade_restores_programs_beside_them_and_leaves_the_agent_alone(tmp_path, monkeypatch):
    module = load("install-control.py")
    token = tmp_path / "agent-token"
    token.write_text("old token")
    monkeypatch.setattr(module, "AGENT_TOKEN", token)

    def fail_on(args):
        if "configure-nodes.py" in args[-1]:
            token.write_text("new token")  # configure-nodes.py rotated it
        return args[-1] == "activate"

    node = Node(module, monkeypatch, tmp_path, fail_on=fail_on)
    (node.lib / "carrel-agent").write_text("old carrel-agent")
    copies = []
    real = module.shutil.copy2
    monkeypatch.setattr(module.shutil, "copy2", lambda a, b: copies.append(str(b)) or real(a, b))
    with pytest.raises(RuntimeError):
        module.host(staged(tmp_path), "1.0.0")
    assert (node.lib / "carrel-agent").read_text() == "old carrel-agent"
    assert str(node.lib / "carrel-agent") not in copies, "copied in place over a running binary"
    assert token.read_text() == "old token"
    assert not any("--agent-service" in c for c in node.calls), "the agent was touched by a failed upgrade"


def test_the_agent_starts_or_stops_only_after_the_health_check(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    order = []
    monkeypatch.setattr(
        module, "healthy", lambda version, host: order.append("health") or {"version": version}
    )
    real = node.subprocess_run

    def record(args):
        if "--agent-service" in args:
            order.append("agent")
        return real(args)

    monkeypatch.setattr(module.subprocess, "run", lambda args, **kw: record(args))
    module.host(staged(tmp_path), "1.0.0")
    assert order == ["health", "agent"]


def test_a_started_agent_must_reach_the_control_plane(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    node.agent_stdout = '{"agent": "started"}'
    with pytest.raises(SystemExit, match="did not reach the control plane"):
        module.host(staged(tmp_path), "1.0.0")
    node.journal = '{"level":"INFO","msg":"agent_connected","node":"carrel01"}'
    (tmp_path / "again").mkdir()
    module.host(staged(tmp_path / "again"), "1.0.0")


def test_a_pushed_peer_agent_must_reach_the_control_plane(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    node.agent_stdout = '{"agent": "absent", "peers": {"carrel02": "pushed", "carrel03": "absent"}}'
    real = node.subprocess_run
    checks = []

    def record(args):
        if "--agent-check" in args:
            checks.append(args)
            return SimpleNamespace(returncode=1, stdout='{"not_connected": ["carrel02"]}')
        return real(args)

    monkeypatch.setattr(module.subprocess, "run", lambda args, **kw: record(args))
    with pytest.raises(SystemExit, match="carrel02"):
        module.host(staged(tmp_path), "1.0.0")
    assert checks and checks[0][-2] == "--agent-check"


def test_no_peer_check_without_a_pushed_peer(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    node.agent_stdout = '{"agent": "absent", "peers": {"carrel02": "removed"}}'
    module.host(staged(tmp_path), "1.0.0")
    assert not any("--agent-check" in c for c in node.calls)


def test_deploy_stages_each_plugin_the_site_lists_after_checking_it(tmp_path, monkeypatch):
    import io as _io

    deploy = load("deploy-go.py")
    for name in ("carrel", "carrel-agent", "carrel-deployd", "carrel-fetch"):
        (tmp_path / name).write_bytes(b"static binary fixture")
    blob = b"plugin artifact"
    entry = {
        "name": "snap",
        "version": "1.0.0",
        "url": "https://example.org/snap.tar.gz",
        "sha256": hashlib.sha256(blob).hexdigest(),
    }
    calls, served = [], {"body": blob}
    monkeypatch.setattr(
        deploy,
        "run",
        lambda args, **kw: (
            calls.append(args) or SimpleNamespace(stdout=site_file(args, [entry]) or "rev\n", returncode=0)
        ),
    )
    monkeypatch.setattr(deploy.urllib.request, "urlopen", lambda url, timeout: _io.BytesIO(served["body"]))
    monkeypatch.setattr(
        sys, "argv", ["deploy-go.py", "--host", "root@carrel01", "--artifacts", str(tmp_path)]
    )
    deploy.main()
    copied = next(c for c in calls if c[0] == "scp")
    assert "plugin-snap-1.0.0.tar.gz" in {Path(p).name for p in copied[1:-1]}
    assert json.loads((tmp_path / "hashes.json").read_text())["plugin-snap-1.0.0.tar.gz"] == entry["sha256"]

    calls.clear()
    served["body"] = b"something else"
    with pytest.raises(SystemExit, match="does not match"):
        deploy.main()
    assert not [c for c in calls if c[0] == "scp"]


def test_a_plugin_that_fails_to_install_still_has_the_agents_checked(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    # configure-nodes.py exits 1 here; the fake run returns 0, which the report decides alone.
    node.agent_stdout = '{"agent": "started", "peers": {}, "plugins_error": "plugin snap: bad artifact"}'
    with pytest.raises(SystemExit, match="did not reach the control plane"):
        module.host(staged(tmp_path), "1.0.0")
    node.journal = '{"level":"INFO","msg":"agent_connected","node":"carrel01"}'
    (tmp_path / "again").mkdir()
    with pytest.raises(SystemExit, match="plugins were not installed .plugin snap: bad artifact"):
        module.host(staged(tmp_path / "again"), "1.0.0")


def rolled(tmp_path, module, monkeypatch, schema):
    """A node whose newest upgrade kept its previous programs, and a CT that reports schema."""
    node = Node(module, monkeypatch, tmp_path)
    stage = staged(tmp_path)
    (stage / "before-release.json").write_text('{"version": "0.9.0"}')
    (stage / "before-node-agent.py").write_text("old node-agent.py")
    (node.lib / "node-agent.py").write_text("new node-agent.py")
    (stage / "release.json").write_text('{"version": "1.0.0"}')
    (node.lib / "release.json").write_text('{"version": "1.0.0"}')
    (stage / "before-release.json").write_text('{"version": "0.9.0"}')
    monkeypatch.setattr(module, "STAGES", tmp_path)
    monkeypatch.setattr(
        module, "capture", lambda *a: json.dumps(schema) if "schema" in a else "carrel.test\n"
    )
    return node, stage


def test_rollback_puts_the_previous_release_back(tmp_path, monkeypatch):
    module = load("install-control.py")
    node, _ = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 2})
    module.rollback(database=False)
    names = json.loads(next(c for c in node.calls if c[6:8] == ("ct", "restore"))[9])
    assert set(module.CONFIGURED + module.ACTIVATED) <= set(names)
    assert (node.lib / "node-agent.py").read_text() == "old node-agent.py"
    assert not any(c[6:8] == ("ct", "restore-database") for c in node.ct())
    assert ("pct", "exec", "100", "--", "systemctl", "start", "carrel") in node.calls
    assert (node.lib / "release.json").read_text() == '{"version": "0.9.0"}'
    # The rolled-back upgrade no longer matches the running release.
    with pytest.raises(SystemExit, match="No kept upgrade installed the running release"):
        module.rollback(database=False)


def older_stage(tmp_path, script="old configure-nodes.py", recorded=None):
    """A kept stage of 0.9.0, the release the rolled-back upgrade replaced."""
    older = tmp_path / "go-upgrade-20261019-000000"
    older.mkdir()
    digest = hashlib.sha256((recorded or script).encode()).hexdigest()
    release = json.dumps({"version": "0.9.0", "sha256": {"configure-nodes.py": digest}})
    (older / "release.json").write_text(release)
    (older / "configure-nodes.py").write_text(script)
    # The rolled-back upgrade saved the same record before it replaced 0.9.0.
    (tmp_path / "go-upgrade-20261020-000000" / "before-release.json").write_text(release)
    (tmp_path / "lib" / "release.json").write_text('{"version": "1.0.0"}')
    return older


def test_rollback_puts_the_previous_node_step_on_every_node(tmp_path, monkeypatch):
    module = load("install-control.py")
    node, stage = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 2})
    older = older_stage(tmp_path)
    module.rollback(database=False)
    nodes = node.calls.index(("python3", str(older / "configure-nodes.py")))
    restart = node.calls.index(("pct", "exec", "100", "--", "systemctl", "restart", "carrel"))
    agent = node.calls.index(("python3", str(older / "configure-nodes.py"), "--agent-service"))
    assert nodes < restart < agent
    # The newer release's node step never runs on the way back.
    assert not any(str(stage / "configure-nodes.py") in c for c in node.calls)


def test_rollback_without_an_intact_previous_stage_leaves_the_other_nodes_and_says_so(
    tmp_path, monkeypatch, capsys
):
    module = load("install-control.py")
    node, _ = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 2})
    older = older_stage(tmp_path, recorded="something else")
    # A hashes.json in the stage that matches its script does not make it trusted.
    digest = hashlib.sha256(b"old configure-nodes.py").hexdigest()
    (older / "hashes.json").write_text(json.dumps({"configure-nodes.py": digest}))
    module.rollback(database=False)
    assert not any(c[:1] == ("python3",) and c[1].endswith("configure-nodes.py") for c in node.calls)
    assert not any("--agent-service" in c for c in node.calls)
    assert "deploy 0.9.0 again" in capsys.readouterr().err


def test_rollback_skips_a_newer_failed_upgrade(tmp_path, monkeypatch):
    module = load("install-control.py")
    _, stage = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 2})
    failed = tmp_path / "go-upgrade-20261021-000000"
    failed.mkdir()
    (failed / "release.json").write_text('{"version": "1.1.0"}')
    (failed / "before-release.json").write_text('{"version": "1.0.0"}')
    module.rollback(database=False)
    assert (stage / "rolled-back").exists()
    assert not (failed / "rolled-back").exists()


def test_rollback_skips_a_deploy_of_the_running_release(tmp_path, monkeypatch):
    module = load("install-control.py")
    node, stage = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 2})
    again = tmp_path / "go-upgrade-20261021-000000"
    again.mkdir()
    (again / "release.json").write_text('{"version": "1.0.0"}')
    (again / "before-release.json").write_text('{"version": "1.0.0"}')
    module.rollback(database=False)
    assert (stage / "rolled-back").exists()
    assert not (again / "rolled-back").exists()
    assert (node.lib / "release.json").read_text() == '{"version": "0.9.0"}'


def test_rollback_waits_for_no_other_deploy(tmp_path, monkeypatch):
    import fcntl

    module = load("install-control.py")
    node, _ = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 2})
    held = os.open(tmp_path / "deploy.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held, fcntl.LOCK_EX)
    try:
        # flock is per open file, so a second open in this process conflicts too.
        with pytest.raises(SystemExit, match="Another deploy or rollback"):
            module.rollback(database=False)
    finally:
        os.close(held)
    assert not any(c[4:6] == ("systemctl", "stop") for c in node.calls)


def test_a_failed_database_restore_restarts_the_running_release(tmp_path, monkeypatch):
    module = load("install-control.py")
    node, _ = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 1})
    node.fail_on = lambda args: "restore-database" in args
    with pytest.raises(RuntimeError):
        module.rollback(database=True)
    calls = [c for c in node.calls if c[:4] == ("pct", "exec", "100", "--")]
    prepare = next(i for i, c in enumerate(calls) if c[6:8] == ("ct", "prepare-database"))
    stop = calls.index(("pct", "exec", "100", "--", "systemctl", "stop", "carrel"))
    assert prepare < stop
    assert ("pct", "exec", "100", "--", "systemctl", "start", "carrel") in calls[stop:]
    # The node programs of the running release stay.
    assert (node.lib / "node-agent.py").read_text() == "new node-agent.py"


def test_rollback_across_a_migration_needs_the_database_flag(tmp_path, monkeypatch):
    module = load("install-control.py")
    node, _ = rolled(tmp_path, module, monkeypatch, {"current": 2, "before": 1})
    with pytest.raises(SystemExit, match="--database"):
        module.rollback(database=False)
    assert ("pct", "exec", "100", "--", "systemctl", "stop", "carrel") not in node.calls
    module.rollback(database=True)
    calls = [c for c in node.calls if c[:4] == ("pct", "exec", "100", "--")]
    restore_db = next(i for i, c in enumerate(calls) if c[6:8] == ("ct", "restore-database"))
    stop = calls.index(("pct", "exec", "100", "--", "systemctl", "stop", "carrel"))
    start = calls.index(("pct", "exec", "100", "--", "systemctl", "start", "carrel"))
    assert stop < restore_db < start


def test_rollback_of_a_first_install_is_refused(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    (staged(tmp_path) / "release.json").write_text('{"version": "1.0.0"}')
    (node.lib / "release.json").write_text('{"version": "1.0.0"}')
    monkeypatch.setattr(module, "STAGES", tmp_path)
    with pytest.raises(SystemExit, match="first install"):
        module.rollback(database=False)


def test_the_database_copy_replaces_the_database_and_its_log(tmp_path, monkeypatch):
    import tarfile

    module = load("install-control.py")
    monkeypatch.setattr(module, "ROLLBACK", tmp_path)
    monkeypatch.setattr(module, "DATABASE", tmp_path / "carrel.db")
    old = tmp_path / "old.db"
    db = sqlite3.connect(old)
    db.execute("PRAGMA user_version=1")
    db.close()
    with tarfile.open(tmp_path / "go-1.tar.gz", "w:gz") as archive:
        archive.add(old, arcname="var/lib/carrel/carrel.db")
    db = sqlite3.connect(tmp_path / "carrel.db")
    db.execute("PRAGMA user_version=2")
    db.close()
    (tmp_path / "carrel.db-wal").write_text("newer log")
    monkeypatch.setattr(
        module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=3, stdout="", stderr="")
    )
    module.ct_schema("1")
    with pytest.raises(SystemExit, match="No prepared database copy"):
        module.ct_restore_database("1")
    with pytest.raises(SystemExit, match="at schema 1, not 2"):
        module.ct_prepare_database("1", "2")
    module.ct_prepare_database("1", "1")
    assert (tmp_path / "carrel.db-wal").exists()
    module.ct_restore_database("1")
    assert not (tmp_path / "carrel.db-wal").exists()
    db = sqlite3.connect(tmp_path / "carrel.db")
    assert db.execute("PRAGMA user_version").fetchone()[0] == 1
    db.close()
    # Refused while carrel runs.
    monkeypatch.setattr(
        module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr="")
    )
    with pytest.raises(SystemExit, match="Stop carrel"):
        module.ct_restore_database("1")


def test_a_failed_rename_puts_the_log_back(tmp_path, monkeypatch):
    module = load("install-control.py")
    monkeypatch.setattr(module, "DATABASE", tmp_path / "carrel.db")
    (tmp_path / "carrel.db").write_text("db")
    (tmp_path / "carrel.db.rollback").write_text("old")
    (tmp_path / "carrel.db-wal").write_text("log")
    monkeypatch.setattr(
        module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=3, stdout="", stderr="")
    )
    real = module.os.replace

    def replace(src, dst):
        if str(src).endswith("carrel.db.rollback"):
            raise OSError("boom")
        real(src, dst)

    monkeypatch.setattr(module.os, "replace", replace)
    with pytest.raises(OSError):
        module.ct_restore_database("1")
    assert (tmp_path / "carrel.db-wal").read_text() == "log"
    assert not (tmp_path / "carrel.db-wal.rollback").exists()


def test_schema_names_a_pruned_archive(tmp_path, monkeypatch):
    module = load("install-control.py")
    monkeypatch.setattr(module, "ROLLBACK", tmp_path)
    monkeypatch.setattr(module, "DATABASE", tmp_path / "carrel.db")
    with pytest.raises(SystemExit, match="go-9.tar.gz.*pruned"):
        module.ct_schema("9")


def test_rollback_shows_a_pruned_archive_without_a_traceback(tmp_path, monkeypatch):
    module = load("install-control.py")
    rolled(tmp_path, module, monkeypatch, {})
    message = "The control plane archive /x/go-20261020-000000.tar.gz of upgrade 20261020-000000 was pruned"

    def capture(*args):
        if "schema" in args:
            raise module.subprocess.CalledProcessError(1, list(args), output="", stderr=message + "\n")
        return "carrel.test\n"

    monkeypatch.setattr(module, "capture", capture)
    with pytest.raises(SystemExit) as raised:
        module.rollback(database=False)
    assert raised.value.code == message


def test_a_failed_second_move_puts_the_first_log_back(tmp_path, monkeypatch):
    module = load("install-control.py")
    monkeypatch.setattr(module, "DATABASE", tmp_path / "carrel.db")
    (tmp_path / "carrel.db").write_text("db")
    (tmp_path / "carrel.db.rollback").write_text("old")
    (tmp_path / "carrel.db-wal").write_text("log")
    (tmp_path / "carrel.db-shm").write_text("shm")
    monkeypatch.setattr(
        module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=3, stdout="", stderr="")
    )
    real = module.os.replace

    def replace(src, dst):
        if str(src).endswith("carrel.db-shm"):
            raise OSError("boom")
        real(src, dst)

    monkeypatch.setattr(module.os, "replace", replace)
    with pytest.raises(OSError):
        module.ct_restore_database("1")
    assert (tmp_path / "carrel.db-wal").read_text() == "log"
    assert (tmp_path / "carrel.db").read_text() == "db"


def test_a_failed_log_cleanup_still_restores_the_database(tmp_path, monkeypatch, capsys):
    module = load("install-control.py")
    monkeypatch.setattr(module, "DATABASE", tmp_path / "carrel.db")
    (tmp_path / "carrel.db").write_text("db")
    (tmp_path / "carrel.db.rollback").write_text("old")
    (tmp_path / "carrel.db-wal").write_text("log")
    monkeypatch.setattr(
        module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=3, stdout="", stderr="")
    )
    real = module.Path.unlink

    def unlink(self, *a, **k):
        if self.name.endswith("-wal.rollback"):
            raise OSError("busy")
        real(self, *a, **k)

    monkeypatch.setattr(module.Path, "unlink", unlink)
    module.ct_restore_database("1")
    assert (tmp_path / "carrel.db").read_text() == "old"
    assert not (tmp_path / "carrel.db-wal").exists()
    assert "Could not remove" in capsys.readouterr().err


def test_a_rollback_whose_probe_fails_keeps_carrel_stopped(tmp_path, monkeypatch):
    """A probe that did not run must not pass for a binary without the move back (#720)."""
    module = load("install-control.py")
    node = frozen_node(module, monkeypatch, tmp_path, probe_fails=True)
    with pytest.raises(SystemExit, match="could not ask the binary"):
        module.host(staged(tmp_path), "1.0.0")
    assert START not in node.calls and MOVE_BACK not in node.calls
    assert not any(c[6:8] == ("ct", "restore") for c in node.calls)


def test_a_deploy_fails_loudly_when_the_node_firewall_is_behind(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    for name in ("carrel", "carrel-agent", "carrel-deployd", "carrel-fetch"):
        (tmp_path / name).write_bytes(b"static binary fixture")
    calls = []

    def run(args, **kw):
        calls.append(args)
        return SimpleNamespace(
            stdout=site_file(args) or "rev\n", returncode=1 if "firewall-drift.py" in args[-1] else 0
        )

    monkeypatch.setattr(deploy, "run", run)
    monkeypatch.setattr(
        sys, "argv", ["deploy-go.py", "--host", "root@carrel01", "--artifacts", str(tmp_path)]
    )
    with pytest.raises(SystemExit, match="firewall on the node is behind"):
        deploy.main()
    assert any("firewall-drift.py" in c[-1] for c in calls)


def drift_site():
    return {
        "underlay_interface": "vmbr0",
        "nodes": [{"name": "n1", "address": "192.168.19.101"}, {"name": "n2", "address": "192.168.19.102"}],
        "exit_nodes": ["n1"],
        "public": {"address": "140.113.60.184/27", "vlan": 60, "gateway": "140.113.60.158"},
        "ssh_jump": True,
    }


def write_rendered(root, site, network, bootstrap):
    layout = network.site_layout("n1", site)
    files = {
        "etc/carrel/tenant-host.nft": network.rendered_tenant_host(layout),
        "etc/carrel/public.nft": network.public_nft(
            layout["public"]["interface"], layout["public"]["address"]
        ),
        "etc/carrel/infra.nft": bootstrap.infra_nft(site, "n1"),
        "etc/pve/firewall/102.fw": bootstrap.JUMP_FIREWALL,
    }
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text)


def test_firewall_drift_is_silent_when_the_files_match_and_names_the_fix_when_not(tmp_path):
    drift, network, bootstrap = (
        load("firewall-drift.py"),
        load("install-network.py"),
        load("bootstrap-platform.py"),
    )
    site = drift_site()
    write_rendered(tmp_path, site, network, bootstrap)
    assert drift.differences(site, "n1", network, bootstrap, tmp_path) == []
    # The release adds a rule the node has not loaded.
    (tmp_path / "etc/carrel/public.nft").write_text("old")
    (tmp_path / "etc/pve/firewall/102.fw").unlink()
    assert drift.differences(site, "n1", network, bootstrap, tmp_path) == [
        ("/etc/carrel/public.nft", "install-network.py"),
        ("/etc/pve/firewall/102.fw", "bootstrap-platform.py --firewall"),
    ]


def test_a_config_the_new_release_refuses_stops_the_deploy_before_carrel_stops(tmp_path, monkeypatch):
    # #1251: B09's config without "domain" must not leave carrel stopped.
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    node.config_refused = True
    (node.lib / "release.json").write_text('{"version": "0.9.0"}')
    with pytest.raises(SystemExit, match="domain is required"):
        module.host(staged(tmp_path), "1.0.0")
    stops = [c for c in node.calls if c[:5] == ("pct", "exec", "100", "--", "systemctl")]
    assert stops == []
    assert ("pct", "exec", "100", "--", "rm", "-f", module.CONFIG_CHECK) in node.calls
    assert json.loads((node.lib / "release.json").read_text())["version"] == "0.9.0"
    assert (node.lib / "node-agent.py").read_text() == "old node-agent.py"


def test_the_new_binary_checks_the_config_before_carrel_stops(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    module.host(staged(tmp_path), "1.0.0")
    check = next(i for i, c in enumerate(node.calls) if c[-1] == "-check-config")
    stop = next(
        i for i, c in enumerate(node.calls) if c[:6] == ("pct", "exec", "100", "--", "systemctl", "stop")
    )
    assert check < stop


JUMP_ASK = ("pct", "exec", "102", "--", "runuser", "-u", "nobody", "--", "python3")


def test_a_jump_host_that_cannot_ask_the_control_plane_stops_the_deploy_before_carrel_stops(
    tmp_path, monkeypatch
):
    # #1396: no pushed keys are left to fall back on, so a deploy must not find this out late.
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=True)
    node.jump_answers = False
    (node.lib / "release.json").write_text('{"version": "0.9.0"}')
    with pytest.raises(SystemExit, match="no usable answer from http://10.200.0.3:8080.*was not stopped"):
        module.host(staged(tmp_path), "1.0.0")
    assert [c for c in node.calls if c[:5] == ("pct", "exec", "100", "--", "systemctl")] == [
        ("pct", "exec", "100", "--", "systemctl", "is-active", "--quiet", "carrel")
    ]
    assert not any("configure-nodes.py" in " ".join(c) for c in node.calls)
    # It asked with the staged helper, as nobody, and took the copy away again.
    stage = tmp_path / "go-upgrade-20261020-000000"
    assert (
        "pct",
        "push",
        "102",
        str(stage / "jump-access.py"),
        module.JUMP_CHECK,
        "--perms",
        "755",
    ) in node.calls
    assert (*JUMP_ASK, module.JUMP_CHECK, "--check") in node.calls
    assert ("pct", "exec", "102", "--", "rm", "-f", module.JUMP_CHECK) in node.calls
    assert json.loads((node.lib / "release.json").read_text())["version"] == "0.9.0"
    assert (node.lib / "node-agent.py").read_text() == "old node-agent.py"


def started(node):
    return next(i for i, c in enumerate(node.calls) if c[-3:] == ("enable", "--now", "carrel"))


def test_the_jump_host_asks_before_carrel_stops_and_again_once_it_serves(tmp_path, monkeypatch, capsys):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=True)
    module.host(staged(tmp_path), "1.0.0")
    asks = [i for i, c in enumerate(node.calls) if c == (*JUMP_ASK, module.JUMP_CHECK, "--check")]
    stop = next(
        i for i, c in enumerate(node.calls) if c[:6] == ("pct", "exec", "100", "--", "systemctl", "stop")
    )
    assert len(asks) == 2 and asks[0] < stop and asks[1] > started(node)
    assert "WARNING" not in capsys.readouterr().err


def test_a_jump_host_that_cannot_run_a_command_stops_the_deploy_before_carrel_stops(tmp_path, monkeypatch):
    # A stopped CT 102 is not a jump host "no deploy has configured yet": the check is not skipped.
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=True)
    node.jump_reachable = False
    with pytest.raises(
        SystemExit, match="Cannot run a command in the jump host.*CT 102 not running.*was not stopped"
    ):
        module.host(staged(tmp_path), "1.0.0")
    assert not [c for c in node.calls if c[:6] == ("pct", "exec", "100", "--", "systemctl", "stop")]
    assert not [c for c in node.calls if c[-1] == "--check"]
    assert not any("configure-nodes.py" in " ".join(c) for c in node.calls)


@pytest.mark.parametrize("why", ["restore", "carrel stopped", "jump host not configured yet"])
def test_a_jump_host_the_preflight_cannot_ask_is_asked_once_the_release_serves(
    tmp_path, monkeypatch, capsys, why
):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=True)
    node.restoring = why == "restore"
    node.carrel_stopped = why == "carrel stopped"
    node.jump_configured = why != "jump host not configured yet"
    node.jump_answers = False
    # No answer after the start is a warning: the release already serves.
    module.host(staged(tmp_path), "1.0.0")
    asks = [i for i, c in enumerate(node.calls) if c[-1] == "--check"]
    assert len(asks) == 1 and asks[0] > started(node)
    assert ("pct", "exec", "102", "--", "rm", "-f", module.JUMP_CHECK) in node.calls
    err = capsys.readouterr().err
    assert "WARNING: the jump host (CT 102) gets no answer" in err
    assert "no usable answer from http://10.200.0.3:8080" in err


def test_a_site_without_a_jump_host_is_never_asked(tmp_path, monkeypatch, capsys):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=False)
    node.jump_answers = False
    module.host(staged(tmp_path), "1.0.0")
    assert not [c for c in node.calls if c[-1] == "--check" or module.JUMP_CHECK in c]
    assert "WARNING" not in capsys.readouterr().err


@pytest.mark.parametrize("error", ["CalledProcessError", "TimeoutExpired"])
def test_a_check_that_cannot_run_after_the_start_only_warns(tmp_path, monkeypatch, capsys, error):
    module = load("install-control.py")
    Node(module, monkeypatch, tmp_path, jump=True)

    def refuse(*args, **kwargs):
        assert kwargs["timeout"] == module.JUMP_WAIT
        raise getattr(module.subprocess, error)(1, "pct")

    monkeypatch.setattr(module, "run", refuse)
    module.warn_jump(tmp_path)
    assert f"the check did not run: {error}" in capsys.readouterr().err


def test_a_jump_host_that_hangs_stops_the_deploy_before_carrel_stops(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=True)
    answer = node.subprocess_run

    def hang(args):
        if list(args[:3]) == ["pct", "exec", "102"] and args[-1] == "--check":
            raise module.subprocess.TimeoutExpired(args, module.JUMP_WAIT)
        return answer(args)

    node.subprocess_run = hang
    with pytest.raises(SystemExit, match="did not finish a command in 60 seconds.*was not stopped"):
        module.host(staged(tmp_path), "1.0.0")
    assert not [c for c in node.calls if c[:6] == ("pct", "exec", "100", "--", "systemctl", "stop")]


def test_the_jump_host_is_asked_last_so_it_holds_nothing_up(tmp_path, monkeypatch):
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path, jump=True)
    module.host(staged(tmp_path), "1.0.0")
    last_ask = max(i for i, c in enumerate(node.calls) if c[-1] == "--check")
    after = [
        c
        for c in node.calls[last_ask + 1 :]
        if c != ("pct", "exec", "102", "--", "rm", "-f", module.JUMP_CHECK)
    ]
    assert after == []
    assert any("--retire-node-key" in c for c in node.calls[:last_ask])


def test_a_restore_skips_the_config_check(tmp_path, monkeypatch):
    # A rebuilt CT 100 has no agent or pairing certificates until configure-nodes.py runs,
    # and no release serves that the check could protect.
    module = load("install-control.py")
    node = Node(module, monkeypatch, tmp_path)
    node.restoring = True
    node.config_refused = True
    module.host(staged(tmp_path), "1.0.0")
    assert not [c for c in node.calls if c[-1] == "-check-config"]


def deploy_local(
    tmp_path,
    monkeypatch,
    *argv,
    has_config=False,
    serving=None,
    refused=False,
    installed=None,
    built="0.11.0",
    can_check=True,
    raced=False,
    active=None,
    template_storage=None,
):
    """deploy-go.py --local on the first exit node, with pct and the download stubbed (#1253).

    template_storage is the storage qm config reports for each template; the
    node's own storage is local-lvm."""
    deploy = load("deploy-go.py")
    monkeypatch.setattr(deploy, "ACTIVE_TEMPLATES", tmp_path / "active-templates.json")
    monkeypatch.setattr(deploy, "NODE_JSON", tmp_path / "node.json")
    if template_storage:
        deploy.NODE_JSON.write_text(json.dumps({"storage": "local-lvm"}))
    monkeypatch.setattr(deploy, "DEPLOY_LOCK", tmp_path / "run" / "deploy.lock")
    if active is not None:
        deploy.ACTIVE_TEMPLATES.write_text(json.dumps(active))
    calls, downloads = [], []

    def run(args, **kw):
        args = [str(a) for a in args]
        calls.append(args)
        code = 0
        if args[:5] == ["pct", "exec", "100", "--", "python3"]:
            code = 0 if serving else 1
        if args[:6] == ["pct", "exec", "100", "--", "test", "-e"]:
            incoming = args[-1].endswith(".incoming")
            code = 0 if (raced if incoming else has_config) else 1
        if args[:2] == ["qm", "config"]:
            disk = f"scsi0: {template_storage}:base-{args[2]}-disk-0,size=10G\n"
            return SimpleNamespace(stdout="boot: order=scsi0\n" + disk, stderr="", returncode=0)
        if args[-1] == "-h":
            return SimpleNamespace(
                stdout="", stderr="  -check-config\n" if can_check else "  -version\n", returncode=0
            )
        if args[-1] == "-version":
            return SimpleNamespace(stdout=json.dumps({"version": built}), stderr="", returncode=0)
        if "-check-config" in args and refused:
            return SimpleNamespace(stdout="", stderr="domain is required", returncode=1)
        return SimpleNamespace(
            stdout=site_file(["ssh", "x", args[-1]]) or "carrel.test\n", stderr="", returncode=code
        )

    def download(url, path):
        downloads.append(url)
        if path.name == "SHA256SUMS":
            release_archive(path.parent, "v0.11.0")

    marker = tmp_path / "installed.json"
    if installed:
        marker.write_text(json.dumps({"version": installed}))
    monkeypatch.setattr(deploy, "INSTALLED", str(marker))
    monkeypatch.setattr(deploy, "run", run)
    monkeypatch.setattr(deploy, "download", download)
    monkeypatch.setattr(deploy.tempfile, "mkdtemp", lambda prefix: str(tmp_path))
    if serving:
        answer = json.dumps(serving).encode()
        opener = SimpleNamespace(open=lambda *a, **kw: io.BytesIO(answer))
        monkeypatch.setattr(deploy.urllib.request, "build_opener", lambda *h: opener)
    monkeypatch.setattr(sys, "argv", ["deploy-go.py", "--local", "--release", "v0.11.0", *argv])
    deploy.main()
    return calls, downloads


def test_a_local_release_install_copies_and_runs_on_this_host(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text("{}")
    calls, downloads = deploy_local(tmp_path, monkeypatch, "--config", str(config))
    assert downloads == [
        "https://github.com/NYCU-WinLab/carrel/releases/download/v0.11.0/carrel-v0.11.0-linux-amd64.tar.gz",
        "https://github.com/NYCU-WinLab/carrel/releases/download/v0.11.0/SHA256SUMS",
    ]
    assert not [c for c in calls if c[0] in ("ssh", "scp", "gh")]
    check = next(i for i, c in enumerate(calls) if "-check-config" in c)
    push = calls.index(
        ["pct", "push", "100", str(config), "/etc/carrel/config.json.incoming", "--perms", "0640"]
    )
    assert calls[push + 1] == [
        "pct",
        "exec",
        "100",
        "--",
        "mv",
        "-n",
        "/etc/carrel/config.json.incoming",
        "/etc/carrel/config.json",
    ]
    install = next(
        i for i, c in enumerate(calls) if c[:2] == ["sh", "-c"] and "install-control.py host" in c[2]
    )
    assert check < push < install
    assert "--version 0.11.0" in calls[install][2]
    assert any(c[0] == "cp" and c[-1].startswith("/var/lib/carrel/go-upgrade-") for c in calls)


def test_a_local_install_keeps_an_existing_config(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text("{}")
    calls, _ = deploy_local(tmp_path, monkeypatch, "--config", str(config), has_config=True)
    assert not [c for c in calls if c[:2] == ["pct", "push"] or "-check-config" in c]
    assert any(c[:2] == ["sh", "-c"] and "install-control.py host" in c[2] for c in calls)


def test_a_config_the_release_refuses_installs_nothing(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text("{}")
    with pytest.raises(SystemExit, match="domain is required"):
        deploy_local(tmp_path, monkeypatch, "--config", str(config), refused=True)


def test_a_release_that_already_serves_is_left_alone(tmp_path, monkeypatch):
    calls, downloads = deploy_local(
        tmp_path, monkeypatch, serving={"version": "0.11.0", "release": True}, installed="0.11.0"
    )
    assert downloads == []
    assert not [c for c in calls if c[:2] == ["sh", "-c"]]


def test_a_healthy_release_whose_last_deploy_failed_is_installed_again(tmp_path, monkeypatch):
    # carrel answers, but the deploy stopped after the health check (plugins, agents,
    # firewall): no completion record, so running again repairs (#1272 review).
    calls, downloads = deploy_local(tmp_path, monkeypatch, serving={"version": "0.11.0", "release": True})
    assert downloads
    shells = [c[2] for c in calls if c[:2] == ["sh", "-c"]]
    remove = next(i for i, c in enumerate(shells) if c.startswith("rm -f ") and "installed.json" in c)
    install = next(i for i, c in enumerate(shells) if "install-control.py host" in c)
    record = next(i for i, c in enumerate(shells) if "> " in c and "installed.json" in c)
    check = next(i for i, c in enumerate(shells) if "install-control.py templates" in c)
    assert check < remove < install < record


MINIMAL = {"debian-13-minimal": {"vmid": 9013, "prepared": True, "sha256": "ccc"}}


def test_new_templates_are_installed_on_a_healthy_release(tmp_path, monkeypatch):
    templates = tmp_path / "templates.json"
    templates.write_text(json.dumps(MINIMAL))
    _, downloads = deploy_local(
        tmp_path,
        monkeypatch,
        "--templates",
        str(templates),
        serving={"version": "0.11.0", "release": True},
        installed="0.11.0",
        active={"debian-13-minimal": {**MINIMAL["debian-13-minimal"], "vmid": 9010}},
    )
    assert downloads


def test_templates_the_node_already_uses_leave_a_healthy_release_alone(tmp_path, monkeypatch):
    # install.sh passes the release image's templates.json on every rerun (#1276 review).
    templates = tmp_path / "templates.json"
    templates.write_text(json.dumps(MINIMAL))
    calls, downloads = deploy_local(
        tmp_path,
        monkeypatch,
        "--templates",
        str(templates),
        serving={"version": "0.11.0", "release": True},
        installed="0.11.0",
        active={**MINIMAL, "debian-13": {"vmid": 9000}},
    )
    assert downloads == [] and not [c for c in calls if c[:2] == ["sh", "-c"]]


@pytest.mark.parametrize("storage", ["local-lvm", "old-zfs"])
def test_templates_on_another_storage_reinstall_a_healthy_release(tmp_path, monkeypatch, storage):
    # install.sh again with another --storage: the active map is the same, but
    # its templates sit on the old storage (#1277).
    templates = tmp_path / "templates.json"
    templates.write_text(json.dumps(MINIMAL))
    _, downloads = deploy_local(
        tmp_path,
        monkeypatch,
        "--templates",
        str(templates),
        serving={"version": "0.11.0", "release": True},
        installed="0.11.0",
        active=MINIMAL,
        template_storage=storage,
    )
    assert bool(downloads) == (storage == "old-zfs")


def test_a_failing_pct_never_writes_the_config(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    monkeypatch.setattr(
        deploy, "run", lambda args, **kw: SimpleNamespace(returncode=255, stdout="", stderr="")
    )
    with pytest.raises(SystemExit, match="Could not look"):
        deploy.place_config(tmp_path / "config.json", tmp_path)


def test_local_needs_a_release_and_config_needs_local(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    for argv in (
        ["--local", "--artifacts", str(tmp_path)],
        ["--host", "root@carrel01", "--release", "v0.11.0", "--config", str(tmp_path)],
        ["--host", "root@carrel01", "--local", "--release", "v0.11.0"],
    ):
        monkeypatch.setattr(sys, "argv", ["deploy-go.py", *argv])
        with pytest.raises(SystemExit):
            deploy.main()


def test_a_config_that_appears_meanwhile_is_kept(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text("{}")
    calls, _ = deploy_local(tmp_path, monkeypatch, "--config", str(config), raced=True)
    assert ["pct", "exec", "100", "--", "rm", "-f", "/etc/carrel/config.json.incoming"] in calls


def test_a_release_without_check_config_writes_no_config(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text("{}")
    with pytest.raises(SystemExit, match="v0.30.0"):
        deploy_local(tmp_path, monkeypatch, "--config", str(config), can_check=False)


def test_a_mislabeled_release_writes_no_config(tmp_path, monkeypatch):
    config = tmp_path / "config.json"
    config.write_text("{}")
    with pytest.raises(SystemExit, match="version 0.10.0, not 0.11.0"):
        deploy_local(tmp_path, monkeypatch, "--config", str(config), built="0.10.0")


def test_an_empty_host_is_not_this_host(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    monkeypatch.setattr(sys, "argv", ["deploy-go.py", "--host", "", "--release", "v0.11.0"])
    with pytest.raises(SystemExit):
        deploy.main()


def test_the_health_probe_ignores_a_proxy(tmp_path, monkeypatch):
    deploy = load("deploy-go.py")
    marker = tmp_path / "installed.json"
    marker.write_text(json.dumps({"version": "0.11.0"}))
    monkeypatch.setattr(deploy, "INSTALLED", str(marker))
    monkeypatch.setattr(
        deploy, "run", lambda args, **kw: SimpleNamespace(returncode=0, stdout="carrel.test\n")
    )
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    seen = []

    class Opener:
        def open(self, request, timeout):
            seen.append(request.full_url)
            raise OSError("no carrel here")

    def build_opener(*handlers):
        assert any(isinstance(h, deploy.urllib.request.ProxyHandler) and h.proxies == {} for h in handlers)
        return Opener()

    monkeypatch.setattr(deploy.urllib.request, "build_opener", build_opener)
    assert deploy.serving("0.11.0") is None
    assert seen == ["http://10.200.0.3:8080/healthz"]


def test_a_second_local_deploy_waits_for_none(tmp_path, monkeypatch):
    # Two --local runs would share config.json.incoming and the completion
    # record (#1274): the second stops before it changes anything.
    import fcntl

    (tmp_path / "run").mkdir()
    held = (tmp_path / "run" / "deploy.lock").open("w")
    fcntl.flock(held, fcntl.LOCK_EX)
    with pytest.raises(SystemExit, match="another deploy-go.py --local"):
        deploy_local(tmp_path, monkeypatch)


def test_a_malformed_tag_is_refused_before_anything_is_read(tmp_path, monkeypatch):
    # Not "unchanged" from serving() for a tag that is no release (#1274).
    deploy = load("deploy-go.py")
    monkeypatch.setattr(deploy, "serving", lambda version: pytest.fail("serving() ran"))
    monkeypatch.setattr(sys, "argv", ["deploy-go.py", "--local", "--release", "0.11.0"])
    with pytest.raises(SystemExit):
        deploy.main()


def test_every_template_off_the_node_storage_is_named_in_one_refusal(tmp_path, monkeypatch):
    control = load("install-control.py")
    monkeypatch.setattr(control, "TEMPLATES", tmp_path / "templates.json")
    (tmp_path / "templates.json").write_text(
        json.dumps(
            {
                "debian-13-minimal": {"vmid": 9013, "prepared": True, "environment": "minimal"},
                "a": {"vmid": 9020},
                "b": {"vmid": 9021},
            }
        )
    )
    configs = {
        9013: {"template": 1, "scsi0": "new:base-1-disk"},
        9020: {"scsi0": "old:base-2"},
        9021: {"scsi0": "old:base-3"},
    }
    monkeypatch.setattr(control, "capture", lambda *a: json.dumps(configs[int(a[2].split("/")[-2])]))
    with pytest.raises(SystemExit, match=r"a \(VMID 9020\), b \(VMID 9021\)"):
        control.templates_for(tmp_path, "pve", "new")


def test_the_unpacked_release_is_removed_when_the_deploy_ends(tmp_path, monkeypatch):
    import tarfile

    deploy = load("deploy-go.py")
    name = "carrel-v0.39.0-linux-amd64"
    source = tmp_path / "source" / name
    (source / "dist").mkdir(parents=True)
    (source / "REVISION").write_text("abc\n")
    archive = tmp_path / (name + ".tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(source, arcname=name)
    sums = hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n"

    def download(url, path):
        path.write_bytes(archive.read_bytes() if url.endswith(".tar.gz") else sums.encode())

    registered = []
    monkeypatch.setattr(deploy, "download", download)
    monkeypatch.setattr(deploy.atexit, "register", lambda f, *a, **k: registered.append((f, a, k)))
    monkeypatch.setattr(deploy.tempfile, "tempdir", str(tmp_path))

    release = deploy.fetch_release("v0.39.0", local=True)

    assert (release / "REVISION").read_text() == "abc\n"
    [(remove, args, options)] = registered
    remove(*args, **options)
    assert not release.parent.exists()
