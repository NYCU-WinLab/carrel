#!/usr/bin/env python3
"""Install or upgrade the control plane from a staged release, as root.

deploy-go.py copies a release to a stage directory on the first exit node and runs
`install-control.py host --stage DIR --version V` there. The host part installs the
node programs, then copies this script into CT 100 and runs its `ct` commands
there. A first install needs only /etc/carrel/config.json written in CT 100
(sites/<site>/config.example.json lists the keys); every later run keeps the
database, configuration, OAuth state and certificates.

A failed health check restores the previous binary, units and node programs. Older
databases are never restored by a failed upgrade.

`install-control.py rollback` undoes the newest upgrade on purpose (#768): the previous
binary, units, configuration and node programs. A release that migrated the database
leaves a schema the previous binary refuses; then rollback stops unless it is given
--database, which also puts back the database copy taken before that upgrade and loses
every write since.
"""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

CT = "100"
LIB = Path("/usr/local/lib/carrel")
# On the node.
NODE_JSON = Path("/etc/carrel/node.json")
SITE = Path("/etc/carrel/site.json")
TEMPLATES = Path("/etc/carrel/templates.json")
# The new jump-access.py in CT 102 while the deploy asks with it (#1396).
JUMP_CHECK = "/usr/local/lib/carrel/jump-access.check"
HELPERS = {"guest-report.py": "644", "guest-access.py": "644", "gateway-sync.py": "644", "jump-access.py": "644"}
# Node programs that run: node-agent.py behind SSH, carrel-agent on a node whose
# transport is agent (PLAN 8.6; configure-nodes.py starts it).
EXECUTABLES = {"node-agent.py": "755", "carrel-agent": "755"}
# configure-nodes.py makes it once; a run that rotates it and then fails puts
# the old one back with the old digest in config.json.
AGENT_TOKEN = Path("/etc/carrel/agent-token")
# In CT 100. A deploy that puts a node back on SSH makes it (#604).
NODE_KEY = "/etc/carrel/node_key"
# Seconds undo() waits for that key to go while carrel is stopped.
RETIRE_TIMEOUT = 120
TERMINAL = ("succeeded", "failed", "rolled_back", "cleanup_failed")
KEEP = 5
DATABASE = Path("/var/lib/carrel/carrel.db")
# A restore from the nightly archive (handbook) leaves this file: the archive
# may hold operations that only the restored service can finish, so the
# active-operation guard lets them through once, and a healthy install removes it.
RESTORING = Path("/var/lib/carrel/restore-in-progress")
# Upgrade stages on the first exit node, and control plane archives in CT 100.
STAGES = Path("/var/lib/carrel")
ROLLBACK = Path("/opt/carrel/rollback")
# Inside CT 100.
ETC = Path("/etc/carrel")
UNIT_DIR = Path("/etc/systemd/system")
BINARY = Path("/usr/local/bin/carrel")
# In CT 100: the new binary, only while it checks the configuration.
CONFIG_CHECK = "/usr/local/bin/carrel.check"
UNITS = {
    "carrel.service": """[Unit]
Description=Carrel MCP control plane
After=network-online.target
Wants=network-online.target
[Service]
User=carrel
Group=carrel
WorkingDirectory=/var/lib/carrel
ExecStart=/usr/local/bin/carrel
KillMode=mixed
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/carrel
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
[Install]
WantedBy=multi-user.target
""",
    "carrel-backup.service": """[Unit]
Description=Consistent Carrel database and configuration backup
After=network-online.target
[Service]
Type=oneshot
User=carrel
Group=carrel
UMask=0077
ExecStart=/usr/local/bin/carrel -backup
WorkingDirectory=/var/lib/carrel
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/carrel
""",
    "carrel-backup.timer": """[Unit]
Description=Daily off-site Carrel control backup
[Timer]
OnCalendar=*-*-* 03:15:00
RandomizedDelaySec=300
Persistent=true
[Install]
WantedBy=timers.target
""",
}
# What a failed upgrade puts back in CT 100, from the archive taken before it.
# Configuration keys an upgrade renames before the new binary reads them.
RENAMED_KEYS = {
    "function_hosts": "service_hosts",
    "function_env_key": "service_env_key",
    "function_env_old_keys": "service_env_old_keys",
}
CONFIGURED = ["etc/carrel/config.json", "etc/carrel/ssh_config", "etc/carrel/known_hosts", "etc/carrel/agent/lab-root.pem"]
ACTIVATED = [*(f"etc/systemd/system/{name}" for name in UNITS), "usr/local/bin/carrel"]


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, text=True, **kwargs)


def capture(*args):
    return run(*args, capture_output=True).stdout


# --- inside CT 100 ---------------------------------------------------------


def ct_setup():
    """Create the service account and directories a first install needs."""
    if not Path("/etc/carrel/config.json").exists():
        raise SystemExit("Write /etc/carrel/config.json in CT 100 first (see sites/<site>/config.example.json)")
    if subprocess.run(["id", "carrel"], capture_output=True, check=False).returncode:
        run("useradd", "--system", "--home-dir", "/var/lib/carrel", "--shell", "/usr/sbin/nologin", "carrel")
    run("install", "-d", "-o", "carrel", "-g", "carrel", "-m", "700", "/var/lib/carrel")
    run("install", "-d", "-m", "755", "/etc/carrel", "/usr/local/lib/carrel")
    run("install", "-d", "-m", "700", "/opt/carrel/rollback")
    run("chown", "root:carrel", "/etc/carrel/config.json")
    os.chmod("/etc/carrel/config.json", 0o640)


# The phases in which operation_cancel may still end a waiting job
# (cancelPhases in internal/carrel/operations.go).
CANCEL_PHASES = ("waiting_for_priority_operation", "waiting_for_machine_operation", "waiting_for_import_slot",
                 "waiting_for_migration_slot", "waiting_for_plugin")


def cancel_restored(db):
    """End the archived jobs that had changed nothing, as operation_cancel would.

    Its owner may have cancelled such a job after the archive was made, and a
    restore must not run it again (a machine_delete would remove a machine
    the owner kept). The owner submits it again if it is still wanted.
    """
    cancelled = []
    for key, data in db.execute("SELECT id, data FROM objects WHERE kind='operations'").fetchall():
        op = json.loads(data)
        reserved = db.execute(
            "SELECT 1 FROM objects WHERE kind != 'operations' AND json_extract(data,'$.operation_id') = ? LIMIT 1",
            (key,)).fetchone()
        # An admin's reconcile_run the archive caught is never run again: it
        # could lift the restore's hold or sweep backups before the handbook
        # steps (#1237); the admin runs it again.
        reconcile = op.get("tool") == "reconcile_run" and op.get("state") not in TERMINAL
        fresh = reconcile or op.get("state") == "queued" and not op.get("attempts") and op.get("tool") != "tenant_suspend"
        waiting = (op.get("state") == "waiting" and op.get("phase") in CANCEL_PHASES and op.get("dispatched") is False
                   and op.get("resource_changes") is False and op.get("prepared_result") is None and not reserved)
        if not fresh and not waiting:
            continue
        op.update(state="failed", phase="cancelled", cancelled_by="restore", updated_at=time.time(),
                  error={"code": "cancelled", "recovery": "retry",
                         "message": "Cancelled by a restore of the control plane; submit it again if still wanted"})
        for k in ("ready_at", "waiting_for"):
            op.pop(k, None)
        db.execute("UPDATE objects SET data = ? WHERE kind='operations' AND id = ?", (json.dumps(op), key))
        cancelled.append(key)
    db.commit()
    return cancelled


def hold_private_sites(db):
    """Hold every private site until an admin lifts it (#1237).

    The archive may show a site active that was revoked after it. The
    service then gives no private site a peer, a route, an agent sign-in or
    a certificate until reconcile_run runs with restore_done.
    """
    db.execute("INSERT OR REPLACE INTO site VALUES('restore', 'private_sites_hold', ?)",
               (json.dumps({"at": time.time()}),))
    db.commit()


def ct_preflight():
    import sqlite3

    if not DATABASE.exists():
        print(json.dumps({"active_operations": 0, "first_install": True}))
        return
    cancelled = []
    if RESTORING.exists():
        rw = sqlite3.connect(DATABASE)
        cancelled = cancel_restored(rw)
        hold_private_sites(rw)
        rw.close()
        # Written as root: the service, which runs as carrel, must still own its files.
        for suffix in ("", "-wal", "-shm"):
            path = Path(str(DATABASE) + suffix)
            if path.exists() and DATABASE.exists() and os.geteuid() == 0:
                shutil.chown(path, "carrel", "carrel")
    db = sqlite3.connect(f"file:{DATABASE}?mode=ro", uri=True)
    rows = db.execute("SELECT data FROM objects WHERE kind='operations'").fetchall()
    active = [json.loads(v)["id"] for (v,) in rows if json.loads(v)["state"] not in TERMINAL]
    if active and not RESTORING.exists():
        raise SystemExit("Active operations; retry deployment after completion")
    clients = db.execute("SELECT count(*) FROM oauth WHERE kind='client'").fetchone()[0]
    print(json.dumps({"active_operations": len(active), "oauth_clients": clients, "restoring": RESTORING.exists(),
                      "cancelled_by_restore": cancelled}))


def ct_backup(stamp):
    import sqlite3

    root = Path("/opt/carrel/rollback")
    root.mkdir(parents=True, mode=0o700, exist_ok=True)
    archive_path = root / f"go-{stamp}.tar.gz"
    copy = root / f"go-{stamp}.db"
    with tarfile.open(archive_path, "w:gz") as archive:
        for name in ["/etc/carrel", *(f"/etc/systemd/system/{u}" for u in UNITS), "/var/lib/carrel/certificates",
                     "/usr/local/bin/carrel"]:
            if Path(name).exists():
                archive.add(name, arcname=name.lstrip("/"))
        if DATABASE.exists():
            source, target = sqlite3.connect(DATABASE), sqlite3.connect(copy)
            source.backup(target)
            target.close()
            source.close()
            archive.add(copy, arcname="var/lib/carrel/carrel.db")
            copy.unlink()
    os.chmod(archive_path, 0o600)
    # This archive and the 4 newest others stay; the nightly off-site backup
    # keeps the history.
    for old in sorted(p for p in root.glob("go-*.tar.gz") if p != archive_path)[: -(KEEP - 1)]:
        old.unlink()
    print(json.dumps({"control_backup": str(archive_path)}))


def ct_activate():
    """Write the units, switch the binary and record the installed templates."""
    for name, text in UNITS.items():
        (UNIT_DIR / name).write_text(text)
    os.replace(str(BINARY) + ".next", BINARY)
    manifest = ETC / "templates.next.json"
    path = ETC / "config.json"
    config = json.loads(path.read_text())
    # Functions became services (#908): the new binary refuses the old keys.
    # A key already under the new name wins. The previous file is in this
    # upgrade's backup and comes back with a rollback.
    for before, after in RENAMED_KEYS.items():
        if before in config:
            value = config.pop(before)
            config.setdefault(after, value)
    environment = config.setdefault("vm_environment", {})
    keys = ("environment", "packages", "built_at", "node_archive", "node_sha256", "sha256")
    for image, entry in json.loads(manifest.read_text()).items():
        environment[image] = {k: entry[k] for k in keys if k in entry}
    pending = path.with_name("config.json.next")
    pending.unlink(missing_ok=True)
    # Created 0600: the configuration holds secrets.
    with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
        stream.write(json.dumps(config, indent=2) + "\n")
    stat = path.stat()
    os.chown(pending, stat.st_uid, stat.st_gid)
    os.chmod(pending, stat.st_mode & 0o777)
    os.replace(pending, path)
    manifest.unlink()


def ct_schema(stamp):
    """Print the schema version of the database and of the copy taken before upgrade stamp."""
    import sqlite3

    def version(path):
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            return db.execute("PRAGMA user_version").fetchone()[0]
        finally:
            db.close()

    out = {"current": version(DATABASE) if DATABASE.exists() else None, "before": None}
    archive_path = ROLLBACK / f"go-{stamp}.tar.gz"
    if not archive_path.exists():
        raise SystemExit(f"The control plane archive {archive_path} of upgrade {stamp} was pruned; "
                         "it cannot be rolled back")
    with tarfile.open(archive_path) as archive:
        if "var/lib/carrel/carrel.db" in archive.getnames():
            scratch = ROLLBACK / f"schema-{stamp}.db"
            with archive.extractfile("var/lib/carrel/carrel.db") as source, open(scratch, "wb") as target:
                shutil.copyfileobj(source, target)
            try:
                out["before"] = version(scratch)
            finally:
                scratch.unlink()
    print(json.dumps(out))


def ct_prepare_database(stamp, schema):
    """Unpack the database copy of upgrade stamp beside the database, while
    carrel still runs, and check it is whole and at schema."""
    import sqlite3

    pending = DATABASE.with_name("carrel.db.rollback")
    with (
        tarfile.open(ROLLBACK / f"go-{stamp}.tar.gz") as archive,
        archive.extractfile("var/lib/carrel/carrel.db") as source,
        os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as target,
    ):
        shutil.copyfileobj(source, target)
    db = sqlite3.connect(f"file:{pending}?mode=ro", uri=True)
    try:
        check = db.execute("PRAGMA integrity_check").fetchone()[0]
        version = db.execute("PRAGMA user_version").fetchone()[0]
    finally:
        db.close()
    if check != "ok" or version != int(schema):
        pending.unlink()
        raise SystemExit(f"The database copy of upgrade {stamp} is damaged or at schema {version}, not {schema}")
    if os.geteuid() == 0:
        shutil.chown(pending, "carrel", "carrel")
    print(json.dumps({"prepared": str(pending)}))


def ct_restore_database(stamp):
    """Put the prepared copy of upgrade stamp in place. carrel must be stopped."""
    if subprocess.run(["systemctl", "is-active", "--quiet", "carrel"], check=False, capture_output=True).returncode == 0:
        raise SystemExit("Stop carrel before restoring its database")
    pending = DATABASE.with_name("carrel.db.rollback")
    if not pending.exists():
        raise SystemExit(f"No prepared database copy: run ct prepare-database {stamp} first")
    # The copy is whole: a write-ahead log of the newer database must not be
    # replayed onto it.
    # Move the log aside rather than delete it: if the rename fails, it goes
    # back, so the running release never starts on a database without its log.
    aside = []
    try:
        for suffix in ("-wal", "-shm"):
            log = Path(str(DATABASE) + suffix)
            if log.exists():
                os.replace(log, str(log) + ".rollback")
                aside.append(log)
        os.replace(pending, DATABASE)
    except OSError:
        for log in aside:
            try:
                os.replace(str(log) + ".rollback", log)
            except OSError as error:
                print(f"Could not put {log} back from {log}.rollback: {error}", file=sys.stderr)
        raise
    # The database is restored: a leftover log copy is only a warning.
    for log in aside:
        try:
            Path(str(log) + ".rollback").unlink(missing_ok=True)
        except OSError as error:
            print(f"Could not remove {log}.rollback: {error}", file=sys.stderr)
    print(json.dumps({"database": str(DATABASE), "restored_from": f"go-{stamp}"}))


def ct_restore(stamp, names):
    with tarfile.open(f"/opt/carrel/rollback/go-{stamp}.tar.gz") as archive:
        present = set(archive.getnames())
        for name in names:
            if name in present:
                archive.extract(name, "/", filter="data")
    Path("/etc/carrel/templates.next.json").unlink(missing_ok=True)


# --- on the first exit node -----------------------------------------------


def ct(*args):
    run("pct", "exec", CT, "--", *args)


def ct_command(*args):
    ct("python3", "/usr/local/lib/carrel/install-control.py", "ct", *args)


def push(source, target, mode):
    run("pct", "push", CT, source, target, "--perms", mode)


def templates_for(stage, node, storage):
    """Merge a staged templates.json into the node's map and check every template."""
    templates = json.loads(TEMPLATES.read_text()) if TEMPLATES.exists() else {}
    if (stage / "templates.json").exists():
        templates.update(json.loads((stage / "templates.json").read_text()))
    minimal = templates.get("debian-13-minimal", {})
    if minimal.get("prepared") is not True or minimal.get("environment") != "minimal":
        raise SystemExit("Install the prepared Debian minimal template before deploying")
    bad = []
    for name, entry in templates.items():
        vmid = entry["vmid"]
        if not isinstance(vmid, int) or not 9000 <= vmid <= 9999:
            raise SystemExit("Invalid template VMID")
        cfg = json.loads(capture("pvesh", "get", f"/nodes/{node}/qemu/{vmid}/config", "--output-format", "json"))
        if cfg.get("template") != 1 or not cfg.get("scsi0", "").startswith(storage + ":base-"):
            bad.append(f"{name} (VMID {vmid})")
    if bad:
        raise SystemExit(f"Not an immutable template on {storage} of this node, rebuild: " + ", ".join(bad))
    return templates


def origin_host():
    # Only the origin leaves CT 100; the configuration also holds secrets.
    # origin defaults to carrel.<domain> (#1252), as carrel reads it.
    code = ("import json,urllib.parse;c=json.load(open('/etc/carrel/config.json'));"
            "print(urllib.parse.urlsplit(c.get('origin') or 'https://carrel.'+c['domain']).hostname)")
    return capture("pct", "exec", CT, "--", "python3", "-c", code).strip()


def healthy(version, host_name):
    for _ in range(30):
        try:
            request = urllib.request.Request("http://10.200.0.3:8080/healthz", headers={"Host": host_name})
            health = json.load(urllib.request.urlopen(request, timeout=2))
            if health.get("version") == version:
                return health
        except (OSError, ValueError):
            pass
        time.sleep(1)
    raise SystemExit("Health check failed: the new version did not answer")


def agent_connected(since, wait=60):
    """True once the agent logs a claim the control plane took, after since."""
    for _ in range(wait):
        log = subprocess.run(["journalctl", "-u", "carrel-agent", "--since", f"@{since}", "-o", "cat"],
                             capture_output=True, text=True, check=False)
        if '"agent_connected"' in (log.stdout or ""):
            return True
        time.sleep(1)
    return False


@contextlib.contextmanager
def exclusive(directory):
    """The node's deploy lock: one deploy or rollback at a time, from choosing
    the upgrade to the health check."""
    fd = os.open(directory / "deploy.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another deploy or rollback is running on this node") from None
        yield
    finally:
        os.close(fd)


def move_frozen_back():
    """Move the frozen machine records back to core rows with the binary in place,
    which carrel is stopped on, before an older one replaces it (#720). That
    release reads only core rows: its backup sweep would take a frozen
    machine's backup for an orphan, and its only copy with it. A binary
    without the flag has nothing to move. Returns the reason it refused, or None."""
    shown = subprocess.run(["pct", "exec", CT, "--", "/usr/local/bin/carrel", "-h"], capture_output=True, text=True,
                           check=False)
    # Only an answer says the binary lacks the flag: a probe that did not run
    # proves nothing, and then the older binary must not start.
    if shown.returncode:
        return "could not ask the binary for its flags: " + ((shown.stderr or "").strip()[-300:] or f"exit {shown.returncode}")
    if "move-frozen-back" not in (shown.stdout or "") + (shown.stderr or ""):
        return None
    moved = subprocess.run(["pct", "exec", CT, "--", "runuser", "-u", "carrel", "--", "/usr/local/bin/carrel",
                            "-move-frozen-back"], capture_output=True, text=True, check=False)
    if moved.returncode:
        return ((moved.stderr or "") + (moved.stdout or "")).strip()[-600:] or f"exit {moved.returncode}"
    return None


def undo(stage, stamp, before, had_release, configured, activated, retire_key=False, frozen_back=True, start=True):
    """Put back what upgrade stamp replaced, and start carrel again.

    retire_key: the run found no node key, so one it made goes again (#934).
    frozen_back: move the frozen machine records back first; not when the
    database copy from before the upgrade was put back, which has none and
    which the newer binary must not open."""
    # Every step runs even if one fails: the service must come back. Only a
    # refused move back stops it all, as the older release would lose a
    # frozen machine's backup.
    subprocess.run(["pct", "exec", CT, "--", "systemctl", "stop", "carrel"], check=False)
    refused = move_frozen_back() if activated and frozen_back else None
    if refused:
        # Nothing is put back: the newer binary stays, to run the move back
        # once what it names is fixed, or to start again and finish it.
        raise SystemExit("carrel -move-frozen-back refused, so nothing was rolled back and carrel stays stopped: "
                         "the older release's sweep would remove the backups of frozen machines. Fix what it "
                         "names, then run it in CT 100 and roll back again, or start carrel to stay on this "
                         "release. " + refused)
    if configured or activated:
        names = json.dumps(CONFIGURED + (ACTIVATED if activated else []))
        subprocess.run(["pct", "exec", CT, "--", "python3", "/usr/local/lib/carrel/install-control.py", "ct",
                        "restore", stamp, names], check=False)
    for name, path in before.items():
        saved = stage / ("before-" + name)
        try:
            if saved.exists():
                # Beside the target, then renamed: a running carrel-agent
                # keeps its file busy (ETXTBSY) against a copy in place.
                # Created 0600, so the token is never readable on the way.
                pending = Path(str(path) + ".restore")
                pending.unlink(missing_ok=True)
                with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                    stream.write(saved.read_bytes())
                shutil.copystat(saved, pending)
                os.replace(pending, path)
            elif name == "release.json" and not had_release and path.exists():
                # An install before #555 had no release record: none is truer than the new one.
                path.unlink()
        except OSError as error:
            print(f"WARNING: could not restore {path}: {error}", file=sys.stderr)
    if retire_key:
        # config.json is back to what it was; with every node there on the
        # agent the key configure-nodes.py just authorized goes, and it keeps
        # the key otherwise. Bounded, and a failure only leaves the key: carrel
        # is stopped until this returns.
        try:
            retired = subprocess.run(["python3", str(stage / "configure-nodes.py"), "--retire-node-key",
                                      "--restored"], check=False, capture_output=True, text=True,
                                     timeout=RETIRE_TIMEOUT)
            error = (retired.stderr or "").strip()[-400:] if retired.returncode else None
        except (OSError, subprocess.SubprocessError) as e:
            error = str(e)
        if error is not None:
            print("WARNING: could not remove the node key a failed deploy made: " + error, file=sys.stderr)
    subprocess.run(["pct", "exec", CT, "--", "systemctl", "daemon-reload"], check=False)
    if start:
        subprocess.run(["pct", "exec", CT, "--", "systemctl", "start", "carrel"], check=False)


def host(stage, version):
    with exclusive(stage.parent):
        install(stage, version)


def check_config(stage):
    """Have the new binary read CT 100's config.json while the running release still serves.

    A key the new release requires and the file lacks (#1251) stops the deploy here, with
    nothing changed. Found later, the new binary would not start, and the rollback's
    -move-frozen-back reads the same file, refuses it, and leaves carrel stopped.

    Skipped when no release serves: a first install, or a restore into a rebuilt CT 100,
    where the files the config names (agent and pairing certificates) appear only once
    configure-nodes.py has run, and a failed install has nothing to roll back to anyway.
    """
    restoring = subprocess.run(["pct", "exec", CT, "--", "test", "-e", str(RESTORING)], check=False).returncode == 0
    installed = subprocess.run(["pct", "exec", CT, "--", "test", "-x", str(BINARY)], check=False).returncode == 0
    if restoring or not installed:
        return
    run("pct", "push", CT, stage / "carrel", CONFIG_CHECK, "--perms", "755")
    try:
        checked = subprocess.run(["pct", "exec", CT, "--", "runuser", "-u", "carrel", "--", CONFIG_CHECK,
                                  "-check-config"], capture_output=True, text=True, check=False)
    finally:
        subprocess.run(["pct", "exec", CT, "--", "rm", "-f", CONFIG_CHECK], check=False)
    if checked.returncode:
        raise SystemExit("The new release refuses /etc/carrel/config.json in CT 100, so nothing was changed and "
                         "the running release keeps serving. Add what it names (sites/<site>/config.example.json "
                         "lists the keys), then deploy again: "
                         + (((checked.stderr or "") + (checked.stdout or "")).strip()[-600:] or f"exit {checked.returncode}"))


def jump_host():
    """True when the site file names a jump host."""
    try:
        return bool(json.loads(SITE.read_text()).get("ssh_jump"))
    except (OSError, ValueError):
        return False  # configure-nodes.py reads the same file and says what is wrong with it


# A jump host that hangs must not hold a deploy: each command in CT 102 gets this long.
JUMP_WAIT = 60


def ask_jump(stage):
    """Run the staged helper's --check in CT 102 as nobody, the user sshd runs it as."""
    run("pct", "push", "102", stage / "jump-access.py", JUMP_CHECK, "--perms", "755", timeout=JUMP_WAIT)
    try:
        return subprocess.run(["pct", "exec", "102", "--", "runuser", "-u", "nobody", "--", "python3",
                               JUMP_CHECK, "--check"], capture_output=True, text=True, check=False, timeout=JUMP_WAIT)
    finally:
        with contextlib.suppress(subprocess.TimeoutExpired):
            subprocess.run(["pct", "exec", "102", "--", "rm", "-f", JUMP_CHECK], check=False, timeout=JUMP_WAIT)


def why(done):
    return (done.stderr or "").strip()[-300:] or f"exit {done.returncode}"


def check_jump(stage):
    """Have the jump host ask the running control plane, as its sshd does at each login (#1369).

    The jump host keeps no pushed keys or certificate map (#1396): if CT 102 cannot reach
    /internal/jump-access, every login through it is refused, and nothing shows that until a
    member tries. So the deploy asks first, before carrel stops.

    Skipped where there is nothing to ask or nothing to lose: a site without a jump host, a
    restore, a stopped or absent carrel, and a jump host no deploy has configured yet. Those
    are asked once the new release serves (warn_jump).
    """
    if not jump_host():
        return

    def ok(*args):
        return subprocess.run(["pct", "exec", *args], capture_output=True, check=False).returncode == 0

    if ok(CT, "--", "test", "-e", str(RESTORING)) or not ok(CT, "--", "systemctl", "is-active", "--quiet", "carrel"):
        return
    kept = "The control plane was not stopped and the running release keeps serving."
    known = ("if test -e /etc/carrel-jump/access-token || test -e /usr/local/lib/carrel/jump-sync.py; "
             "then echo configured; else echo new; fi")
    stuck = SystemExit(f"The jump host (CT 102) did not finish a command in {JUMP_WAIT} seconds. This release keeps "
                       "no pushed keys on the jump host, so the deploy must see it ask the control plane first. "
                       f"{kept} Check CT 102, then deploy again.")
    try:
        probe = subprocess.run(["pct", "exec", "102", "--", "sh", "-c", known], capture_output=True, text=True,
                               check=False, timeout=JUMP_WAIT)
    except subprocess.TimeoutExpired:
        raise stuck from None
    state = (probe.stdout or "").strip()
    if probe.returncode or state not in ("configured", "new"):
        # A jump host that cannot run a command is not one "no deploy has configured yet".
        raise SystemExit(f"Cannot run a command in the jump host (CT 102): {why(probe)}. This release keeps no "
                         "pushed keys on the jump host, so the deploy must see it ask the control plane first. "
                         f"{kept} Start CT 102 (pct start 102), then deploy again.")
    if state == "new":
        return
    try:
        checked = ask_jump(stage)
    except subprocess.TimeoutExpired:
        raise stuck from None
    if checked.returncode:
        raise SystemExit("The jump host (CT 102) got no answer from the control plane's /internal/jump-access ("
                         f"{why(checked)}). This release keeps no pushed keys on the jump host, so every login "
                         f"through it would be refused. {kept} Check that the running release is "
                         "0.35.0 or newer, that bootstrap-platform.py --firewall has run (CT 102 must reach "
                         "10.200.0.3:8080), and that /etc/carrel-jump/access-url and access-token exist in CT 102; "
                         "then deploy again.")


def warn_jump(stage):
    """Ask again at the end of the deploy, and only say what it found.

    This is the first check for a first install, a restore and a jump host this deploy configured.
    The release is already serving and its agents are up, so a failure here is a warning: putting
    the older release back would not bring the logins back either.
    """
    if not jump_host():
        return
    try:
        problem = why(checked) if (checked := ask_jump(stage)).returncode else ""
    except (subprocess.SubprocessError, OSError) as error:
        problem = f"the check did not run: {type(error).__name__}"
    if problem:
        print(f"WARNING: the jump host (CT 102) gets no answer from the control plane ({problem}). Every login "
              "through the jump host is refused until it does. See 'SSH jump host' in docs/operator-handbook.md.",
              file=sys.stderr)


def install(stage, version):
    stamp = stage.name.removeprefix("go-upgrade-")
    for name, expected in json.loads((stage / "hashes.json").read_text()).items():
        if hashlib.sha256((stage / name).read_bytes()).hexdigest() != expected:
            raise SystemExit("Transfer checksum mismatch: " + name)
    # The binary itself names its version (issue #56): a checkout and a build
    # that disagree stop here, before anything changes.
    built = json.loads(capture(stage / "carrel", "-version"))["version"]
    if built != version:
        raise SystemExit(f"The binary is version {built}, the checkout {version}")
    node = socket.gethostname().split(".")[0]
    storage = json.loads(NODE_JSON.read_text())["storage"]
    templates = templates_for(stage, node, storage)
    run("python3", stage / "configure-reader.py")
    run("install", "-d", "-m", "755", LIB)
    ct("install", "-d", "-m", "755", "/usr/local/lib/carrel")
    push(stage / "install-control.py", "/usr/local/lib/carrel/install-control.py", "755")
    ct_command("setup")
    host_name = origin_host()
    ct_command("preflight")
    check_config(stage)
    check_jump(stage)
    # A first install has no units yet; stopping them is then a no-op.
    for unit in ("carrel-backup.timer", "carrel-backup.service", "carrel"):
        subprocess.run(["pct", "exec", CT, "--", "systemctl", "stop", unit], capture_output=True, check=False)
    before = {"templates.json": TEMPLATES, "release.json": LIB / "release.json", "agent-token": AGENT_TOKEN,
              **{h: LIB / h for h in [*HELPERS, *EXECUTABLES]}}
    # Read before anything can fail: only a record this run created may be removed.
    had_release = (LIB / "release.json").exists()
    # Read before configure-nodes.py can make one: only a key this run made goes on a failure (#934).
    had_key = subprocess.run(["pct", "exec", CT, "--", "test", "-f", NODE_KEY], check=False).returncode == 0
    configured = activated = False
    restoring = subprocess.run(["pct", "exec", CT, "--", "test", "-f", str(RESTORING)], check=False).returncode == 0
    try:
        ct_command("preflight")
        ct_command("backup", stamp)
        for name, path in before.items():
            if path.exists():
                shutil.copy2(path, stage / ("before-" + name))
        merged = stage / "templates.merged.json"
        merged.write_text(json.dumps(templates, indent=2) + "\n")
        run("install", "-m", "600", merged, TEMPLATES)
        push(merged, "/etc/carrel/templates.next.json", "600")
        for name, mode in {**HELPERS, **EXECUTABLES}.items():
            run("install", "-m", mode, stage / name, str(LIB / name) + ".next")
            os.replace(str(LIB / name) + ".next", LIB / name)
        # The release the node programs came from, which node-agent reports in
        # its inventory so node_list shows a node left on another version (#555).
        release = stage / "release.json"
        release.write_text(json.dumps({"version": version, "sha256": json.loads((stage / "hashes.json").read_text())}) + "\n")
        run("install", "-m", "644", release, LIB / "release.json")
        # Same programs on every site node; CT 100 must reach each adapter.
        configured = True
        run("python3", stage / "configure-nodes.py")
        push(stage / "carrel", "/usr/local/bin/carrel.next", "755")
        # Served to tenant machines at /apps/v1/carrel-deployd (PLAN 7.9).
        push(stage / "carrel-deployd", "/usr/local/lib/carrel/carrel-deployd", "755")
        # The fetch container's downloader (PLAN 7.8), when the site has one.
        if Path("/etc/pve/lxc/103.conf").exists():
            # Beside the running binary, then renamed: a download in progress keeps its copy.
            run("pct", "push", "103", stage / "carrel-fetch", "/usr/local/bin/carrel-fetch.next", "--perms", "755")
            run("pct", "exec", "103", "--", "mv", "/usr/local/bin/carrel-fetch.next", "/usr/local/bin/carrel-fetch")
        activated = True
        ct_command("activate")
        ct("systemctl", "daemon-reload")
        ct("systemctl", "enable", "--now", "carrel")
        health = healthy(version, host_name)
        ct("systemctl", "is-active", "carrel")
        ct("rm", "-f", str(RESTORING))
        print(json.dumps({"health": health, "node_backup": str(stage),
                          "control_backup": f"/opt/carrel/rollback/go-{stamp}.tar.gz"}))
    except BaseException:
        # A restore's fallback may be a release that does not know the hold
        # (#1237): it is not started, and stays stopped until a restore succeeds.
        undo(stage, stamp, before, had_release, configured, activated, configured and not had_key, start=not restoring)
        if restoring:
            subprocess.run(["pct", "exec", CT, "--", "systemctl", "stop", "carrel"], capture_output=True, check=False)
        raise
    finally:
        # Absent only when a first install failed before its units existed.
        subprocess.run(["pct", "exec", CT, "--", "systemctl", "enable", "--now", "carrel-backup.timer"], check=False)
    # The node's agent starts or stops only now, against a healthy control
    # plane: a failed upgrade above never touched it.
    agents(stage)
    # Last: with every node on the agent and every agent connected, the
    # control plane's SSH key to the nodes goes (#604). A rollback runs the
    # older release's configure-nodes.py, which makes a new one.
    retired = subprocess.run(["python3", str(stage / "configure-nodes.py"), "--retire-node-key"], check=False,
                             capture_output=True, text=True)
    if retired.returncode:
        raise SystemExit("The node key was not removed (" + (retired.stderr or "").strip()[-400:] + "). The control "
                         "plane and the agents are up; deploy again to retry.")
    print(retired.stdout.strip())
    for old in sorted(p for p in stage.parent.glob("go-upgrade-*") if p != stage)[: -(KEEP - 1)]:
        shutil.rmtree(old)
    # After everything the site needs: a jump host that does not answer holds nothing up.
    warn_jump(stage)


def agents(stage):
    """Start or stop carrel-agent on every agent node and check each one reaches the control plane."""
    since = int(time.time())
    agent = subprocess.run(["python3", str(stage / "configure-nodes.py"), "--agent-service"], check=False,
                           capture_output=True, text=True)
    try:
        report = json.loads(agent.stdout or "{}")
    except ValueError:
        report = {}
    if agent.returncode and "agent" not in report:
        raise SystemExit("carrel-agent was not started or stopped "
                         f"({(agent.stderr or '').strip()[-400:]}); run "
                         f"python3 {stage}/configure-nodes.py --agent-service on this node")
    if '"started"' in (agent.stdout or "") and not agent_connected(since):
        # The control plane is up, but this node's jobs wait for its agent.
        raise SystemExit("carrel-agent did not reach the control plane within 60 s: see journalctl -u "
                         "carrel-agent. To go back to SSH, remove this node from agent_nodes and deploy again.")
    # The other nodes' agents reach the listener only through the infra firewall's
    # 8443 rule: a node that never connects must fail the deploy, not wait silently.
    peers = report.get("peers") or {}
    if "pushed" in peers.values():
        check = subprocess.run(["python3", str(stage / "configure-nodes.py"), "--agent-check", str(since)],
                               check=False, capture_output=True, text=True)
        if check.returncode:
            raise SystemExit(f"carrel-agent on another node did not reach the control plane within 60 s "
                             f"({(check.stdout or '').strip()}): see journalctl -u carrel-agent on that node. "
                             "Run bootstrap-platform.py --firewall on the first exit node. A node in "
                             "agent_identity.certificate_nodes also needs a valid certificate: enrol it, or "
                             "remove it from certificate_nodes. Or remove the node from agent_nodes and deploy again.")
    if report.get("plugins_error"):
        raise SystemExit(f"The plugins were not installed ({report['plugins_error']}): fix the site file's "
                         "plugins and deploy again. The control plane and the agents are up.")


def previous_stage(release):
    """The newest kept stage that staged this release, with the configure-nodes.py it recorded.

    The digest comes from the rolled-back upgrade's saved release record, not from the stage itself."""
    expected = (release.get("sha256") or {}).get("configure-nodes.py")
    if not expected:
        return None
    for stage in sorted(STAGES.glob("go-upgrade-*"), reverse=True):
        script = stage / "configure-nodes.py"
        try:
            staged = json.loads((stage / "release.json").read_text())
        except (OSError, ValueError):
            continue
        if staged == release and script.exists() and hashlib.sha256(script.read_bytes()).hexdigest() == expected:
            return stage
    return None


def rollback(database):
    """Undo the upgrade that installed the running release: binaries, units,
    configuration and node programs, and with database, the database copy
    taken before it."""
    with exclusive(STAGES):
        roll_back(database)


def roll_back(database):
    installed = LIB / "release.json"
    current = json.loads(installed.read_text()) if installed.exists() else None
    # The newest stage is not always the release in effect: a failed upgrade
    # leaves its stage behind after it put the previous release back.
    # A deploy of the release already running changed nothing to go back to.
    stages = [s for s in sorted(STAGES.glob("go-upgrade-*"))
              if (s / "release.json").exists() and json.loads((s / "release.json").read_text()) == current
              and not ((s / "before-release.json").exists()
                       and json.loads((s / "before-release.json").read_text()) == current)]
    if not stages:
        raise SystemExit("No kept upgrade installed the running release (" + str(LIB / "release.json") +
                         "): deploy the release you want instead")
    stage = stages[-1]
    stamp = stage.name.removeprefix("go-upgrade-")
    if not (stage / "before-release.json").exists():
        raise SystemExit(f"The upgrade {stamp} kept no previous node programs: it was a first install")
    previous = json.loads((stage / "before-release.json").read_text())["version"]
    try:
        schema = json.loads(capture("pct", "exec", CT, "--", "python3", "/usr/local/lib/carrel/install-control.py",
                                    "ct", "schema", stamp))
    except subprocess.CalledProcessError as error:
        # capture() keeps stderr, where ct schema says what is wrong.
        raise SystemExit((error.stderr or "").strip() or str(error)) from None
    migrated = schema["before"] is not None and schema["current"] != schema["before"]
    if migrated and not database:
        raise SystemExit(f"The upgrade {stamp} moved the database from schema version {schema['before']} to "
                         f"{schema['current']}, which {previous} refuses. Run again with --database to also put "
                         "back the copy taken before it. That loses every write since the upgrade.")
    if database:
        if schema["before"] is None:
            raise SystemExit(f"The upgrade {stamp} kept no database copy")
        # Unpacked and checked while carrel still runs: a full disk or a bad
        # copy stops here, with nothing stopped.
        ct_command("prepare-database", stamp, str(schema["before"]))
    host_name = origin_host()
    before = {"templates.json": TEMPLATES, "release.json": LIB / "release.json", "agent-token": AGENT_TOKEN,
              **{h: LIB / h for h in [*HELPERS, *EXECUTABLES]}}
    for unit in ("carrel-backup.timer", "carrel-backup.service", "carrel"):
        subprocess.run(["pct", "exec", CT, "--", "systemctl", "stop", unit], check=False)
    try:
        if database:
            print(f"Restoring the database copy of upgrade {stamp}: writes since then are lost", file=sys.stderr)
            try:
                ct_command("restore-database", stamp)
            except BaseException:
                # Nothing was replaced: the running release comes back as it was.
                subprocess.run(["pct", "exec", CT, "--", "systemctl", "start", "carrel"], check=False)
                raise
        undo(stage, stamp, before, False, True, True, frozen_back=not database)
        (stage / "rolled-back").write_text(json.dumps({"at": int(time.time()), "database": bool(database)}) + "\n")
        try:
            health = healthy(previous, host_name)
        except SystemExit as error:
            raise SystemExit(f"Rolled back to {previous}, database {'restored' if database else 'kept'}, but "
                             f"{previous} failed its health check ({error}). Do not run rollback again: it would "
                             "go one more upgrade back. See journalctl -u carrel in CT 100.") from None
    finally:
        subprocess.run(["pct", "exec", CT, "--", "systemctl", "enable", "--now", "carrel-backup.timer"], check=False)
    print(json.dumps({"rolled_back": stamp, "version": previous, "database_restored": bool(database), "health": health}))
    # The other nodes and every carrel-agent go back too, through the previous
    # release's own node step: a newer configure-nodes.py may write config keys
    # the restored carrel refuses.
    older = previous_stage(json.loads((stage / "before-release.json").read_text()))
    if older is None:
        print("No kept stage of " + previous + " with its configure-nodes.py: deploy " + previous +
              " again, so every node has the same programs.", file=sys.stderr)
        return
    run("python3", older / "configure-nodes.py")
    # carrel reads config.json, which configure-nodes.py rewrote, only at start.
    ct("systemctl", "restart", "carrel")
    healthy(previous, host_name)
    ct("systemctl", "is-active", "carrel")
    agents(older)
    print(json.dumps({"nodes_rolled_back": str(older)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="where", required=True)
    h = sub.add_parser("host")
    h.add_argument("--stage", type=Path, required=True)
    h.add_argument("--version", required=True)
    t = sub.add_parser("templates", help="check the merged template map against the node's storage; changes nothing")
    t.add_argument("--stage", type=Path, required=True)
    r = sub.add_parser("rollback", help="undo the upgrade that installed the running release")
    r.add_argument("--database", action="store_true",
                   help="also restore the database copy taken before it; writes since are lost")
    c = sub.add_parser("ct")
    c.add_argument("command", choices=["setup", "preflight", "backup", "activate", "restore", "schema",
                                       "prepare-database", "restore-database"])
    c.add_argument("args", nargs="*")
    a = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run as root")
    if a.where == "host":
        host(a.stage, a.version)
    elif a.where == "templates":
        templates_for(a.stage, socket.gethostname().split(".")[0], json.loads(NODE_JSON.read_text())["storage"])
    elif a.where == "rollback":
        rollback(a.database)
    elif a.command == "backup":
        ct_backup(a.args[0])
    elif a.command == "restore":
        ct_restore(a.args[0], json.loads(a.args[1]))
    elif a.command == "schema":
        ct_schema(a.args[0])
    elif a.command == "prepare-database":
        ct_prepare_database(a.args[0], a.args[1])
    elif a.command == "restore-database":
        ct_restore_database(a.args[0])
    else:
        {"setup": ct_setup, "preflight": ct_preflight, "activate": ct_activate}[a.command]()


if __name__ == "__main__":
    sys.exit(main())
