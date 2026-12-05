#!/usr/bin/env python3
"""Install or upgrade the control plane from a published release, or from this
checkout and sandbox-built binaries.

Copies the release to a stage directory on the first exit node and runs
install-control.py there; nothing is built on the workstation or the node.

With --local it runs on the first exit node itself, as install.sh does for a
first install (#1253): no SSH, no gh, and with --config it writes CT 100's
config.json when there is none. A release that already serves is left alone.
With --release the binaries and scripts come from the GitHub release archive,
checked against its SHA256SUMS; without it the deploy is a development build.
"""

import argparse
import atexit
import fcntl
import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "NYCU-WinLab/carrel"
BINARIES = ("carrel", "carrel-deployd", "carrel-fetch")
# Shipped since the agent (PLAN 8.6); an older release has none.
OPTIONAL = ("carrel-agent",)
# install-control.py runs the release; the rest are the node programs it installs.
SCRIPTS = ("install-control.py", "node-agent.py", "configure-reader.py", "configure-nodes.py",
           "guest-report.py", "guest-access.py", "gateway-sync.py", "jump-access.py")
# The jump host's push helpers, gone with the push (#1396). The installer of 0.38.0 and older still
# installs them, so they are staged when the release has them.
RETIRED = ("jump-sync.py", "jump-cert.py")
# The firewall check and the two installers it renders from; a release from before #1199 has none.
FIREWALL_CHECK = ("firewall-drift.py", "install-network.py", "bootstrap-platform.py")
# With --local: CT 100, its configuration and carrel's health endpoint there.
CT = "100"
CONFIG = "/etc/carrel/config.json"
HEALTH = "http://10.200.0.3:8080/healthz"
# On the first exit node: the release whose deploy finished every step, the
# node programs, plugins and firewall check included. A deploy removes it
# first, so a run that stops after carrel answers leaves none (#1272 review).
INSTALLED = "/var/lib/carrel/installed.json"
# One --local deploy at a time (#1274): two would share config.json.incoming,
# and a run could write INSTALLED after another failed. install.sh holds its
# own lock in the same directory and runs this one inside it.
DEPLOY_LOCK = Path("/run/carrel/deploy.lock")
# The node's active template map and its storage (install-control.py).
ACTIVE_TEMPLATES = Path("/etc/carrel/templates.json")
NODE_JSON = Path("/etc/carrel/node.json")


def new_templates(candidate):
    """True when a candidate templates.json changes the node's active map."""
    active = json.loads(ACTIVE_TEMPLATES.read_text()) if ACTIVE_TEMPLATES.exists() else {}
    return any(active.get(name) != entry for name, entry in json.loads(candidate.read_text()).items())


def templates_off_storage():
    """True when an active template is not a base disk on the node's storage,
    as after install.sh with another --storage (#1277)."""
    if not NODE_JSON.exists() or not ACTIVE_TEMPLATES.exists():
        return False
    storage = json.loads(NODE_JSON.read_text()).get("storage")
    for entry in json.loads(ACTIVE_TEMPLATES.read_text()).values():
        found = run(["qm", "config", str(entry["vmid"])], check=False, capture_output=True)
        if found.returncode or f"\nscsi0: {storage}:base-" not in "\n" + found.stdout:
            return True
    return False


def run(args, check=True, **kwargs):
    return subprocess.run(args, check=check, text=True, **kwargs)


def download(url, path):
    """Fetch url to path over HTTPS; a Proxmox host has no gh (#1253)."""
    with urllib.request.urlopen(url, timeout=300) as response, path.open("wb") as out:
        shutil.copyfileobj(response, out)


def fetch_release(tag, local=False):
    """Download a release archive, check it against SHA256SUMS and unpack it.

    Returns the directory holding dist/, scripts/ and REVISION. The archive is
    trusted as far as the release's SHA256SUMS, fetched over HTTPS from GitHub."""
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise SystemExit("A release is a tag such as v0.11.0")
    work = Path(tempfile.mkdtemp(prefix="carrel-" + tag + "-"))
    # About 200 MB a release: leave nothing behind, a small /tmp fills after a few deploys.
    atexit.register(shutil.rmtree, work, ignore_errors=True)
    name = f"carrel-{tag}-linux-amd64"
    archive = work / (name + ".tar.gz")
    if local:
        for file in (archive.name, "SHA256SUMS"):
            download(f"https://github.com/{REPO}/releases/download/{tag}/{file}", work / file)
    else:
        run(["gh", "release", "download", tag, "-R", REPO, "-p", archive.name, "-p", "SHA256SUMS", "-D", str(work)])
    sums = dict(reversed(line.split()) for line in (work / "SHA256SUMS").read_text().splitlines() if line.strip())
    if sums.get(archive.name) != hashlib.sha256(archive.read_bytes()).hexdigest():
        raise SystemExit("The release archive does not match SHA256SUMS")
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            parts = Path(member.name).parts
            if member.name.startswith("/") or ".." in parts or parts[:1] != (name,):
                raise SystemExit("Unexpected path in the release archive: " + member.name)
            if not (member.isfile() or member.isdir()):
                raise SystemExit("Unexpected entry in the release archive: " + member.name)
        # Every member was checked above; the data filter checks again where Python has it.
        tar.extractall(work, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))
    return work / name


class Node:
    """The first exit node: over SSH from a workstation, or this host with --local."""

    def __init__(self, host, local=False):
        # Local only when asked for: an empty --host must never mean this host.
        if not local and not host:
            raise SystemExit("--host is empty")
        self.host = None if local else host

    def shell(self, command, **kwargs):
        return run(["ssh", self.host, command] if self.host else ["sh", "-c", command], **kwargs)

    def copy(self, sources, stage):
        if self.host:
            run(["scp", *map(str, sources), self.host + ":" + stage + "/"])
        else:
            run(["cp", *map(str, sources), stage + "/"])


def serving(version):
    """The health report of CT 100's carrel when it is this release and its deploy
    finished, else None."""
    try:
        record = json.loads(Path(INSTALLED).read_text())
        if not isinstance(record, dict) or record.get("version") != version:
            return None
    except (OSError, ValueError):
        return None
    # origin defaults to carrel.<domain> (#1252), as carrel reads it.
    code = ("import json,urllib.parse;c=json.load(open('/etc/carrel/config.json'));"
            "print(urllib.parse.urlsplit(c.get('origin') or 'https://carrel.'+c['domain']).hostname)")
    found = run(["pct", "exec", CT, "--", "python3", "-c", code], check=False, capture_output=True)
    if found.returncode:
        return None
    request = urllib.request.Request(HEALTH, headers={"Host": found.stdout.strip()})
    # Straight to CT 100: a proxy from the environment must not answer for it.
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        health = json.load(direct.open(request, timeout=5))
    except (OSError, ValueError):
        return None
    if not isinstance(health, dict):
        return None
    return health if health.get("version") == version and health.get("release") is True else None


def place_config(config, artifacts):
    """Write CT 100's config.json from config when it has none; never replace one.

    The release's own binary checks the file first, so a key it requires and the
    file lacks stops here, before anything is installed."""
    found = run(["pct", "exec", CT, "--", "test", "-e", CONFIG], check=False).returncode
    if found == 0:
        print(f"CT {CT} already has {CONFIG}; {config} was not written")
        return
    if found != 1:
        # Not "no file": pct itself failed, so nothing is known about the file.
        raise SystemExit(f"Could not look for {CONFIG} in CT {CT} (exit {found}), so nothing was installed")
    binary = str(artifacts / "carrel")
    flags = run([binary, "-h"], check=False, capture_output=True)
    if "check-config" not in (flags.stdout or "") + (flags.stderr or ""):
        raise SystemExit("This release cannot check a configuration (carrel -check-config came in v0.30.0), so "
                         f"nothing was installed: write {CONFIG} in CT {CT} yourself, or install a newer release")
    checked = run([binary, "-check-config", "-config", str(config)], check=False, capture_output=True)
    if checked.returncode:
        raise SystemExit(f"{config} is refused by this release, so nothing was installed: "
                         + ((checked.stderr or "") + (checked.stdout or "")).strip()[-600:])
    # Pushed beside it, then moved without replacing: a config.json that appeared
    # meanwhile stays, and the copy is removed.
    incoming = CONFIG + ".incoming"
    run(["pct", "exec", CT, "--", "install", "-d", "-m", "755", "/etc/carrel"])
    run(["pct", "push", CT, str(config), incoming, "--perms", "0640"])
    run(["pct", "exec", CT, "--", "mv", "-n", incoming, CONFIG])
    if run(["pct", "exec", CT, "--", "test", "-e", incoming], check=False).returncode == 0:
        run(["pct", "exec", CT, "--", "rm", "-f", incoming])
        print(f"CT {CT} got a {CONFIG} meanwhile; {config} was not written")


def fetch_plugins(node, scripts, into):
    """Download the plugins the site file lists, each checked against its sha256.

    The site file is read from the node; the release's own configure-nodes.py
    checks the list, so a release from before plugins (#662) fetches none."""
    spec = importlib.util.spec_from_file_location("configure_nodes", scripts / "configure-nodes.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "plugin_list"):
        return []
    site = json.loads(node.shell("cat /etc/carrel/site.json", capture_output=True).stdout or "{}")
    paths = []
    for p in module.plugin_list(site):
        path = into / module.plugin_artifact(p)
        with urllib.request.urlopen(p["url"], timeout=120) as response:
            path.write_bytes(response.read())
        if hashlib.sha256(path.read_bytes()).hexdigest() != p["sha256"]:
            raise SystemExit(f"plugin {p['name']} {p['version']}: {p['url']} does not match its sha256 in the site file")
        paths.append(path)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--host",
                       help="SSH target of the site's first exit node, which holds CT 100, e.g. root@192.168.19.101")
    where.add_argument("--local", action="store_true",
                       help="Run on the first exit node itself, as install.sh does (needs --release)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--release", help="Deploy this published release, e.g. v0.11.0")
    source.add_argument("--artifacts", type=Path,
                        help="Directory with sandbox-built binaries: a development build of this checkout")
    parser.add_argument("--templates", type=Path,
                        help="Optional candidate templates.json to merge after immutable-template validation")
    parser.add_argument("--config", type=Path,
                        help="With --local: CT 100's config.json, written only when CT 100 has none")
    args = parser.parse_args()
    if args.host is not None and not re.fullmatch(r"[A-Za-z0-9_.@][A-Za-z0-9_.@-]*", args.host):
        parser.error("invalid host")
    if args.local and not args.release:
        parser.error("--local installs a published release: give --release")
    if args.config and not args.local:
        parser.error("--config is for --local; on a workstation, write CT 100's config.json first")
    if args.release and not re.fullmatch(r"v\d+\.\d+\.\d+", args.release):
        # Before serving(): a malformed tag must not print unchanged (#1274).
        parser.error("--release is a tag such as v0.11.0")
    if args.local:
        DEPLOY_LOCK.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        lock = DEPLOY_LOCK.open("w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("another deploy-go.py --local is running on this host") from None
    node = Node(args.host, local=args.local)
    # New templates are a change to install, whatever already serves; a
    # candidate the node already uses is not (#1276 review).
    changed = args.templates and (not args.local or new_templates(args.templates))
    if args.local and not changed and (health := serving(args.release[1:])) and not templates_off_storage():
        # Running again changes nothing on a healthy host (#1253).
        print(json.dumps({"version": health["version"], "unchanged": True}))
        return
    if args.release:
        unpacked = fetch_release(args.release, local=args.local)
        artifacts, scripts = unpacked / "dist", unpacked / "scripts"
        version, revision = args.release[1:], (unpacked / "REVISION").read_text().strip()
    else:
        # The health check expects the version this checkout builds.
        version = re.search(r'const Version = "([^"]+)"', (ROOT / "internal/carrel/version.go").read_text())[1]
        artifacts, scripts = args.artifacts.resolve(), ROOT / "scripts"
        revision = run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True).stdout.strip()
    sources = [artifacts / name for name in BINARIES] + [scripts / name for name in SCRIPTS]
    sources += [scripts / name for name in RETIRED if (scripts / name).is_file()]
    # A development build is this checkout, which has the agent.
    checked = all((scripts / name).is_file() for name in FIREWALL_CHECK)
    if checked:
        sources += [scripts / name for name in FIREWALL_CHECK]
    sources += [artifacts / name for name in OPTIONAL if args.artifacts or (artifacts / name).is_file()]
    for path in [p for p in sources if p.parent == artifacts]:
        if not path.is_file():
            raise SystemExit("Missing binary: " + path.name)
    if args.templates:
        if args.templates.name != "templates.json":
            parser.error("candidate manifest must be named templates.json")
        sources.append(args.templates.resolve())
    if args.config:
        # The binary names its version: a mislabeled archive stops before CT 100 gets a config.
        built = json.loads(run([str(artifacts / "carrel"), "-version"], capture_output=True).stdout)["version"]
        if built != version:
            raise SystemExit(f"The release binary is version {built}, not {version}, so nothing was installed")
        place_config(args.config, artifacts)
    sources += fetch_plugins(node, scripts, artifacts)
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")  # noqa: UP017 (macOS Python 3.9)
    stage = "/var/lib/carrel/go-upgrade-" + stamp
    manifest = artifacts / "hashes.json"
    manifest.write_text(json.dumps(hashes) + "\n")
    node.shell("install -d -m 700 " + stage)
    node.copy([*sources, manifest], stage)
    # Refuse a bad template map before the marker goes: a rejected deploy changed nothing (#1306).
    node.shell(f"python3 {stage}/install-control.py templates --stage {stage}")
    node.shell("rm -f " + INSTALLED)
    node.shell(f"python3 {stage}/install-control.py host --stage {stage} --version {version}")
    report = {"version": version, "revision": revision, "release": bool(args.release), "stamp": stamp, "sha256": hashes, "node_backup": stage,
              "control_backup": "/opt/carrel/rollback/go-" + stamp + ".tar.gz"}
    (artifacts / "deploy-go.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report))
    if checked:
        # The upgrade does not apply firewall changes (#1199): say so instead of leaving it shut.
        drift = node.shell(f"python3 {stage}/firewall-drift.py", check=False)
        if drift.returncode:
            raise SystemExit("The control plane is upgraded, but the firewall on the node is behind this release "
                             "(see above). Run the named command on the node, then deploy again to confirm.")
    if args.release:
        record = json.dumps({"version": version, "stamp": stamp})
        node.shell(f"printf '%s\\n' '{record}' > {INSTALLED}")


if __name__ == "__main__":
    main()
