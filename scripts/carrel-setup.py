"""Give a host installed from the carrel install image its name and its sign-in (#1481).

first-boot.sh installs the node side: the network, CT 100 and CT 101. This
command writes the control plane's config.json and installs the release, so it
ends with a working MCP endpoint. Run it as root on the host:

    carrel-setup --origin https://carrel.example.org \\
        --issuer https://sso.example.org/realms/lab \\
        --admin-group carrel-admin --member-group carrel-member \\
        --certificate fullchain.pem --key privkey.pem

The name and the sign-in are 2 separate sets of values, and each is your own or
the main site's (PLAN 8.4, Federation):

- The name: --origin, with a certificate you place (--certificate and --key) or
  a Cloudflare zone carrel gets one from (--cloudflare-zone and
  --cloudflare-token-file).
- The sign-in: --issuer with --admin-group and --member-group.

Leave a set out and the main site provides it. The main site does not exist
yet (#1479, step 2), so today both sets are required. On a terminal, a missing
value is asked for.

`carrel-setup site-file` prints the site file first-boot.sh derives from the
host. It changes nothing.
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

INSTALL = Path("/etc/carrel/install.json")
SITE = Path("/etc/carrel/site.json")
WORK = Path("/var/lib/carrel/setup")
CONTROL = "100"
ORIGIN_PAIR = "/var/lib/carrel/certificates/live/_origin"
MAIN_SITE = "the main site provides it from step 2 of #1479 on; until then give your own"

NAME = ("origin",)
SIGN_IN = ("issuer", "admin_group", "member_group")
ASK = {
    "origin": "The URL people reach this carrel at, such as https://carrel.example.org",
    "issuer": "The OpenID Connect issuer people sign in with, as an https URL",
    "admin_group": "The issuer's group whose members are admins",
    "member_group": "The issuer's group whose members may sign in",
}


def site_file(node, address, bridge="vmbr0", storage="local-lvm", site="lab"):
    """The site file of one host on a network with no public address."""
    return {
        "site": site,
        "storage": storage,
        "underlay_interface": bridge,
        "nodes": [{"name": node, "address": address}],
        "exit_nodes": [node],
        "ssh_jump": True,
    }


def host_facts(bridge="vmbr0"):
    """This host's short name and its address on the bridge."""
    node = subprocess.run(["hostname", "-s"], check=True, capture_output=True, text=True).stdout.strip()
    shown = subprocess.run(
        ["ip", "-json", "-4", "addr", "show", "dev", bridge, "scope", "global"], check=True, capture_output=True, text=True
    ).stdout
    addresses = [a["local"] for link in json.loads(shown) for a in link.get("addr_info", [])]
    if len(addresses) != 1:
        raise SystemExit(f"{bridge} must hold exactly one IPv4 address, not {len(addresses)}")
    return node, addresses[0]


def default_domain(origin):
    """The zone carrel names hosts under: the origin's host without its first label."""
    host = urlsplit(origin).hostname or ""
    return host.split(".", 1)[1] if host.count(".") >= 2 else ""


def missing(values):
    """The values of each set that are not given, as (name set, sign-in set)."""
    return [k for k in NAME if not values.get(k)], [k for k in SIGN_IN if not values.get(k)]


def control_config(site, values):
    """CT 100's config.json for one host with its own name and its own issuer."""
    origin = values["origin"].rstrip("/")
    parts = urlsplit(origin)
    if parts.scheme != "https" or not parts.hostname or parts.path or parts.query or parts.fragment or parts.port:
        raise SystemExit("--origin must be an https URL with a host name and nothing after it")
    domain = values.get("domain") or default_domain(origin)
    if not domain or not parts.hostname.endswith("." + domain):
        raise SystemExit("--origin's host must be a name under --domain, such as carrel.example.org under example.org")
    config = {
        "origin": origin,
        "domain": domain,
        "issuer": values["issuer"].rstrip("/"),
        "oidc": {"admin_groups": [values["admin_group"]], "member_groups": [values["member_group"]]},
        "database": "/var/lib/carrel/carrel.db",
        "site": site["site"],
        "ssh_jump": True,
        "nodes": [{"name": n["name"], "target": n["name"]} for n in site["nodes"]],
    }
    for key in ("client_id", "audience"):
        if values.get(key):
            config["oidc"][key] = values[key]
    zone, token = values.get("cloudflare_zone"), values.get("cloudflare_token")
    if bool(zone) != bool(token):
        raise SystemExit("--cloudflare-zone and --cloudflare-token-file go together")
    if zone:
        config["cloudflare_zone"], config["cloudflare_token"] = zone, token
    return config


def ask(values):
    """On a terminal, ask for each missing value. A set left empty stays empty."""
    for key, question in ASK.items():
        if not values.get(key):
            values[key] = input(f"{question}\n{key.replace('_', ' ')}: ").strip()
    return values


def run(*argv):
    subprocess.run([str(a) for a in argv], check=True)


def place_certificate(certificate, key):
    """The origin's pair, placed where the gateway reads it (handbook, Minimal install, step 3)."""
    run("pct", "exec", CONTROL, "--", "install", "-d", "-o", "carrel", "-g", "carrel", "-m", "700", ORIGIN_PAIR)
    for source, name, mode in ((certificate, "fullchain.pem", "644"), (key, "privkey.pem", "600")):
        run("pct", "push", CONTROL, source, f"{ORIGIN_PAIR}/{name}", "--user", "carrel", "--group", "carrel", "--perms", mode)


def wait_healthy(origin, address, seconds=300):
    """carrel's own answer at its name, reached on this host's address."""
    host = urlsplit(origin).hostname
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        got = subprocess.run(
            ["curl", "-fsS", "--max-time", "5", "--resolve", f"{host}:443:{address}", f"{origin}/healthz"],
            capture_output=True,
            text=True,
            check=False,
        )
        if got.returncode == 0:
            return got.stdout.strip()
        time.sleep(5)
    return ""


def setup(args):
    values = {k: v for k, v in vars(args).items() if v}
    if sys.stdin.isatty() and any(missing(values)):
        values = ask(values)
    name, sign_in = missing(values)
    if name or sign_in:
        lacking = ", ".join("--" + k.replace("_", "-") for k in name + sign_in)
        raise SystemExit(f"carrel-setup: {lacking} missing: {MAIN_SITE}")
    if bool(args.certificate) != bool(args.key):
        raise SystemExit("carrel-setup: --certificate and --key go together")
    if args.cloudflare_token_file:
        values["cloudflare_token"] = args.cloudflare_token_file.read_text().strip()
    if not INSTALL.exists() or not SITE.exists():
        raise SystemExit("carrel-setup: this host was not installed by first-boot.sh: see /var/log/carrel-first-boot.log")
    install = json.loads(INSTALL.read_text())
    site = json.loads(SITE.read_text())
    config = control_config(site, values)
    WORK.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = WORK / "config.json"
    path.touch(mode=0o600)
    path.write_text(json.dumps(config, indent=2) + "\n")
    scripts = Path(install["scripts"])
    run(scripts / "install.sh", "--site", SITE, "--release", install["release"], "--config", path)
    if args.certificate:
        place_certificate(args.certificate, args.key)
    address = site["nodes"][0]["address"]
    host = urlsplit(config["origin"]).hostname
    health = wait_healthy(config["origin"], address)
    if not health:
        raise SystemExit(
            f"carrel-setup: {config['origin']}/healthz did not answer on {address} within 5 minutes: "
            "see journalctl -u carrel in CT 100 (pct exec 100 -- journalctl -u carrel -n 50)"
        )
    print(health)
    print(f"Point {host} at {address} in your DNS, then connect an agent:")
    print(f"  claude mcp add --transport http carrel {config['origin']}/mcp")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", choices=["site-file"], help="Print the derived site file and stop")
    parser.add_argument("--origin", help=ASK["origin"])
    parser.add_argument("--domain", help="The DNS zone carrel names hosts under (default: the origin's host without its first label)")
    parser.add_argument("--certificate", type=Path, help="The origin's certificate chain, as a PEM file")
    parser.add_argument("--key", type=Path, help="The private key of --certificate, as a PEM file")
    parser.add_argument("--cloudflare-zone", help="The Cloudflare zone that holds --domain")
    parser.add_argument("--cloudflare-token-file", type=Path, help="A file with a token that edits that zone's DNS")
    parser.add_argument("--issuer", help=ASK["issuer"])
    parser.add_argument("--admin-group", help=ASK["admin_group"])
    parser.add_argument("--member-group", help=ASK["member_group"])
    parser.add_argument("--client-id", help="The issuer's client for carrel (default carrel-mcp)")
    parser.add_argument("--audience", help="The audience of the issuer's tokens (default: the client)")
    args = parser.parse_args(argv)
    if args.command == "site-file":
        print(json.dumps(site_file(*host_facts()), indent=2))
        return
    if os.geteuid() != 0:
        raise SystemExit("carrel-setup: run as root")
    setup(args)


if __name__ == "__main__":
    main()
