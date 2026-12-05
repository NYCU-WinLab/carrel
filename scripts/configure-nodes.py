#!/usr/bin/env python3
"""Give the control plane in CT 100 its node adapter on every site node (PLAN 15.15 gap 5).

Run as root on the first exit node, which holds CT 100, after install-network.py
and bootstrap-platform.py and after the node programs are installed there. It:

1. copies the node programs from this node to the other site nodes;
2. authorizes CT 100's node key as the node-agent forced command. In a PVE
   cluster /root/.ssh/authorized_keys is one shared file, so one line serves
   every node: CT 100 reaches this node from 10.200.0.3 and the others through
   this node's masquerade, from its management address;
3. installs the gateway's forced command in CT 101 for the same key, from
   10.200.0.3 only;
4. writes CT 100's SSH targets, pinned host keys and config.json "nodes";
5. asks every node's adapter for its inventory, and the gateway for its
   status, through CT 100;
6. prepares carrel-agent for the nodes the site file lists in "agent_nodes"
   (PLAN 8.6): a CA and the listener's certificate, a token per node, and the
   node's transport set to agent. Every other node keeps the SSH transport.
   With "agent_identity" (#601) each agent also gets the lab root and a place
   for its step-ca certificate, and the nodes in its "certificate_nodes" sign
   in with that certificate only.
7. with "pairing_listener" (#1147), gives CT 100 the public pairing listener:
   its certificate from the agent CA, and the private site CA.

`--agent-service` starts or stops the agent itself. install-control.py runs it
only once the new control plane is healthy, so a failed upgrade never touches
a running agent, and an agent that stops can still hand in its last answers.

It never prints a key or a secret, and keeps every config.json key it does not own.
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import time
from pathlib import Path

SITE = Path("/etc/carrel/site.json")
PROGRAMS = ["node-agent.py", "guest-report.py", "guest-access.py"]
# The control plane reaches the gateway, the jump host and the off-site backup
# with its service key, never with the node key, so the node key can go once
# every node uses the agent (#606, #604).
SERVICE_KEY = "/etc/carrel/service_key"
GATEWAY = {"name": "carrel-gateway", "target": "carrel-gateway", "host": "10.200.0.2", "identity": SERVICE_KEY}
GATEWAY_SYNC = "/usr/local/lib/carrel/gateway-sync.py"
JUMP = {"name": "carrel-jump", "target": "carrel-jump", "host": "10.200.0.4", "identity": SERVICE_KEY}
# The backup target is outside the cluster; its address stays in the hand-written
# part of ssh_config, and only its key is managed here.
BACKUP = {"target": "carrel-backup", "identity": SERVICE_KEY}


def backup_target(site):
    """The SSH target of the nightly backup (scripts/backup-target.py), from the
    site file's backup_target: an IPv4 address, port (22 unless given) and the
    host's ed25519 key. The key is pinned under the alias carrel-backup alone
    (HostKeyAlias), so no other entry for that address is trusted for it.
    Without backup_target, ssh_config names the alias only and a hand-written
    entry must say where it goes."""
    entry = site.get("backup_target")
    if not entry:
        return dict(BACKUP), None
    try:
        address = str(ipaddress.IPv4Address(entry["address"]))
    except (KeyError, ValueError) as e:
        raise SystemExit("backup_target: address is an IPv4 address") from e
    port = entry.get("port", 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise SystemExit(f"backup_target: bad port {port!r}")
    key = str(entry.get("host_key", "")).split()
    try:
        blob = base64.b64decode(key[1], validate=True) if len(key) >= 2 else b""
    except ValueError:
        blob = b""
    if len(key) < 2 or key[0] != "ssh-ed25519" or blob[:15] != b"\x00\x00\x00\x0bssh-ed25519" or len(blob) != 51:
        raise SystemExit("backup_target: host_key is the host's ssh-ed25519 public key")
    return {**BACKUP, "host": address, "port": port, "pin": True}, (BACKUP["target"], " ".join(key[:2]))


def drop_host(text, alias):
    """text without alias's hand-written entries, which ssh would read before
    or after the managed block. A Host line naming other patterns too keeps
    them; Match starts a new section, as in ssh_config(5)."""
    lines, skip = [], False
    for line in text.splitlines():
        header = re.match(r"\s*(host|match)(?:\s*=\s*|\s+)(.*)$", line, re.IGNORECASE)
        if header and header.group(1).lower() == "match":
            skip = False
        elif header:
            patterns = header.group(2).split()
            rest = [x for x in patterns if x != alias]
            skip = not rest
            if rest != patterns and rest:
                line = "Host " + " ".join(rest)
        if not skip:
            lines.append(line)
    return lines


JUMP_SYNC = "/usr/local/lib/carrel/jump-sync.py"
JUMP_CERT = "/usr/local/lib/carrel/jump-cert.py"
JUMP_ACCESS = "/usr/local/lib/carrel/jump-access.py"
# Where the jump host's sshd asks the control plane (CT 100) at each login (#1369), and the
# shared token for it: one file in CT 100 that config.json names, one copy in CT 102.
JUMP_ACCESS_URL = "http://10.200.0.3:8080/internal/jump-access"
JUMP_ACCESS_TOKEN = "/etc/carrel/jump-access-token"
JUMP_ACCESS_DIR = "/etc/carrel-jump"
# Login-time check on the jump host, for the users `jump` and `ca`: jump-access.py asks the
# control plane which authorized_keys lines fit the offered key or certificate. The pushed
# files (/etc/carrel-jump/jump, certs.json via jump-cert.py) stay and sshd still reads the
# keys file, so a control plane that is down or rolled back loses nothing and the old path
# is one config revert away. The script and its folder belong to root, as sshd requires of
# an AuthorizedKeysCommand. The Match block keeps the command off other users (root), and
# a Match ends with its drop-in file, so nothing read after it is scoped to them.
JUMP_CERT_SSHD = f"""# Managed by carrel configure-nodes.py: login-time access check.
Match User jump,ca
    AuthorizedKeysCommand {JUMP_ACCESS} %u %t %k
    AuthorizedKeysCommandUser nobody
"""
AUTHORIZED = Path("/root/.ssh/authorized_keys")
# CT 100's key for node-agent.py over SSH. It exists only while a node uses
# SSH: once every node uses the agent, the deploy removes it (#604). The
# IdentityFile line under "Host *" stays: ssh skips a missing file, and a
# release from before #604 keeps that part of ssh_config as it finds it.
NODE_KEY = "/etc/carrel/node_key"
NODE_IDENTITY = f"  IdentityFile {NODE_KEY}"
COMMAND = 'restrict,command="/usr/local/lib/carrel/node-agent.py"'
BEGIN, END = "# carrel nodes begin", "# carrel nodes end"

# carrel-agent (PLAN 8.6). The CA stays on the first exit node, root only; CT 100
# gets the listener's certificate and key, the node the CA to pin and its token.
AGENT_CA = Path("/etc/carrel/agent-ca")
AGENT_TOKEN = Path("/etc/carrel/agent-token")
# An operator asks for a new token by creating this file. The old token stays
# until the new one is written, so a failed deploy puts the old one back.
AGENT_ROTATE = Path("/etc/carrel/agent-token.rotate")
AGENT_JSON = Path("/etc/carrel/agent.json")
AGENT_UNIT = Path("/etc/systemd/system/carrel-agent.service")
AGENT_LISTEN = "10.200.0.3:8443"
# The first exit node reaches 10.200.0.3 from its infra address. Every other
# node reaches it through a host route via the first exit node (no NAT), so the
# control plane sees that node's own underlay address; bootstrap-platform.py
# opens port 8443 for those addresses only.
AGENT_SOURCE = "10.200.0.1"
# Tokens of the other nodes, one file each (the first node's stays in AGENT_TOKEN).
AGENT_TOKENS = Path("/etc/carrel/agent-tokens")
AGENT_TLS = "/etc/carrel/agent"
# Certificate sign-in (#601). The site file's "agent_identity" names the lab
# step-ca, its root and the carrel-agents provisioner's key id. Every agent
# node then gets the root and a place for its key and certificate, and presents
# the certificate once an operator enrols it; the nodes in
# "certificate_nodes" sign in with it only, and their token is refused.
AGENT_LAB_ROOT = Path("/etc/carrel/lab-root.pem")
AGENT_IDENTITY = Path("/etc/carrel/agent-identity")
LISTENER_LAB_ROOT = f"{AGENT_TLS}/lab-root.pem"
# A CA for 10 years, the listener's certificate for 825 days, renewed by any
# run with less than 90 days left. The agent pins the CA, so a renewal needs
# nothing on the node.
AGENT_CERTIFICATES = f"""set -e
umask 077
d={AGENT_CA}
mkdir -p $d
if ! [ -s $d/ca.key ] || ! [ -s $d/ca.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=carrel agent CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout $d/ca.key.next -out $d/ca.pem.next
  mv $d/ca.key.next $d/ca.key
  mv $d/ca.pem.next $d/ca.pem
  rm -f $d/server.pem
fi
if ! [ -s $d/server.pem ] || ! openssl x509 -in $d/server.pem -noout -checkend 7776000 >/dev/null \
    || ! openssl verify -CAfile $d/ca.pem $d/server.pem >/dev/null; then
  printf 'subjectAltName=IP:{AGENT_LISTEN.split(":")[0]}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' > $d/server.ext
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN={AGENT_LISTEN.split(":")[0]}" \
    -keyout $d/server.key.next -out $d/server.csr
  openssl x509 -req -in $d/server.csr -CA $d/ca.pem -CAkey $d/ca.key -set_serial "0x$(openssl rand -hex 16)" \
    -days 825 -extfile $d/server.ext -out $d/server.pem.next
  mv $d/server.key.next $d/server.key
  mv $d/server.pem.next $d/server.pem
  rm -f $d/server.csr $d/server.ext
fi
"""
# The public pairing listener (PLAN 8.4, #1147), with "pairing_listener": true
# in the site file. It serves a certificate from the agent CA that names the
# site's public address, and a member's private site pins that CA. node-agent.py
# DNATs the same public port to it.
PAIRING_PORT = 8444
PAIRING_LISTEN = f"10.200.0.3:{PAIRING_PORT}"
# The CA that signs the private sites' client certificates (#1153). The control
# plane signs with it, so it is made in CT 100 and never leaves it, and a run
# keeps the one there. It is neither the agent CA nor the lab root.
PRIVATE_SITE_CA = "/etc/carrel/private-site-ca"
PAIRING_KEYS = ("pairing_listen", "pairing_url", "pairing_cert_file", "pairing_key_file", "pairing_ca_file",
                "private_site_ca_cert_file", "private_site_ca_key_file")
PRIVATE_SITE_CA_CERTIFICATE = f"""set -e
umask 077
d={PRIVATE_SITE_CA}
mkdir -p $d
if ! [ -s $d/ca.key ] || ! [ -s $d/ca.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=carrel private site CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout $d/ca.key.next -out $d/ca.pem.next
  mv $d/ca.key.next $d/ca.key
  mv $d/ca.pem.next $d/ca.pem
fi
chmod 644 $d/ca.pem
"""


# The CA that signs database server and client certificates (#644). Made in
# CT 100 once and kept, like the private site CA, and apart from every other.
DATABASE_CA = "/etc/carrel/database-ca"
DATABASE_CA_CERTIFICATE = f"""set -e
umask 077
d={DATABASE_CA}
mkdir -p $d
if ! [ -s $d/ca.key ] || ! [ -s $d/ca.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
    -subj "/CN=carrel database CA" -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout $d/ca.key.next -out $d/ca.pem.next
  mv $d/ca.key.next $d/ca.key
  mv $d/ca.pem.next $d/ca.pem
fi
chmod 644 $d/ca.pem
"""


def database_ca():
    """CT 100's database CA and its config.json keys."""
    ct("sh", "-c", DATABASE_CA_CERTIFICATE)
    ct("chown", "-R", "carrel:carrel", DATABASE_CA)
    return {"database_ca_cert_file": f"{DATABASE_CA}/ca.pem", "database_ca_key_file": f"{DATABASE_CA}/ca.key"}


def pairing_certificate(address):
    """The pairing listener's certificate from the agent CA, for the public address.

    Like the agent listener's: 825 days, made again by a run with less than 90
    days left, under another CA, or for another address."""
    address = str(ipaddress.IPv4Address(address))
    return f"""set -e
umask 077
d={AGENT_CA}
if ! [ -s $d/pairing.pem ] || ! openssl x509 -in $d/pairing.pem -noout -checkend 7776000 >/dev/null \
    || ! openssl verify -CAfile $d/ca.pem $d/pairing.pem >/dev/null \
    || ! openssl x509 -in $d/pairing.pem -noout -checkip {address} | grep -q 'does match'; then
  printf 'subjectAltName=IP:{address}\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' > $d/pairing.ext
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN={address}" \
    -keyout $d/pairing.key.next -out $d/pairing.csr
  openssl x509 -req -in $d/pairing.csr -CA $d/ca.pem -CAkey $d/ca.key -set_serial "0x$(openssl rand -hex 16)" \
    -days 825 -extfile $d/pairing.ext -out $d/pairing.pem.next
  mv $d/pairing.key.next $d/pairing.key
  mv $d/pairing.pem.next $d/pairing.pem
  rm -f $d/pairing.csr $d/pairing.ext
fi
"""


def pairing_listener(site):
    """CT 100's pairing listener and private site CA, and their config.json keys (None removes one).

    Call it after agent_listener(), which makes the agent CA."""
    if not site.get("pairing_listener"):
        return {k: None for k in PAIRING_KEYS}
    address = str(ipaddress.IPv4Interface(site["public"]["address"]).ip)
    run("sh", "-c", pairing_certificate(address))
    for name, target, mode in (("pairing.pem", "pairing.pem", "644"), ("pairing.key", "pairing.key", "600"),
                               ("ca.pem", "pairing-ca.pem", "644")):
        run("pct", "push", "100", AGENT_CA / name, f"{AGENT_TLS}/{target}.next", "--perms", mode)
    ct("sh", "-c", f"cd {AGENT_TLS} && chown carrel:carrel pairing.key.next && mv pairing-ca.pem.next pairing-ca.pem"
       " && mv pairing.pem.next pairing.pem && mv pairing.key.next pairing.key")
    ct("sh", "-c", PRIVATE_SITE_CA_CERTIFICATE)
    ct("chown", "-R", "carrel:carrel", PRIVATE_SITE_CA)
    return {"pairing_listen": PAIRING_LISTEN, "pairing_url": f"https://{address}:{PAIRING_PORT}",
            "pairing_cert_file": f"{AGENT_TLS}/pairing.pem", "pairing_key_file": f"{AGENT_TLS}/pairing.key",
            "pairing_ca_file": f"{AGENT_TLS}/pairing-ca.pem",
            "private_site_ca_cert_file": f"{PRIVATE_SITE_CA}/ca.pem",
            "private_site_ca_key_file": f"{PRIVATE_SITE_CA}/ca.key"}


# SIGTERM reaches the agent alone: it takes no new job, answers the ones that
# run, then exits. Root ops run up to 4 hours (migrate, freeze), so systemd
# waits that long before it kills what is left.
AGENT_SERVICE = f"""[Unit]
Description=Carrel node agent (PLAN 8.6)
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=/usr/local/lib/carrel/carrel-agent -config {AGENT_JSON}
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=4h30min
[Install]
WantedBy=multi-user.target
"""


def run(*args, input=None):
    p = subprocess.run([str(a) for a in args], text=True, capture_output=True, input=input, check=False)
    if p.returncode:
        # Name the step and keep the tail of its error; inputs are never echoed.
        raise SystemExit(f"{args[0]} {args[1] if len(args) > 1 else ''} failed: {p.stderr.strip()[-400:]}")
    return p.stdout


def peer(n):
    # PVE keeps each node's host key in /etc/pve/nodes/<name>/ssh_known_hosts,
    # keyed by name; the shared known_hosts does not list every address.
    return ["-o", "BatchMode=yes", "-o", "HostKeyAlias=" + n["name"],
            "-o", f"UserKnownHostsFile=/etc/pve/nodes/{n['name']}/ssh_known_hosts"]


def ct(*args, input=None):
    return run("pct", "exec", "100", "--", *args, input=input)


def targets(site, node):
    """The first exit node keeps the alias carrel-node; the others use their names."""
    out = []
    for n in site["nodes"]:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", n["name"]):
            raise SystemExit("invalid node name in the site file")
        address = str(ipaddress.IPv4Address(n["address"]))
        if n["name"] == node:
            out.insert(0, {"name": n["name"], "target": "carrel-node", "host": "10.200.0.1", "address": address})
        else:
            out.append({"name": n["name"], "target": n["name"], "host": address, "address": address})
    return out


def authorized_line(key, exit_address):
    return f'from="10.200.0.3,{exit_address}",{COMMAND} {key}'


def merge_authorized(text, line, key):
    # Exactly one node-agent line: older ones go whatever their key or options.
    # With no line (every node on the agent, #604) none is left.
    kept = [x for x in text.splitlines() if "/usr/local/lib/carrel/node-agent.py" not in x]
    return "\n".join([*kept, *([line] if line else [])]) + "\n"


def replace_file(path, text, mode):
    # Write beside the target and rename: an interrupted run never leaves the
    # cluster-wide authorized_keys empty.
    target = path.resolve()
    pending = target.with_name(target.name + ".carrel-next")
    with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as stream:
        stream.write(text)
    os.replace(pending, target)


def agent_nodes(site, nodes):
    """The names in the site file's agent_nodes, checked against the site."""
    names = site.get("agent_nodes", [])
    for name in names:
        if name not in {n["name"] for n in nodes}:
            raise SystemExit(f"agent_nodes names {name}, which is not a site node")
    return set(names)


def agent_identity(site, nodes, agents):
    """The site file's agent_identity, checked, or None.

    certificate_nodes must be agent nodes: a node on SSH has no agent to sign in."""
    identity = site.get("agent_identity")
    if not identity:
        return None
    if not isinstance(identity, dict) or set(identity) - {"ca_url", "lab_root", "provisioner", "certificate_nodes", "domain"}:
        raise SystemExit("agent_identity takes ca_url, lab_root, provisioner, certificate_nodes and domain")
    # Required (#1268): a default would name another organization's agents.
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", str(identity.get("domain", ""))):
        raise SystemExit("agent_identity.domain is required: a lower-case DNS name, such as agent.carrel.example.org")
    if not re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]+)?", identity.get("ca_url", "")):
        raise SystemExit("agent_identity.ca_url must be an https URL with no path, such as https://ca.winlab.tw")
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", identity.get("provisioner", "")):
        raise SystemExit("agent_identity.provisioner must be the provisioner's key id")
    root = identity.get("lab_root", "")
    if not root.startswith("-----BEGIN CERTIFICATE-----") or root.count("-----BEGIN") != 1:
        raise SystemExit("agent_identity.lab_root must be the lab root certificate, in PEM")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", site.get("site", "")):
        raise SystemExit('agent_identity needs "site", a lower-case DNS label')
    if not isinstance(identity.get("certificate_nodes", []), list):
        raise SystemExit("agent_identity.certificate_nodes must be a list of node names")
    for name in identity.get("certificate_nodes", []):
        if name not in agents:
            raise SystemExit(f"agent_identity.certificate_nodes names {name}, which is not in agent_nodes")
    return identity


def agent_certificate_name(site, name):
    """The one name a node's agent certificate carries."""
    return f"{name}.{site['site']}.{site['agent_identity']['domain']}"


def agent_config(site, identity, name):
    """A node's agent.json: the listener, its token, and with agent_identity its certificate."""
    out = {"control": "https://" + AGENT_LISTEN, "ca_file": str(AGENT_CA / "ca.pem"),
           "token_file": str(AGENT_TOKEN), "node": name}
    if identity:
        out.update({"cert_file": str(AGENT_IDENTITY / "agent.crt"), "key_file": str(AGENT_IDENTITY / "agent.key"),
                    "certificate_name": agent_certificate_name(site, name), "ca_url": identity["ca_url"],
                    "lab_root_file": str(AGENT_LAB_ROOT)})
    return json.dumps(out, indent=2) + "\n"


def token_files(n, first):
    """The token file and the rotate file of a node: the first node's keep their old paths."""
    if first:
        return AGENT_TOKEN, AGENT_ROTATE
    AGENT_TOKENS.mkdir(mode=0o700, exist_ok=True)
    return AGENT_TOKENS / n["name"], AGENT_TOKENS / (n["name"] + ".rotate")


def agent_token(token=None, rotate=None):
    """A node's agent token: made once, kept across runs. Returns its digest."""
    token, rotate = token or AGENT_TOKEN, rotate or AGENT_ROTATE
    if rotate.exists() or not token.exists() or not token.read_text().strip():
        replace_file(token, secrets.token_urlsafe(32), 0o600)
        rotate.unlink(missing_ok=True)
    return hashlib.sha256(token.read_text().strip().encode()).hexdigest()


def agent_digests(nodes, agents):
    """Every agent node's token digest, by name."""
    return {n["name"]: agent_token(*token_files(n, n is nodes[0])) for n in nodes if n["name"] in agents}


def agent_listener():
    """Make the CA and the listener's certificate here, then give CT 100 the certificate."""
    run("sh", "-c", AGENT_CERTIFICATES)
    ct("install", "-d", "-m", "755", AGENT_TLS)
    for name, mode in (("server.pem", "644"), ("server.key", "600")):
        run("pct", "push", "100", AGENT_CA / name, f"{AGENT_TLS}/{name}.next", "--perms", mode)
    # The service reads its key as carrel; the rename keeps a running one's files whole.
    ct("sh", "-c", f"cd {AGENT_TLS} && chown carrel:carrel server.key.next && mv server.pem.next server.pem"
       " && mv server.key.next server.key")
    return {"agent_listen": AGENT_LISTEN, "agent_cert_file": f"{AGENT_TLS}/server.pem",
            "agent_key_file": f"{AGENT_TLS}/server.key"}


def agent_service():
    """Start the agent on this node when the site file lists it, else stop it.

    --no-block: an agent finishing a long job keeps its old process until the
    job is answered, and the deploy does not wait for it."""
    site = json.loads(SITE.read_text())
    me = targets(site, socket.gethostname().split(".")[0])[0]
    agents = agent_nodes(site, targets(site, me["name"]))
    if me["name"] in agents:
        identity = agent_identity(site, targets(site, me["name"]), agents)
        if identity:
            replace_file(AGENT_LAB_ROOT, identity["lab_root"].strip() + "\n", 0o644)
            AGENT_IDENTITY.mkdir(mode=0o700, exist_ok=True)
        replace_file(AGENT_JSON, agent_config(site, identity, me["name"]), 0o644)
        replace_file(AGENT_UNIT, AGENT_SERVICE, 0o644)
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "carrel-agent.service")
        # A new binary or token takes effect.
        run("systemctl", "restart", "--no-block", "carrel-agent.service")
        return "started"
    if AGENT_UNIT.exists():
        run("systemctl", "disable", "--now", "--no-block", "carrel-agent.service")
        return "stopped"
    return "absent"


def peer_unit(me, n):
    """The agent unit of another node, with the route to the listener through the first node."""
    route = f"ExecStartPre=/usr/sbin/ip route replace 10.200.0.3/32 via {me['address']} src {n['address']}\n"
    return AGENT_SERVICE.replace("ExecStart=", route + "ExecStart=", 1)


def peer_write(n, path, text, mode):
    run("ssh", *peer(n), "root@" + n["address"],
        f"umask 077 && mkdir -p {Path(path).parent} && cat > {path}.carrel-next && chmod {mode} {path}.carrel-next"
        f" && mv {path}.carrel-next {path}", input=text)


def agent_peers():
    """Start the agent on each other node the site file lists, stop it on the rest.

    Returns each node's state: pushed, removed or absent (never "started", which
    install-control.py reads as this node's agent)."""
    site = json.loads(SITE.read_text())
    nodes = targets(site, socket.gethostname().split(".")[0])
    agents = agent_nodes(site, nodes)
    identity = agent_identity(site, nodes, agents)
    out = {}
    for n in nodes[1:]:
        ssh = ("ssh", *peer(n), "root@" + n["address"])
        if n["name"] in agents:
            token, _ = token_files(n, False)
            peer_write(n, AGENT_TOKEN, token.read_text(), "600")
            peer_write(n, AGENT_CA / "ca.pem", (AGENT_CA / "ca.pem").read_text(), "644")
            if identity:
                peer_write(n, AGENT_LAB_ROOT, identity["lab_root"].strip() + "\n", "644")
                run(*ssh, f"install -d -m 700 {AGENT_IDENTITY}")
            peer_write(n, AGENT_JSON, agent_config(site, identity, n["name"]), "644")
            peer_write(n, AGENT_UNIT, peer_unit(nodes[0], n), "644")
            run(*ssh, "systemctl daemon-reload && systemctl enable carrel-agent.service"
                " && systemctl restart --no-block carrel-agent.service")
            out[n["name"]] = "pushed"
        elif run(*ssh, f"test -e {AGENT_UNIT} && echo yes || true").strip():
            run(*ssh, "systemctl disable --now --no-block carrel-agent.service")
            out[n["name"]] = "removed"
        else:
            out[n["name"]] = "absent"
    return out


# Plugins (#564, #662). The site file's "plugins" lists each plugin a site runs:
# name, version, the release artifact's url and its SHA-256. deploy-go.py
# downloads each artifact, checks it and puts it in the stage directory beside
# this script; --agent-service installs it on every agent node and removes
# every plugin the list no longer names. carrel writes the units, not the
# artifact, so no release can loosen its own sandbox: systemd owns the socket,
# mode 0600 and root's like the agent (which trusts no other), and hands it to
# the plugin, which runs as a dynamic user with only its state directory to
# write. A plugin serves gRPC on that inherited socket (fd 3, LISTEN_FDS).
PLUGIN_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
PLUGIN_VERSION = re.compile(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]{1,32})?")
PLUGIN_DIR = "/run/carrel/plugins"
PLUGIN_LIB = "/usr/local/lib/carrel/plugins"
PLUGIN_ARTIFACTS = "/var/lib/carrel/plugin-artifacts"
PLUGIN_ENV = "/etc/carrel/plugins"
PLUGIN_UNITS = "/etc/systemd/system"
PLUGIN_CHECK = "/usr/local/lib/carrel/carrel-agent"
# Defaults for every plugin service (#674); a site file raises them per plugin.
PLUGIN_LIMITS = {"tasks_max": "256", "memory_max": "512M", "cpu_quota": "100%"}
PLUGIN_LIMIT_FORMS = {
    "tasks_max": re.compile(r"[1-9][0-9]{0,5}"),
    "memory_max": re.compile(r"[1-9][0-9]{0,5}[KMG]"),
    "cpu_quota": re.compile(r"[1-9][0-9]{0,3}%"),
}
PLUGIN_STAGE = Path(__file__).resolve().parent


def plugin_list(site):
    """The site's plugins, checked: every value becomes a path, a unit name or
    a shell word, so a bad one stops the deploy before anything changes."""
    plugins = site.get("plugins") or []
    if not isinstance(plugins, list):
        raise SystemExit("plugins must be a list")
    seen = set()
    for p in plugins:
        if not isinstance(p, dict) or set(p) - {"name", "version", "url", "sha256", "network", "env_file", *PLUGIN_LIMITS}:
            raise SystemExit("a plugin has name, version, url, sha256 and optionally network, env_file, "
                             "tasks_max, memory_max and cpu_quota")
        if not PLUGIN_NAME.fullmatch(str(p.get("name"))) or p["name"] in seen:
            raise SystemExit(f"plugin name {p.get('name')!r} must be unique, of a-z, 0-9 and -")
        seen.add(p["name"])
        if not PLUGIN_VERSION.fullmatch(str(p.get("version"))):
            raise SystemExit(f"plugin {p['name']}: version must be SemVer, such as 1.2.0")
        if not re.fullmatch(r"[0-9a-f]{64}", str(p.get("sha256"))):
            raise SystemExit(f"plugin {p['name']}: sha256 must be 64 lowercase hex digits")
        if not re.fullmatch(r"https://[^\s'\"\\]+", str(p.get("url"))):
            raise SystemExit(f"plugin {p['name']}: url must be https")
        for flag in ("network", "env_file"):
            if not isinstance(p.get(flag, False), bool):
                raise SystemExit(f"plugin {p['name']}: {flag} is true or false")
        for key, form in PLUGIN_LIMIT_FORMS.items():
            if key in p and not form.fullmatch(str(p[key])):
                raise SystemExit(f"plugin {p['name']}: {key} must look like {PLUGIN_LIMITS[key]}")
    return plugins


def plugin_artifact(p):
    return f"plugin-{p['name']}-{p['version']}.tar.gz"


def plugin_check_stage(plugins, stage=None):
    """Every listed artifact is in the stage with its checksum, before any node changes."""
    stage = stage or PLUGIN_STAGE
    for p in plugins:
        path = Path(stage, plugin_artifact(p))
        if not path.exists():
            raise SystemExit(f"plugin {p['name']} {p['version']}: {path.name} is not in the stage; deploy with deploy-go.py")
        if hashlib.sha256(path.read_bytes()).hexdigest() != p["sha256"]:
            raise SystemExit(f"plugin {p['name']} {p['version']}: {path.name} does not match its sha256 in the site file")


def plugin_units(p):
    """The socket and service units of one plugin."""
    name = p["name"]
    families = "AF_UNIX AF_INET AF_INET6" if p.get("network") else "AF_UNIX"
    env = f"EnvironmentFile={PLUGIN_ENV}/{name}.env\n" if p.get("env_file") else ""
    lim = {k: str(p.get(k, v)) for k, v in PLUGIN_LIMITS.items()}
    ip = "" if p.get("network") else "IPAddressDeny=any\n"
    socket_unit = f"""# Managed by carrel configure-nodes.py: plugin {name}.
[Unit]
Description=Carrel plugin {name} socket
[Socket]
ListenStream={PLUGIN_DIR}/{name}.sock
SocketUser=root
SocketGroup=root
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""
    # No start limit: a plugin that keeps failing is retried every 5 s and
    # never takes its socket down with it.
    service_unit = f"""# Managed by carrel configure-nodes.py: plugin {name} {p['version']}.
[Unit]
Description=Carrel plugin {name} {p['version']}
Requires=carrel-plugin-{name}.socket
After=carrel-plugin-{name}.socket
StartLimitIntervalSec=0
[Service]
ExecStart={PLUGIN_LIB}/{name}/current/plugin
{env}Restart=always
RestartSec=5
DynamicUser=yes
StateDirectory=carrel-plugin-{name}
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
TasksMax={lim["tasks_max"]}
MemoryMax={lim["memory_max"]}
CPUQuota={lim["cpu_quota"]}
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
RestrictAddressFamilies={families}
{ip}"""
    return socket_unit, service_unit


def plugin_apply(plugins, units=PLUGIN_UNITS, lib=PLUGIN_LIB, artifacts=PLUGIN_ARTIFACTS, systemctl="systemctl", checker=PLUGIN_CHECK):
    """The script that makes one node run exactly these plugins.

    The artifacts are in <artifacts> already. It checks every checksum and
    unpacks every artifact before it switches any plugin, so a bad artifact
    changes nothing. A version directory records the checksum it came from: a
    release replaced under the same version is unpacked again. A plugin whose
    program or unit changed gets a .restart mark, cleared only once it is
    restarted, so a run that fails halfway still restarts it the next time. A
    plugin installed here and no longer listed loses its units and files; its
    state directory stays, so a plugin listed again keeps its operations.
    A plugin that changed is checked after its restart (#673): the checker
    (carrel-agent -check-plugin) must see it answer Describe and Probe with
    its name and version. If it does not, current points back at the version
    it had, which stays, and the run fails after the other plugins are done.
    Older versions go only once the new one passed.
    Every value is checked in plugin_list, so quoting is enough."""
    q = shlex.quote
    lines = ["set -eu", "umask 022", f"U={q(units)} L={q(lib)} A={q(artifacts)} S={q(systemctl)} C={q(checker)}", "failed=0"]
    for p in plugins:
        lines.append(f'echo {q(p["sha256"] + "  " + artifacts + "/" + plugin_artifact(p))} | sha256sum -c --quiet - '
                     f'|| {{ echo "plugin {p["name"]}: the artifact does not match its sha256" >&2; exit 1; }}')
    keep = " ".join(q(p["name"]) for p in plugins)
    lines.append(f"keep=' {keep} '")
    # Unpack and check every version first.
    for p in plugins:
        name, version, sha = p["name"], p["version"], p["sha256"]
        lines += [
            f"d=$L/{name}/{version}",
            f'if [ "$(cat "$d/.sha256" 2>/dev/null || true)" != {sha} ]; then',
            '  rm -rf "$d.next" && mkdir -p "$d.next"',
            f'  tar -xzf "$A/{plugin_artifact(p)}" -C "$d.next" --no-same-owner --no-same-permissions',
            # A link could point root's chmod below, or the plugin, outside its directory.
            '  if [ -n "$(find "$d.next" ! -type f ! -type d | head -n 1)" ]; then',
            f'    rm -rf "$d.next"; echo "plugin {name}: the artifact may hold only files and directories" >&2; exit 1',
            "  fi",
            f'  test -f "$d.next/plugin" || {{ rm -rf "$d.next"; echo "plugin {name}: the artifact has no plugin program at its top" >&2; exit 1; }}',
            '  chmod -R go-w "$d.next" && chmod 755 "$d.next/plugin"',
            f'  echo {sha} > "$d.next/.sha256"',
            f'  rm -rf "$d" && mv "$d.next" "$d" && touch $L/{name}/.restart',
            "fi",
        ]
    # Then switch each plugin to its version and units.
    for p in plugins:
        name, version = p["name"], p["version"]
        socket_unit, service_unit = plugin_units(p)
        unit = f"$U/carrel-plugin-{name}"
        lines += [
            f"printf '%s' {q(service_unit)} > {unit}.service.next",
            f"cmp -s {unit}.service.next {unit}.service || touch $L/{name}/.restart",
            f"printf '%s' {q(socket_unit)} > {unit}.socket.next && mv {unit}.socket.next {unit}.socket",
            # Remember the version being replaced, for a rollback.
            f"prev=$(readlink $L/{name}/current 2>/dev/null || true)",
            f'if [ -n "$prev" ] && [ "$prev" != {version} ]; then printf %s "$prev" > $L/{name}/.previous; fi',
            f"ln -sfn {version} $L/{name}/current.next && mv -T $L/{name}/current.next $L/{name}/current",
            f"mv {unit}.service.next {unit}.service",
        ]
    lines += [
        # Plugins installed here that the list no longer names.
        'for f in "$U"/carrel-plugin-*.socket; do',
        '  test -e "$f" || continue',
        '  n=${f##*/carrel-plugin-}; n=${n%.socket}',
        # Only a name plugin_list would accept: never an empty one, which would name $L itself.
        '  case "$n" in ""|[!a-z]*|*[!a-z0-9-]*) continue;; esac',
        '  case "$keep" in *" $n "*) continue;; esac',
        '  $S disable --now "carrel-plugin-$n.socket" "carrel-plugin-$n.service" || true',
        '  rm -f "$U/carrel-plugin-$n.socket" "$U/carrel-plugin-$n.service"',
        '  rm -rf "$L/$n"',
        "done",
        # Artifacts of versions no longer listed.
        'for f in "$A"/plugin-*.tar.gz; do',
        '  test -e "$f" || continue',
        f'  case " {" ".join(plugin_artifact(p) for p in plugins)} " in *" ${{f##*/}} "*) ;; *) rm -f "$f";; esac',
        "done",
        "$S daemon-reload",
    ]
    for p in plugins:
        name = p["name"]
        version = p["version"]
        lines += [
            f"$S enable --now carrel-plugin-{name}.socket",
            "ok=1",
            f"if [ -e $L/{name}/.restart ]; then",
            # A failed restart keeps the mark, says so, and fails the run after the other plugins.
            (
                f"  if $S try-restart carrel-plugin-{name}.service; then rm -f $L/{name}/.restart; "
                f'else echo "plugin {name}: the restart failed; the next deploy retries it" >&2; ok=0; failed=1; fi'
            ),
            f"  if ! \"$C\" -check-plugin {name} -plugin-version {version}; then",
            f"    ok=0; failed=1; touch $L/{name}/.restart",
            f'    prev=$(cat $L/{name}/.previous 2>/dev/null || true)',
            f'    if [ -n "$prev" ] && [ -d "$L/{name}/$prev" ]; then',
            f"      ln -sfn \"$prev\" $L/{name}/current.next && mv -T $L/{name}/current.next $L/{name}/current",
            f"      $S try-restart carrel-plugin-{name}.service || true",
            f'      echo "plugin {name} {version} did not answer: kept $prev" >&2',
            "    else",
            f'      echo "plugin {name} {version} did not answer and there is no earlier version to return to" >&2',
            "    fi",
            "  fi",
            "fi",
            # Older versions go once the new one is restarted and answers.
            f'if [ "$ok" = 1 ]; then rm -f $L/{name}/.previous; for v in $L/{name}/*; do case "${{v##*/}}" in current|{version}) ;; *) rm -rf "$v";; esac; done; fi',
        ]
    lines.append('[ "$failed" = 0 ]')
    return "\n".join(lines) + "\n"


def plugins_on_nodes():
    """Install the listed plugins on every agent node and remove them elsewhere."""
    site = json.loads(SITE.read_text())
    plugins = plugin_list(site)
    plugin_check_stage(plugins)
    nodes = targets(site, socket.gethostname().split(".")[0])
    agents = agent_nodes(site, nodes)
    out = {}
    for n in nodes:
        mine = plugins if n["name"] in agents else []
        script = plugin_apply(mine)
        if n is nodes[0]:
            Path(PLUGIN_ARTIFACTS).mkdir(mode=0o700, parents=True, exist_ok=True)
            for p in mine:
                run("install", "-m", "600", str(PLUGIN_STAGE / plugin_artifact(p)), f"{PLUGIN_ARTIFACTS}/{plugin_artifact(p)}")
            run("sh", "-c", script)
        else:
            ssh = ("ssh", *peer(n), "root@" + n["address"])
            run(*ssh, f"install -d -m 700 {PLUGIN_ARTIFACTS}")
            for p in mine:
                run("scp", "-q", *peer(n), str(PLUGIN_STAGE / plugin_artifact(p)), f"root@{n['address']}:{PLUGIN_ARTIFACTS}/{plugin_artifact(p)}")
            run(*ssh, "sh", "-c", shlex.quote(script))
        out[n["name"]] = [f"{p['name']} {p['version']}" for p in mine]
    return out


def peers_connected(since, wait=60):
    """The other agent nodes whose agent logged agent_connected after since, within wait seconds.

    Returns the names that never did: their jobs wait on an agent that cannot
    reach the listener (for example an infra firewall without the 8443 rule)."""
    site = json.loads(SITE.read_text())
    nodes = targets(site, socket.gethostname().split(".")[0])
    agents = agent_nodes(site, nodes)
    pending = [n for n in nodes[1:] if n["name"] in agents]
    for _ in range(wait):
        for n in list(pending):
            # A stalled peer costs at most 10 s a round and does not block the others.
            try:
                log = subprocess.run(["ssh", "-o", "ConnectTimeout=5", *peer(n), "root@" + n["address"],
                                      f"journalctl -u carrel-agent --since @{int(since)} -o cat"],
                                     text=True, capture_output=True, check=False, timeout=10).stdout
            except subprocess.TimeoutExpired:
                log = ""
            if '"agent_connected"' in (log or ""):
                pending.remove(n)
        if not pending:
            break
        time.sleep(1)
    return [n["name"] for n in pending]


def node_entries(nodes, agents, digests, certificates=None):
    """config.json "nodes": an agent node carries its transport, token digest and source.

    A node in certificates (name: certificate name) carries the name its
    certificate must have instead of a token digest: its token is refused."""
    certificates = certificates or {}
    out = []
    for n in nodes:
        entry = {"name": n["name"], "target": n["target"]}
        if n["name"] in agents:
            entry.update({"transport": "agent", "agent_source": AGENT_SOURCE if n["target"] == "carrel-node" else n["address"]})
            if n["name"] in certificates:
                entry["agent_certificate"] = certificates[n["name"]]
            else:
                entry["agent_token_sha256"] = digests[n["name"]]
        out.append(entry)
    return out


def listener_identity(site, identity):
    """CT 100's half of agent_identity: the lab root on disk, and the config keys (None removes one)."""
    if not identity:
        return {"agent_client_ca_file": None, "agent_provisioner": None}, {}
    ct("sh", "-c", f"umask 022 && cat > {LISTENER_LAB_ROOT}.next && mv {LISTENER_LAB_ROOT}.next {LISTENER_LAB_ROOT}",
       input=identity["lab_root"].strip() + "\n")
    names = {name: agent_certificate_name(site, name) for name in identity.get("certificate_nodes", [])}
    return {"agent_client_ca_file": LISTENER_LAB_ROOT, "agent_provisioner": identity["provisioner"]}, names


def gateway(*keys):
    """Install gateway-sync.py in CT 101 as the forced command for CT 100's keys.

    The service key, and the node key until it goes (#604): a failed deploy
    puts back an older ssh_config that offers only the node key.
    """
    run("pct", "exec", "101", "--", "install", "-d", "-m", "755", "/usr/local/lib/carrel")
    run("pct", "push", "101", GATEWAY_SYNC, GATEWAY_SYNC, "--perms", "755")
    current = run("pct", "exec", "101", "--", "sh", "-c", "cat /root/.ssh/authorized_keys 2>/dev/null || true")
    kept = [x for x in current.splitlines() if GATEWAY_SYNC not in x]
    lines = [f'from="10.200.0.3",restrict,command="{GATEWAY_SYNC}" {key}' for key in keys]
    run("pct", "exec", "101", "--", "sh", "-c",
        "umask 077 && mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys.carrel-next"
        " && mv /root/.ssh/authorized_keys.carrel-next /root/.ssh/authorized_keys",
        input="\n".join([*kept, *lines]) + "\n")
    # Keys only: CT 101 holds every tenant's private keys. Restart, not
    # reload: ssh.socket holds port 22, and a reloaded sshd binds it itself.
    run("pct", "exec", "101", "--", "sh", "-c",
        "umask 022 && cat > /etc/ssh/sshd_config.d/carrel.conf && systemctl try-restart ssh.service",
        input="PasswordAuthentication no\nKbdInteractiveAuthentication no\n")
    return " ".join(run("pct", "exec", "101", "--", "cat", "/etc/ssh/ssh_host_ed25519_key.pub").split()[:2])


JUMP_CERT_SSHD_PATH = "/etc/ssh/sshd_config.d/carrel-jump-certs.conf"


def jump_cert_apply(f):
    # sshd -t before the restart, so a bad file never takes the jump host down.
    # A failed staging step leaves the live drop-in alone. Once the new file is
    # in place, a failed check or restart brings back the .prev made in this
    # run (any older one goes first), so `ca` keeps its lab certificates.
    # A failed check leaves the running sshd alone; only a failed restart
    # restarts again, and only after the restore worked and sshd -t passes on
    # the restored file. That restart is a real restart: the failed one may have
    # stopped the unit, and try-restart does nothing to a stopped unit.
    # A failed restore stops here and reports, without calling systemd.
    # Restart, not reload: ssh.socket holds port 22 (PLAN 15.15).
    restore = f"{{ if [ -e {f}.prev ]; then mv {f}.prev {f}; else rm -f {f}; fi; }}"
    return (
        f"umask 022 && rm -f {f}.prev && cat > {f}.next && {{ ! [ -e {f} ] || cp -p {f} {f}.prev; }}"
        f" && mv {f}.next {f} || {{ rm -f {f}.next {f}.prev; exit 1; }}\n"
        f"if ! sshd -t; then {restore} || echo 'rollback failed: {f} is in an unknown state' >&2; exit 1; fi\n"
        f"if systemctl try-restart ssh.service; then rm -f {f}.prev; exit 0; fi\n"
        f"{restore} || {{ echo 'rollback failed: {f} is in an unknown state' >&2; exit 1; }}\n"
        "sshd -t && { systemctl reset-failed ssh.service; systemctl restart ssh.service; }; exit 1\n"
    )


def jump_access_token():
    """The shared token for the jump host's login check: made once in CT 100 (root and carrel
    only), read again by every later run so a rerun keeps it. Never printed."""
    return ct("sh", "-c",
              f"set -e; umask 077; f={JUMP_ACCESS_TOKEN}; "
              "if ! [ -s $f ]; then head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > $f.next && mv $f.next $f; fi; "
              "chown carrel:carrel $f; chmod 600 $f; cat $f").strip()


def jump(token, *keys):
    """Install jump-sync.py in CT 102 as the forced command for CT 100's keys (issue #98), as gateway() does."""
    run("pct", "exec", "102", "--", "install", "-d", "-m", "755", "/usr/local/lib/carrel")
    run("pct", "push", "102", JUMP_SYNC, JUMP_SYNC, "--perms", "755")
    run("pct", "push", "102", JUMP_CERT, JUMP_CERT, "--perms", "755")
    run("pct", "push", "102", JUMP_ACCESS, JUMP_ACCESS, "--perms", "755")
    run("pct", "exec", "102", "--", "chown", "root:root", JUMP_SYNC, JUMP_CERT, JUMP_ACCESS)
    # The helper runs as nobody: the folder and the url stay root's, the token and the
    # outage cache belong to nobody alone (jump-access.py accepts files owned by root or by
    # the user it runs as, never writable by others).
    run("pct", "exec", "102", "--", "sh", "-c",
        f"set -e; umask 077; install -d -m 755 -o root -g root {JUMP_ACCESS_DIR}"
        f" && install -d -m 700 -o nobody -g nogroup /var/lib/carrel-jump/access"
        f" && printf '%s\\n' '{JUMP_ACCESS_URL}' > {JUMP_ACCESS_DIR}/access-url.next"
        f" && chmod 644 {JUMP_ACCESS_DIR}/access-url.next && mv {JUMP_ACCESS_DIR}/access-url.next {JUMP_ACCESS_DIR}/access-url"
        f" && cat > {JUMP_ACCESS_DIR}/access-token.next && chown nobody:nogroup {JUMP_ACCESS_DIR}/access-token.next"
        f" && chmod 600 {JUMP_ACCESS_DIR}/access-token.next && mv {JUMP_ACCESS_DIR}/access-token.next {JUMP_ACCESS_DIR}/access-token",
        input=token + "\n")
    # The certificate user: no keys file, so it takes only lab certificates.
    run("pct", "exec", "102", "--", "sh", "-c",
        "id ca >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --home-dir /nonexistent ca")
    run("pct", "exec", "102", "--", "sh", "-c", jump_cert_apply(JUMP_CERT_SSHD_PATH), input=JUMP_CERT_SSHD)
    current = run("pct", "exec", "102", "--", "sh", "-c", "cat /root/.ssh/authorized_keys 2>/dev/null || true")
    kept = [x for x in current.splitlines() if JUMP_SYNC not in x]
    lines = [f'from="10.200.0.3",restrict,command="{JUMP_SYNC}" {key}' for key in keys]
    run("pct", "exec", "102", "--", "sh", "-c",
        "umask 077 && mkdir -p /root/.ssh && cat > /root/.ssh/authorized_keys.carrel-next"
        " && mv /root/.ssh/authorized_keys.carrel-next /root/.ssh/authorized_keys",
        input="\n".join([*kept, *lines]) + "\n")
    return " ".join(run("pct", "exec", "102", "--", "cat", "/etc/ssh/ssh_host_ed25519_key.pub").split()[:2])


# Every node takes SSH keys only (issue #56): no passwords, root by key.
NODE_SSHD = """# Managed by carrel configure-nodes.py (issue #56).
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
"""
NODE_SSHD_PATH = "/etc/ssh/sshd_config.d/10-carrel-keys.conf"
# Lab SSH certificates for root on every node: the site file's "node_ssh_ca"
# names the user CA key and the certificate principals (member names, or
# svc:<portal service>) that may log in. Keys keep working beside them.
NODE_CA_KEY = "/etc/ssh/carrel-user-ca.pub"
NODE_PRINCIPALS = "/etc/ssh/carrel-principals"
# One node sshd apply at a time (#648).
NODE_SSHD_LOCK = "/run/carrel-sshd.lock"
CA_KEY = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|rsa-sha2-(256|512)|ssh-rsa) [A-Za-z0-9+/]+={0,2}")
PRINCIPAL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}|svc:[a-z0-9][a-z0-9-]{0,62}")


def node_ssh_ca(site):
    """The CA key and root's principals, or None when the site sets none."""
    ca = site.get("node_ssh_ca")
    if not ca:
        return None
    if not isinstance(ca, dict):
        raise SystemExit("node_ssh_ca must be an object with key and principals")
    key = " ".join(str(ca.get("key", "")).split()[:2])
    principals = ca.get("principals")
    if not CA_KEY.fullmatch(key):
        raise SystemExit("node_ssh_ca.key must be one SSH public key")
    if not isinstance(principals, list) or not principals or not all(
            isinstance(p, str) and PRINCIPAL.fullmatch(p) for p in principals):
        raise SystemExit("node_ssh_ca.principals must list member names or svc:<service> names")
    return key, sorted(set(principals))


def node_sshd_apply(site, drop_in=NODE_SSHD_PATH, ca_key=None, principals_dir=None, lock=NODE_SSHD_LOCK):
    """The drop-in for stdin and the script that applies it with the CA files.

    The script copies the drop-in, the CA key and the principals directory
    into <drop-in>.apply, and marks the copy complete, before it changes
    anything. When a write, sshd -t, the reload or the check after it fails,
    or INT, TERM or HUP arrives, it puts all 3 back and reloads, so a failed
    run leaves the policy that let operators in. A run killed before it ends
    leaves the copy, and the next run puts it back first. One run at a time
    holds the lock from the first step to the last (#648). Every value is
    checked above, so quoting is enough."""
    ca_key = ca_key or NODE_CA_KEY
    principals_dir = principals_dir or NODE_PRINCIPALS
    ca = node_ssh_ca(site)
    conf = NODE_SSHD
    check = "sshd -T | grep -qx 'passwordauthentication no'"
    if ca is None:
        write = f"rm -rf {ca_key} {principals_dir}"
    else:
        key, principals = ca
        conf += f"TrustedUserCAKeys {ca_key}\nAuthorizedPrincipalsFile {principals_dir}/%u\n"
        write = (f"printf '%s\\n' {shlex.quote(key)} > {ca_key}"
                 f" && rm -rf {principals_dir} && mkdir -p {principals_dir}"
                 f" && printf '%s\\n' {' '.join(map(shlex.quote, principals))} > {principals_dir}/root")
        # sshd takes the first value of an option, so an earlier drop-in
        # would win: check that this one is in force.
        check += f" && sshd -T | grep -qx 'trustedusercakeys {ca_key}'"
    return conf, f"""umask 022
set -u
D={drop_in} K={ca_key} P={principals_dir} B={drop_in}.apply
exec 9>{lock} || exit 1
flock -w 300 9 || {{ echo "another run holds {lock}" >&2; exit 1; }}
put_back() {{ rm -rf "$2" && {{ ! test -e "$B/$1" || cp -a "$B/$1" "$2"; }}; }}
# The marker goes first: a copy cut short by a kill is never put back.
drop_copy() {{ rm -f "$B/complete" && rm -rf "$B"; }}
restore() {{
  trap '' INT TERM HUP
  if test -e "$B/complete"; then
    put_back drop-in "$D" && put_back ca-key "$K" && put_back principals "$P" || exit 1
  fi
  drop_copy && rm -f "$D.next"
  sshd -t && systemctl reload ssh.service
}}
fail() {{ restore; exit 1; }}
# A run killed midway left its copy: put the policy back before this run.
! test -e "$B" || restore
trap fail INT TERM HUP
cat > "$D.next" || fail
mkdir "$B" || fail
{{ ! test -e "$D" || cp -p "$D" "$B/drop-in"; }} && {{ ! test -e "$K" || cp -p "$K" "$B/ca-key"; }} && {{ ! test -e "$P" || cp -a "$P" "$B/principals"; }} || fail
touch "$B/complete" || fail
{{ {write}; }} || fail
mv "$D.next" "$D" || fail
sshd -t || fail
systemctl reload ssh.service || fail
{check} || fail
trap '' INT TERM HUP
drop_copy
"""


def node_sshd(n, local, site=None):
    conf, script = node_sshd_apply(site or {})
    if local:
        run("sh", "-c", script, input=conf)
    else:
        run("ssh", *peer(n), "root@" + n["address"], script, input=conf)


# No cross-tenant page merging (issue #397): ksmtuned stays off and masked, KSM stays at 0.
# disable of an absent unit fails and is ignored; mask works on absent and masked units alike.
KSM_OFF = (
    "{ systemctl disable --now ksmtuned.service || true; }"
    " && systemctl mask ksmtuned.service"
    " && { ! test -e /sys/kernel/mm/ksm/run || echo 0 > /sys/kernel/mm/ksm/run; }"
)


def ksm_off(n, local):
    if local:
        run("sh", "-c", KSM_OFF)
    else:
        run("ssh", *peer(n), "root@" + n["address"], KSM_OFF)


def ssh_config(existing, nodes):
    block = [BEGIN]
    for n in nodes:
        block.append(f"Host {n['target']}")
        if n.get("host"):
            block.append(f"  HostName {n['host']}")
        if n.get("port"):
            block.append(f"  Port {n['port']}")
        if n.get("pin"):
            # Only the key the site file names, from the managed file, for
            # whatever Host * above says.
            block += [f"  HostKeyAlias {n['target']}", "  StrictHostKeyChecking yes",
                      "  UserKnownHostsFile /etc/carrel/known_hosts"]
        if n.get("identity"):
            # ssh offers the node key of "Host *" first, then this one; once
            # the node key goes (#604), this one is left.
            block.append(f"  IdentityFile {n['identity']}")
    block.append(END)
    # A hand-written backup entry would win over the pinned one (ssh takes the
    # first value it finds, from anywhere in the file), so it goes once the
    # site file names the target.
    pinned = [n["target"] for n in nodes if n.get("pin")]

    def unpinned(text):
        lines = text.splitlines()
        for alias in pinned:
            lines = drop_host("\n".join(lines), alias)
        return lines

    if BEGIN in existing and END in existing:
        head, rest = existing.split(BEGIN, 1)
        tail = rest.split(END, 1)[1]
        if pinned:
            kept, after = unpinned(head), unpinned(tail)
            head = "\n".join(kept) + ("\n" if kept else "")
            tail = "\n".join(after) + ("\n" if tail.endswith("\n") else "")
        return head + "\n".join(block) + tail
    # Older files carry a hand-written carrel-node block; the managed block replaces it.
    lines, skip = [], False
    for line in existing.splitlines():
        if line.startswith("Host "):
            skip = line.split()[1] in {n["target"] for n in nodes if n.get("host") and not n.get("pin")}
        if not skip:
            lines.append(line)
    lines = unpinned("\n".join(lines))
    if not lines:
        lines = ["Host *", "  User root", NODE_IDENTITY, "  IdentitiesOnly yes",
                 "  BatchMode yes", "  StrictHostKeyChecking yes", "  UserKnownHostsFile /etc/carrel/known_hosts",
                 "  ConnectTimeout 10"]
    return "\n".join([*lines, *block]) + "\n"


def known_hosts(existing, entries):
    hosts = {host for host, _ in entries}
    kept = [x for x in existing.splitlines() if x and x.split()[0] not in hosts]
    return "\n".join([*kept, *(f"{host} {key}" for host, key in entries)]) + "\n"


def has_node_key():
    return ct("sh", "-c", f"test -f {NODE_KEY} && echo yes || true").strip() == "yes"


def drop_key(container, script, key):
    """Remove the forced-command line for key from a container's authorized_keys."""
    current = run("pct", "exec", container, "--", "sh", "-c", "cat /root/.ssh/authorized_keys 2>/dev/null || true")
    blob = key.split()[1]
    kept = [x for x in current.splitlines() if not (script in x and blob in x.split())]
    if len(kept) == len(current.splitlines()):
        return
    run("pct", "exec", container, "--", "sh", "-c",
        "umask 077 && cat > /root/.ssh/authorized_keys.carrel-next"
        " && mv /root/.ssh/authorized_keys.carrel-next /root/.ssh/authorized_keys",
        input="\n".join(kept) + "\n")


def retire_node_key(restored=False):
    """Remove CT 100's node key once every node uses the agent (#604).

    install-control.py runs it last, after the control plane is healthy and
    every agent has connected. Nothing changes until the gateway and the jump
    host answer with the service key alone. Each step can run again: a run that
    stops halfway finishes on the next deploy. Going back to SSH for a node
    makes a new key on the next deploy.

    restored: undo() of a failed deploy restored config.json, and the site file
    may still ask for SSH; only the restored config.json decides (#934)."""
    site = json.loads(SITE.read_text())
    nodes = targets(site, socket.gethostname().split(".")[0])
    agents = agent_nodes(site, nodes)
    if not restored and [n for n in nodes if n["name"] not in agents]:
        return {"node_key": "kept"}
    # The running control plane, not only the site file: a node it still
    # reaches over SSH keeps the key.
    live = json.loads(ct("cat", "/etc/carrel/config.json")).get("nodes") or []
    if sorted(n.get("name") for n in live) != sorted(n["name"] for n in nodes) or any(
        n.get("transport") != "agent" for n in live
    ):
        return {"node_key": "kept"}
    if not has_node_key():
        return {"node_key": "absent"}
    key = " ".join(ct("cat", NODE_KEY + ".pub").split()[:2])
    infra = [GATEWAY, *([JUMP] if site.get("ssh_jump") else [])]

    def answers(config):
        for host in infra:
            try:
                ok = json.loads(ct("ssh", "-F", config, "-o", "ControlPath=none", host["target"],
                                   input='{"op":"status"}')).get("ok")
            except (SystemExit, ValueError, subprocess.CalledProcessError):
                ok = False
            if not ok:
                return host["name"]
        return None

    # 1. The service key alone, through a copy of ssh_config without the node key.
    probe = "/etc/carrel/ssh_config.retire"
    current = ct("cat", "/etc/carrel/ssh_config")
    # Any spelling ssh accepts: `IdentityFile x`, `identityfile=x`, quoted.
    offers = re.compile(rf'^\s*identityfile\s*(=\s*|\s)\s*"?{re.escape(NODE_KEY)}"?\s*$', re.IGNORECASE)
    without = "\n".join(x for x in current.splitlines() if not offers.match(x)) + "\n"
    ct("sh", "-c", f"umask 022 && cat > {probe}", input=without)
    try:
        failed = answers(probe)
    finally:
        ct("rm", "-f", probe)
    if failed:
        raise SystemExit(f"{failed} did not answer with the service key alone; the node key is kept")
    # 2. The gateway and the jump host drop their node-key lines, and still
    # answer; if one does not, both get their lines back.
    containers = [("101", GATEWAY_SYNC), *([("102", JUMP_SYNC)] if site.get("ssh_jump") else [])]
    before = {c: run("pct", "exec", c, "--", "sh", "-c", "cat /root/.ssh/authorized_keys 2>/dev/null || true")
              for c, _ in containers}
    for c, script in containers:
        drop_key(c, script, key)
    failed = answers("/etc/carrel/ssh_config")
    if failed:
        for c, text in before.items():
            run("pct", "exec", c, "--", "sh", "-c",
                "umask 077 && cat > /root/.ssh/authorized_keys.carrel-next"
                " && mv /root/.ssh/authorized_keys.carrel-next /root/.ssh/authorized_keys", input=text)
        raise SystemExit(f"{failed} did not answer after its node-key line went; the node key is kept")
    # 3. The node-agent line in the cluster-wide authorized_keys.
    if AUTHORIZED.exists():
        replace_file(AUTHORIZED, merge_authorized(AUTHORIZED.read_text(), None, key), 0o600)
    # 4. The key itself, last.
    ct("rm", "-f", NODE_KEY, NODE_KEY + ".pub")
    return {"node_key": "removed"}


def main():
    site = json.loads(SITE.read_text())
    if site.get("private") is True:
        # A private site's nodes take nothing over SSH from the lab (#1116):
        # install.sh installs their programs from the release archive and
        # carrel-agent -pair signs them in.
        print(json.dumps({"private": True, "pushed": []}))
        return
    node = socket.gethostname().split(".")[0]
    if site["exit_nodes"][0] != node:
        raise SystemExit("run on the first exit node, which holds CT 100")
    # A wrong CA setting stops the run before anything changes.
    if node_ssh_ca(site) and not site.get("ssh_keys_only"):
        raise SystemExit("node_ssh_ca needs ssh_keys_only, which writes the node sshd drop-in")
    nodes = targets(site, node)
    me = nodes[0]
    agents = agent_nodes(site, nodes)
    identity = agent_identity(site, nodes, agents)
    if identity:
        # A root openssl cannot read, or one that has expired, would lock out
        # every certificate node.
        run("openssl", "x509", "-noout", "-checkend", "0", input=identity["lab_root"])
    if site.get("pairing_listener") and not (agents and site.get("public")):
        raise SystemExit("pairing_listener needs agent_nodes, for the agent CA, and public, for its address")
    if agents and not Path("/usr/local/lib/carrel/carrel-agent").exists():
        raise SystemExit("install the node programs here first (carrel-agent missing)")
    infra = [GATEWAY, JUMP] if site.get("ssh_jump") else [GATEWAY]
    for program in [*PROGRAMS, "gateway-sync.py", *(["jump-sync.py", "jump-cert.py", "jump-access.py"] if site.get("ssh_jump") else [])]:
        if not Path("/usr/local/lib/carrel", program).exists():
            raise SystemExit(f"install the node programs here first ({program} missing)")
    # A wrong backup_target stops the run before anything changes.
    backup, backup_key = backup_target(site)
    # 1. Node programs on the other nodes, the same version as here.
    for n in nodes[1:]:
        run("ssh", *peer(n), "root@" + n["address"], "install -d -m 755 /usr/local/lib/carrel /var/lib/carrel")
        for program in PROGRAMS + (["release.json"] if Path("/usr/local/lib/carrel/release.json").exists() else []):
            run("scp", "-q", *peer(n), f"/usr/local/lib/carrel/{program}", f"root@{n['address']}:/usr/local/lib/carrel/{program}")
        run("ssh", *peer(n), "root@" + n["address"], "chmod 755 /usr/local/lib/carrel/node-agent.py")
    for n in nodes[1:]:
        if n["name"] in agents:
            run("scp", "-q", *peer(n), "/usr/local/lib/carrel/carrel-agent", f"root@{n['address']}:/usr/local/lib/carrel/carrel-agent.carrel-next")
            run("ssh", *peer(n), "root@" + n["address"], "chmod 755 /usr/local/lib/carrel/carrel-agent.carrel-next"
                " && mv /usr/local/lib/carrel/carrel-agent.carrel-next /usr/local/lib/carrel/carrel-agent")
    # 2. One forced-command line in the cluster-wide authorized_keys, while a
    # node uses SSH. With every node on the agent a key that exists stays
    # until --retire-node-key, after the agents are checked; none is made (#604).
    ssh_nodes = [n for n in nodes if n["name"] not in agents]
    key = None
    if ssh_nodes or has_node_key():
        ct("sh", "-c", f'mkdir -p /etc/carrel && {{ test -f {NODE_KEY} || ssh-keygen -q -t ed25519 -N "" -f {NODE_KEY}; }}')
        ct("sh", "-c", f"id carrel >/dev/null 2>&1 && chown carrel:carrel {NODE_KEY} || true; chmod 600 {NODE_KEY}")
        key = " ".join(ct("cat", NODE_KEY + ".pub").split()[:2])
    ct("sh", "-c", f'{{ test -f {SERVICE_KEY} || ssh-keygen -q -t ed25519 -N "" -C carrel-service -f {SERVICE_KEY}; }}')
    ct("sh", "-c", f"id carrel >/dev/null 2>&1 && chown carrel:carrel {SERVICE_KEY} || true; chmod 600 {SERVICE_KEY}")
    service = " ".join(ct("cat", SERVICE_KEY + ".pub").split()[:2])
    replace_file(AUTHORIZED, merge_authorized(AUTHORIZED.read_text() if AUTHORIZED.exists() else "",
                                              authorized_line(key, me["address"]) if key else None, key), 0o600)
    # The service key goes into ssh_config before CT 101 and CT 102 take it.
    if backup_key:
        # The pin goes in before ssh_config names the alias, so a run that
        # stops between the two leaves the backup working.
        trusted = ct("sh", "-c", "cat /etc/carrel/known_hosts 2>/dev/null || true")
        ct("sh", "-c", "umask 022 && cat > /etc/carrel/known_hosts.next && chmod 644 /etc/carrel/known_hosts.next && mv /etc/carrel/known_hosts.next /etc/carrel/known_hosts", input=known_hosts(trusted, [backup_key]))
    current = ct("sh", "-c", "cat /etc/carrel/ssh_config 2>/dev/null || true")
    ct("sh", "-c", "umask 022 && cat > /etc/carrel/ssh_config.next && chmod 644 /etc/carrel/ssh_config.next && mv /etc/carrel/ssh_config.next /etc/carrel/ssh_config", input=ssh_config(current, [*nodes, *infra, backup]))
    # 3. The gateway's forced command in CT 101.
    keys = [service, *([key] if key else [])]
    gateway_key = gateway(*keys)
    jump_token = jump_access_token() if site.get("ssh_jump") else None
    jump_key = jump(jump_token, *keys) if jump_token else None
    # 4. CT 100: targets, pinned host keys, the node list.
    entries = []
    for n in nodes:
        if n is me:
            host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text()
        else:
            host_key = run("ssh", *peer(n), "root@" + n["address"], "cat /etc/ssh/ssh_host_ed25519_key.pub")
        entries.append((n["host"], " ".join(host_key.split()[:2])))
    entries.append((GATEWAY["host"], gateway_key))
    if jump_key:
        entries.append((JUMP["host"], jump_key))
    if backup_key:
        entries.append(backup_key)
    current = ct("sh", "-c", "cat /etc/carrel/known_hosts 2>/dev/null || true")
    ct("sh", "-c", "umask 022 && cat > /etc/carrel/known_hosts.next && chmod 644 /etc/carrel/known_hosts.next && mv /etc/carrel/known_hosts.next /etc/carrel/known_hosts", input=known_hosts(current, entries))
    # The agent listener's keys are in config.json only while a node uses it.
    listener = agent_listener() if agents else {k: None for k in ("agent_listen", "agent_cert_file", "agent_key_file")}
    client, certificates = listener_identity(site, agent_identity(site, nodes, agents) if agents else None)
    pairing = pairing_listener(site)
    listed = json.dumps({"nodes": node_entries(nodes, agents, agent_digests(nodes, agents), certificates), **listener,
                         **client, **pairing, **database_ca(),
                         **({"jump_access_token_file": JUMP_ACCESS_TOKEN} if jump_token else {})})
    # Edited in place inside CT 100 so no other key leaves it.
    ct("python3", "-c", (
        "import json,os,sys;from pathlib import Path;p=Path('/etc/carrel/config.json');"
        "c=json.loads(p.read_text()) if p.exists() else {};u=json.loads(sys.stdin.read());"
        "[c.pop(k,None) if v is None else c.__setitem__(k,v) for k,v in u.items()];"
        "n=p.with_name('config.json.next');n.write_text(json.dumps(c,indent=2)+'\\n');"
        "s=p.stat() if p.exists() else None;"
        "s and os.chown(n,s.st_uid,s.st_gid);os.chmod(n,s.st_mode&0o777 if s else 0o640);os.replace(n,p)"
    ), input=listed)
    # 5. Every adapter answers CT 100 with its own name; the gateway answers too.
    report = {}
    for n in nodes:
        if key is None:
            # No SSH path: every node is on the agent, which install-control.py
            # checks once the control plane is up.
            report[n["name"]] = "agent"
            continue
        out = ct("ssh", "-F", "/etc/carrel/ssh_config", n["target"], input='{"op":"inventory"}')
        result = json.loads(out)
        if not result.get("ok") or result["result"].get("node") != n["name"]:
            raise SystemExit(f"{n['name']} did not answer through {n['target']}")
        report[n["name"]] = n["target"]
    status = json.loads(ct("ssh", "-F", "/etc/carrel/ssh_config", GATEWAY["target"], input='{"op":"status"}'))
    if not status.get("ok"):
        raise SystemExit("the gateway did not answer through carrel-gateway")
    if jump_key:
        status = json.loads(ct("ssh", "-F", "/etc/carrel/ssh_config", JUMP["target"], input='{"op":"status"}'))
        if not status.get("ok"):
            raise SystemExit("the jump host did not answer through carrel-jump")
    # 6. ksmtuned off on every node; a second run changes nothing.
    for n in nodes:
        ksm_off(n, n is me)
    # 7. Keys only on every node, last: everything above already answered by
    # key. The site turns it on once nobody logs in to a node by password.
    if site.get("ssh_keys_only"):
        for n in nodes:
            node_sshd(n, n is me, site)
        for n in nodes:
            # A new login by key still works after the reload, here too.
            run("ssh", *peer(n), "root@" + n["address"], "true")
    print(json.dumps({"nodes": report, "gateway": GATEWAY["target"], "agent_nodes": sorted(agents),
                      **({"jump": JUMP["target"]} if jump_key else {})}))


if __name__ == "__main__":
    import sys

    if sys.argv[1:] == ["--agent-service"]:
        # A bad plugin list stops here, before the agent changes.
        plugin_check_stage(plugin_list(json.loads(SITE.read_text())))
        report = {"agent": agent_service(), "peers": agent_peers()}
        # The agents are in place either way: a plugin that fails to install
        # is reported beside them, and install-control.py still checks them.
        try:
            report["plugins"] = plugins_on_nodes()
        except (SystemExit, OSError) as e:
            report["plugins_error"] = str(e)
        print(json.dumps(report))
        sys.exit(1 if "plugins_error" in report else 0)
    elif sys.argv[1:] == ["--retire-node-key"]:
        print(json.dumps(retire_node_key()))
    elif sys.argv[1:] == ["--retire-node-key", "--restored"]:
        print(json.dumps(retire_node_key(restored=True)))
    elif sys.argv[1:2] == ["--agent-check"] and len(sys.argv) == 3:
        missing = peers_connected(int(sys.argv[2]))
        print(json.dumps({"not_connected": missing}))
        sys.exit(1 if missing else 0)
    else:
        main()
