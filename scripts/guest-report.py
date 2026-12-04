#!/usr/bin/env python3
"""Fixed, owner-visible boot reporter. No remote commands or command output leave the VM."""

import ipaddress
import json
import os
import pwd
import re
import socket
import subprocess
import urllib.request
from pathlib import Path


def collect(config):
    status = subprocess.run(
        ["cloud-init", "status", "--format=json"], capture_output=True, text=True, check=False
    )
    try:
        data = json.loads(status.stdout[status.stdout.index("{") :])
        init = "running" if data.get("status") in ("running", "not started") else "complete"
        if status.returncode == 1 or data.get("errors") or data.get("status") in ("error", "disabled"):
            init = "failed"
    except (ValueError, KeyError):
        init = "running"
    bootstrap_path = Path("/var/lib/carrel-bootstrap.json")
    bootstrap = json.loads(bootstrap_path.read_text()) if bootstrap_path.exists() else {}
    if bootstrap.get("state") == "failed":
        init = "failed"
    checks = []
    if init == "complete":
        for check in config.get("health_checks", []):
            healthy = False
            try:
                if check["type"] == "service":
                    healthy = (
                        subprocess.run(
                            ["systemctl", "is-active", "--quiet", check["service"]], timeout=10, check=False
                        ).returncode
                        == 0
                    )
                elif check["type"] == "tcp":
                    with socket.create_connection(("127.0.0.1", check["port"]), timeout=5):
                        healthy = True
                elif check["type"] == "http":
                    url = f"http://127.0.0.1:{check['port']}" + check.get("path", "/")
                    with urllib.request.urlopen(url, timeout=5) as response:
                        healthy = response.status == check.get("status", 200)
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
            checks.append({"status": "healthy" if healthy else "failed"})
    application = "pending" if init == "running" else "not_checked"
    if checks:
        application = "healthy" if all(c["status"] == "healthy" for c in checks) else "failed"
    interfaces = []
    try:
        network = subprocess.run(["ip", "-j", "address", "show"], capture_output=True, text=True, check=False)
        for interface in json.loads(network.stdout):
            if interface.get("address", "").startswith("02:cb:"):
                interfaces += [
                    {"mac": interface["address"], "ip": address["local"], "mtu": interface["mtu"]}
                    for address in interface.get("addr_info", [])
                    if address["family"] == "inet"
                ]
    except (ValueError, KeyError):
        pass
    return {
        "vmid": config["vmid"],
        "token": config["token"],
        "interfaces": interfaces,
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "initialization_status": init,
        "application_status": application,
        "checks": checks,
        "failed_step": bootstrap.get("step") if bootstrap.get("state") == "failed" else None,
    }


# Who may log in with a lab certificate (machine_access): Carrel answers each
# report with the whole list, and this file follows it. Only a list of plain
# usernames and project groups is written; anything else keeps the file.
PRINCIPALS = Path("/etc/ssh/principals/user")
PRINCIPAL = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}|project:[a-z0-9][a-z0-9-]{0,62}")


def current_principals():
    try:
        return [line for line in PRINCIPALS.read_text().splitlines() if line]
    except (OSError, ValueError):
        return None


def apply_principals(wanted):
    if (
        not isinstance(wanted, list)
        or not wanted
        or len(wanted) > 51
        or not all(isinstance(p, str) and PRINCIPAL.fullmatch(p) for p in wanted)
    ):
        return
    if wanted == current_principals() or not PRINCIPALS.parent.is_dir():
        return
    staged = PRINCIPALS.with_name(".user.carrel")
    staged.write_text("".join(p + "\n" for p in wanted))
    os.chmod(staged, 0o644)
    os.replace(staged, PRINCIPALS)


# Database certificates (#644). A database machine trusts the carrel
# database CA and keeps a server certificate and the rules of who may log in
# with a client certificate; a machine let in keeps a client certificate per
# database and role. Keys are made here and never leave the VM: a report
# carries only certificate requests, and only when a certificate is missing
# or half spent.
PG_ETC = Path("/etc/postgresql")
PG_CARREL = PG_ETC / "carrel"
CLIENT_HOME = Path("/home/user")
CLIENT_DIR = CLIENT_HOME / ".postgresql" / "carrel"
DB_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
MACHINE_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
SERVER_RENEW = 3 * 24 * 3600
CLIENT_RENEW = 12 * 3600


def openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True, text=True, check=True, timeout=30).stdout


def spent(cert, seconds, ca):
    """Whether the certificate is missing, ends within seconds, or no longer
    verifies against the CA kept in ca: after a CA rotation it is asked for
    again at the next report, not when it nears its end (#1258)."""
    if not cert.exists():
        return True
    check = ["openssl", "x509", "-in", str(cert), "-noout", "-checkend", str(seconds)]
    if subprocess.run(check, capture_output=True, check=False, timeout=30).returncode != 0:
        return True
    if not ca.exists():
        return False
    verify = ["openssl", "verify", "-partial_chain", "-CAfile", str(ca), str(cert)]
    return subprocess.run(verify, capture_output=True, check=False, timeout=30).returncode != 0


def certificate_request(key, owner=None):
    if not key.exists():
        key_pem = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        put(key, key_pem, 0o600, owner)
    return openssl("req", "-new", "-key", str(key), "-subj", "/CN=carrel")


def put(path, text, mode=0o644, owner=None):
    """Write text if it changed; whether it did. The staged file is made
    new and never through a link, so whoever owns the directory cannot
    point the write, the mode or the owner at another file."""
    try:
        if path.read_text() == text:
            return False
    except OSError:
        pass
    staged = path.with_name("." + path.name + ".carrel")
    staged.unlink(missing_ok=True)
    fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        os.fchmod(f.fileno(), mode)
        if owner:
            os.fchown(f.fileno(), owner.pw_uid, owner.pw_gid)
    os.replace(staged, path)
    return True


def as_user(name, fn, *args):
    """fn(*args) in a child process running as the account name, and its
    JSON result, or None when it failed. A client's files live in its home,
    which the account owns: carrel writes them with the account's rights
    only, so a link it planted there reaches nothing it could not reach."""
    account = pwd.getpwnam(name)
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            os.close(read)
            if os.getuid() != account.pw_uid:
                os.setgroups([])
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)
            os.umask(0o077)
            with os.fdopen(write, "w") as out:
                json.dump(fn(*args), out)
            code = 0
        finally:
            os._exit(code)
    os.close(write)
    with os.fdopen(read) as got:
        text = got.read()
    _, status = os.waitpid(pid, 0)
    if os.waitstatus_to_exitcode(status) != 0:
        return None
    return json.loads(text)


def is_certificate(text):
    return isinstance(text, str) and text.startswith("-----BEGIN CERTIFICATE-----") and len(text) < 8192


def database_requests():
    asked = {}
    if PG_CARREL.is_dir() and spent(PG_CARREL / "server.crt", SERVER_RENEW, PG_CARREL / "ca.pem"):
        postgres = pwd.getpwnam("postgres")
        asked["server"] = certificate_request(PG_CARREL / "server.key", postgres)
    if (CLIENT_DIR / "index.json").exists():
        clients = as_user("user", client_requests)
        if clients:
            asked["clients"] = clients
    return asked


def client_requests():
    """The client certificate requests, run as the client account."""
    try:
        known = json.loads((CLIENT_DIR / "index.json").read_text())
    except (OSError, ValueError):
        known = []
    clients = {}
    for key in known if isinstance(known, list) else []:
        machine, _, role = str(key).partition("/")
        if MACHINE_NAME.fullmatch(machine) and DB_NAME.fullmatch(role):
            base = CLIENT_DIR / f"{machine}-{role}"
            if spent(base.with_suffix(".crt"), CLIENT_RENEW, CLIENT_DIR / "root.crt"):
                clients[key] = certificate_request(base.with_suffix(".key"))
    return clients


def apply_database_server(ca, server):
    name, rules = server.get("name"), server.get("rules")
    if not isinstance(name, str) or not DB_NAME.fullmatch(name) or not isinstance(rules, list) or len(rules) > 50:
        return
    lines = []
    for rule in rules:
        role, ip = rule.get("role"), rule.get("ip")
        if not isinstance(role, str) or not DB_NAME.fullmatch(role) or role == "postgres":
            return
        try:
            ip = str(ipaddress.IPv4Address(ip))
        except (ipaddress.AddressValueError, TypeError):
            return
        lines.append(f"hostssl {name} {role} {ip}/32 cert\n")
        # No fallback to the password line without TLS (#1347): the server's
        # general "host all all ... scram-sha-256" rule would otherwise accept it.
        lines.append(f"hostnossl {name} {role} {ip}/32 reject\n")
    PG_CARREL.mkdir(mode=0o755, exist_ok=True)
    changed = put(PG_CARREL / "ca.pem", ca)
    if is_certificate(server.get("cert")):
        changed |= put(PG_CARREL / "server.crt", server["cert"])
    changed |= put(PG_CARREL / "hba.conf", "".join(lines))
    for role in sorted({line.split()[2] for line in lines}):
        exists = subprocess.run(
            ["runuser", "-u", "postgres", "--", "psql", "-tAc", f"select 1 from pg_roles where rolname = '{role}'"],
            capture_output=True, text=True, check=False, timeout=30,
        ).stdout.strip()
        if not exists:
            # Quoted: a role such as "order" is a SQL keyword (#1258). DB_NAME
            # allows only lowercase letters, digits and "_", so the quoted name
            # is the same role as the bare one.
            subprocess.run(["runuser", "-u", "postgres", "--", "psql", "-qc", f'create role "{role}" login'],
                           capture_output=True, check=False, timeout=30)
    if (PG_CARREL / "server.crt").exists() and (PG_CARREL / "server.key").exists():
        tls = (
            "ssl = on\n"
            f"ssl_cert_file = '{PG_CARREL}/server.crt'\n"
            f"ssl_key_file = '{PG_CARREL}/server.key'\n"
            f"ssl_ca_file = '{PG_CARREL}/ca.pem'\n"
        )
        for conf in PG_ETC.glob("*/main/conf.d"):
            changed |= put(conf / "carrel-tls.conf", tls)
    # A failed reload is tried again next time: a revoke on disk is not in
    # force until Postgres reads it.
    pending = PG_CARREL / ".reload"
    if changed or pending.exists():
        pending.touch()
        done = subprocess.run(["systemctl", "reload", "postgresql"], capture_output=True, check=False, timeout=60)
        if done.returncode == 0:
            pending.unlink()
    if not pending.exists():
        end_revoked_sessions(name, lines)


def end_revoked_sessions(name, lines):
    """End the sessions the rules no longer allow (#1258): Postgres checks
    hba.conf only at login, so a revoked client keeps the connection it has.
    Only sessions that signed in with a client certificate, from another
    host, of a role that is not a superuser, are ended: only the carrel
    rules let those in, and a password session (the setup's host lines) is
    left alone. It runs on every report, after the reload is done, so a
    failed run is tried again."""
    # The certificate rules only: their hostnossl reject twins let no one in.
    allowed = [line.split() for line in lines if line.startswith("hostssl ")]
    keep = ", ".join(f"('{name}', '{role}', '{ip.removesuffix('/32')}')" for _, _, role, ip, _ in allowed)
    sql = (
        "select count(pg_terminate_backend(a.pid)) from pg_stat_activity a"
        " join pg_stat_ssl s using (pid) join pg_roles r on r.rolname = a.usename"
        f" where a.backend_type = 'client backend' and a.datname = '{name}'"
        " and s.ssl and s.client_dn is not null and not r.rolsuper"
        " and a.client_addr is not null and not (a.client_addr <<= inet '127.0.0.0/8')"
        " and a.client_addr <> inet '::1'"
    )
    if keep:
        sql += f" and (a.datname, a.usename, host(a.client_addr)) not in ({keep})"
    subprocess.run(
        ["runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-tAc", sql],
        capture_output=True, check=False, timeout=30,
    )


def apply_database_clients(ca, clients):
    """Write the client files, run as the client account."""
    wanted = {}
    for c in clients if isinstance(clients, list) else []:
        machine, role, database = c.get("machine"), c.get("role"), c.get("database")
        if not all(isinstance(v, str) for v in (machine, role, database)):
            continue
        if not (MACHINE_NAME.fullmatch(machine) and DB_NAME.fullmatch(role) and DB_NAME.fullmatch(database)):
            continue
        try:
            host = str(ipaddress.IPv4Address(c.get("host")))
            port = int(c.get("port"))
        except (ipaddress.AddressValueError, TypeError, ValueError):
            continue
        wanted[f"{machine}/{role}"] = (machine, role, database, host, port, c.get("cert"))
    CLIENT_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if ca:
        put(CLIENT_DIR / "root.crt", ca, 0o644)
    for machine, role, database, host, port, cert in wanted.values():
        base = CLIENT_DIR / f"{machine}-{role}"
        if is_certificate(cert):
            put(base.with_suffix(".crt"), cert, 0o644)
        if not (base.with_suffix(".crt").exists() and base.with_suffix(".key").exists()):
            continue  # the URL is written once it can log in
        url = (
            f"postgresql://{role}@{host}:{port}/{database}?sslmode=verify-full"
            f"&sslrootcert={CLIENT_DIR}/root.crt&sslcert={base}.crt&sslkey={base}.key"
        )
        # Quoted: the URL holds "&", which a shell that sources the file
        # would take as an operator. systemd's EnvironmentFile takes it too.
        put(CLIENT_HOME / f"database-{machine}-{role}.env", f"DATABASE_URL='{url}'\n", 0o600)
    try:
        known = json.loads((CLIENT_DIR / "index.json").read_text())
    except (OSError, ValueError):
        known = []
    for key in known if isinstance(known, list) else []:
        machine, _, role = str(key).partition("/")
        if key in wanted or not (MACHINE_NAME.fullmatch(machine) and DB_NAME.fullmatch(role)):
            continue
        for path in (CLIENT_DIR / f"{machine}-{role}.crt", CLIENT_DIR / f"{machine}-{role}.key",
                     CLIENT_HOME / f"database-{machine}-{role}.env"):
            path.unlink(missing_ok=True)
    put(CLIENT_DIR / "index.json", json.dumps(sorted(wanted)), 0o644)
    return True


def apply_database(answer):
    ca = answer.get("database_ca")
    if not is_certificate(ca):
        ca = None
    if ca and isinstance(answer.get("database"), dict):
        apply_database_server(ca, answer["database"])
    # An answer without clients, or without the CA, removes the ones kept.
    if (CLIENT_DIR / "index.json").exists() or (ca and answer.get("database_clients")):
        as_user("user", apply_database_clients, ca, answer.get("database_clients", []) if ca else [])


def main():
    config = json.loads(Path("/etc/carrel/guest.json").read_text())
    report = collect(config)
    report["principals"] = current_principals()
    # The control plane grants database access only to a reporter that asks
    # for certificates (#1258).
    report["features"] = ["database_certificates"]
    try:
        asked = database_requests()
        if asked:
            report["database_csrs"] = asked
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    request = urllib.request.Request(
        config.get("report_base", "http://10.200.0.3:8080") + "/internal/guest-status",
        data=json.dumps(report).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status != 200:
            raise RuntimeError("Report rejected")
        try:
            answer = json.loads(response.read(1 << 16))
        except ValueError:
            return
    if isinstance(answer, dict) and "principals" in answer:
        apply_principals(answer["principals"])
    if isinstance(answer, dict):
        try:
            apply_database(answer)
        except (OSError, KeyError, ValueError, AttributeError, subprocess.SubprocessError):
            pass


if __name__ == "__main__":
    main()
