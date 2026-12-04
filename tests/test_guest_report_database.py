"""The guest reporter's database certificates (#644), with real openssl and fake accounts."""

import importlib.util
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest


def load():
    spec = importlib.util.spec_from_file_location(
        "guest_report", Path(__file__).parents[1] / "scripts" / "guest-report.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ca(tmp_path):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=test database CA",
            "-keyout",
            tmp_path / "ca.key",
            "-out",
            tmp_path / "ca.pem",
        ],
        capture_output=True,
        check=True,
    )
    return (tmp_path / "ca.pem").read_text()


def sign(tmp_path, csr, cn, days=1):
    (tmp_path / "req.csr").write_text(csr)
    out = subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            tmp_path / "req.csr",
            "-CA",
            tmp_path / "ca.pem",
            "-CAkey",
            tmp_path / "ca.key",
            "-days",
            str(days),
            "-subj",
            f"/CN={cn}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout


@pytest.fixture
def guest(tmp_path, monkeypatch):
    module = load()
    me = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
    monkeypatch.setattr(module.pwd, "getpwnam", lambda name: me)
    etc = tmp_path / "etc"
    (etc / "17" / "main" / "conf.d").mkdir(parents=True)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(module, "PG_ETC", etc)
    monkeypatch.setattr(module, "PG_CARREL", etc / "carrel")
    monkeypatch.setattr(module, "CLIENT_HOME", home)
    monkeypatch.setattr(module, "CLIENT_DIR", home / ".postgresql" / "carrel")
    calls = []
    real = subprocess.run

    def run(args, **kwargs):
        if args[0] in ("openssl", "sh"):
            return real(args, **kwargs)
        calls.append(args)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(module.subprocess, "run", run)
    return module, etc, home, calls


def test_a_database_server_asks_for_its_certificate_and_writes_the_rules(guest, tmp_path):
    module, etc, _, calls = guest
    authority = ca(tmp_path)
    assert module.database_requests() == {}
    answer = {
        "database_ca": authority,
        "database": {"name": "shop", "rules": [{"role": "shop", "ip": "10.200.1.10"}]},
    }
    module.apply_database(answer)
    assert (
        etc / "carrel" / "hba.conf"
    ).read_text() == "hostssl shop shop 10.200.1.10/32 cert\nhostnossl shop shop 10.200.1.10/32 reject\n"
    assert ["runuser", "-u", "postgres", "--", "psql", "-qc", 'create role "shop" login'] in calls
    asked = module.database_requests()
    assert asked["server"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert oct((etc / "carrel" / "server.key").stat().st_mode & 0o777) == "0o600"
    answer["database"]["cert"] = sign(tmp_path, asked["server"], "10.200.1.20", days=7)
    module.apply_database(answer)
    tls = (etc / "17" / "main" / "conf.d" / "carrel-tls.conf").read_text()
    assert "ssl_ca_file" in tls and "server.crt" in tls
    assert ["systemctl", "reload", "postgresql"] in calls
    assert module.database_requests() == {}
    # A rule that is not a plain role and address changes nothing.
    calls.clear()
    module.apply_database(
        {
            "database_ca": authority,
            "database": {"name": "shop", "rules": [{"role": "x all", "ip": "1.2.3.4"}]},
        }
    )
    assert (
        etc / "carrel" / "hba.conf"
    ).read_text() == "hostssl shop shop 10.200.1.10/32 cert\nhostnossl shop shop 10.200.1.10/32 reject\n"
    module.apply_database({"database_ca": authority, "database": {"name": "shop", "rules": []}})
    assert (etc / "carrel" / "hba.conf").read_text() == ""


def test_a_client_keeps_a_certificate_per_database_and_drops_a_revoked_one(guest, tmp_path):
    module, _, home, _ = guest
    authority = ca(tmp_path)
    entry = {
        "key": "db/shop",
        "machine": "db",
        "host": "10.200.1.20",
        "port": 5432,
        "database": "shop",
        "role": "shop",
    }
    module.apply_database({"database_ca": authority, "database_clients": [entry]})
    assert not (home / "database-db-shop.env").exists()
    asked = module.database_requests()
    module.apply_database(
        {
            "database_ca": authority,
            "database_clients": [{**entry, "cert": sign(tmp_path, asked["clients"]["db/shop"], "shop")}],
        }
    )
    env = (home / "database-db-shop.env").read_text()
    assert env.startswith("DATABASE_URL='postgresql://shop@10.200.1.20:5432/shop?sslmode=verify-full&")
    sourced = subprocess.run(
        ["sh", "-c", f'. {home / "database-db-shop.env"} && printf %s "$DATABASE_URL"'],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert sourced.endswith("db-shop.key")
    assert oct((home / "database-db-shop.env").stat().st_mode & 0o777) == "0o600"
    key = home / ".postgresql" / "carrel" / "db-shop.key"
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    assert module.database_requests() == {}
    # The same key is kept: a renewal asks with it again.
    before = key.read_text()
    (home / ".postgresql" / "carrel" / "db-shop.crt").unlink()
    module.database_requests()
    assert key.read_text() == before
    # A revoke removes the files, though the answer then carries no CA.
    module.apply_database({})
    assert not (home / "database-db-shop.env").exists() and not key.exists()


def test_a_bad_entry_writes_nothing_outside_the_directory(guest, tmp_path):
    module, _, home, _ = guest
    authority = ca(tmp_path)
    for bad in (
        {"machine": "../x", "role": "shop"},
        {"machine": "db", "role": "a/b"},
        {"machine": "db", "role": "shop", "host": "x"},
    ):
        entry = {"host": "10.200.1.20", "port": 5432, "database": "shop", **bad}
        module.apply_database({"database_ca": authority, "database_clients": [entry]})
    assert sorted(p.name for p in home.iterdir() if p.is_file()) == []


def test_a_planted_link_is_not_followed(guest, tmp_path):
    module, _, home, _ = guest
    authority = ca(tmp_path)
    target = tmp_path / "secret"
    target.write_text("kept")
    target.chmod(0o600)
    client_dir = home / ".postgresql" / "carrel"
    client_dir.mkdir(parents=True)
    (client_dir / ".root.crt.carrel").symlink_to(target)
    (home / ".database-db-shop.env.carrel").symlink_to(target)
    entry = {
        "key": "db/shop",
        "machine": "db",
        "host": "10.200.1.20",
        "port": 5432,
        "database": "shop",
        "role": "shop",
    }
    module.apply_database({"database_ca": authority, "database_clients": [entry]})
    asked = module.database_requests()
    module.apply_database(
        {
            "database_ca": authority,
            "database_clients": [{**entry, "cert": sign(tmp_path, asked["clients"]["db/shop"], "shop")}],
        }
    )
    assert target.read_text() == "kept"
    assert oct(target.stat().st_mode & 0o777) == "0o600"
    assert (client_dir / "root.crt").read_text() == authority
    assert (home / "database-db-shop.env").exists()


def test_a_failed_reload_is_tried_again(guest, tmp_path, monkeypatch):
    module, etc, _, calls = guest
    authority = ca(tmp_path)
    answer = {
        "database_ca": authority,
        "database": {"name": "shop", "rules": [{"role": "shop", "ip": "10.200.1.10"}]},
    }
    real = module.subprocess.run
    monkeypatch.setattr(
        module.subprocess,
        "run",
        lambda args, **kw: (
            SimpleNamespace(returncode=1, stdout="", stderr="")
            if args[:2] == ["systemctl", "reload"]
            else real(args, **kw)
        ),
    )
    module.apply_database(answer)
    assert (etc / "carrel" / ".reload").exists()
    monkeypatch.setattr(module.subprocess, "run", real)
    calls.clear()
    module.apply_database(answer)
    assert ["systemctl", "reload", "postgresql"] in calls
    assert not (etc / "carrel" / ".reload").exists()


def test_a_revoke_ends_the_sessions_it_no_longer_allows(guest, tmp_path):
    module, _, _, calls = guest
    authority = ca(tmp_path)
    rules = [{"role": "shop", "ip": "10.200.1.10"}]
    module.apply_database({"database_ca": authority, "database": {"name": "shop", "rules": rules}})
    ends = [c for c in calls if "pg_terminate_backend" in c[-1]]
    assert len(ends) == 1
    assert ends[0][-1].endswith("not in (('shop', 'shop', '10.200.1.10'))")
    for part in ("not r.rolsuper", "s.client_dn is not null", "a.datname = 'shop'"):
        assert part in ends[0][-1]
    # No rule left: every carrel session ends.
    calls.clear()
    module.apply_database({"database_ca": authority, "database": {"name": "shop", "rules": []}})
    ends = [c for c in calls if "pg_terminate_backend" in c[-1]]
    assert len(ends) == 1 and " not in " not in ends[0][-1]


def test_sessions_are_not_ended_before_postgres_reads_the_revoke(guest, tmp_path, monkeypatch):
    module, etc, _, _ = guest
    authority = ca(tmp_path)
    calls = []

    def run(args, **kw):
        calls.append(args)
        return SimpleNamespace(
            returncode=1 if args[:2] == ["systemctl", "reload"] else 0, stdout="", stderr=""
        )

    monkeypatch.setattr(module.subprocess, "run", run)
    module.apply_database({"database_ca": authority, "database": {"name": "shop", "rules": []}})
    assert (etc / "carrel" / ".reload").exists()
    assert not [c for c in calls if "pg_terminate_backend" in c[-1]]


def test_a_new_ca_asks_for_new_certificates(guest, tmp_path):
    module, _, _, _ = guest
    authority = ca(tmp_path)
    entry = {
        "key": "db/shop",
        "machine": "db",
        "host": "10.200.1.20",
        "port": 5432,
        "database": "shop",
        "role": "shop",
    }
    server = {"name": "shop", "rules": [{"role": "shop", "ip": "10.200.1.10"}]}
    module.apply_database({"database_ca": authority, "database": server, "database_clients": [entry]})
    asked = module.database_requests()
    module.apply_database(
        {
            "database_ca": authority,
            "database": {**server, "cert": sign(tmp_path, asked["server"], "10.200.1.20", days=7)},
            "database_clients": [{**entry, "cert": sign(tmp_path, asked["clients"]["db/shop"], "shop")}],
        }
    )
    assert module.database_requests() == {}
    # The control plane rotates its CA: both certificates are asked for at
    # once, though neither is near its end.
    rotated = ca(tmp_path)
    assert rotated != authority
    module.apply_database({"database_ca": rotated, "database": server, "database_clients": [entry]})
    asked = module.database_requests()
    assert "server" in asked and "db/shop" in asked["clients"]
