"""scripts/jump-access.py: the jump host's login-time check against a fake control plane (issue #1393)."""

import importlib.util
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"
GOOD = (
    'restrict,port-forwarding,command="/usr/sbin/nologin",permitopen="10.200.1.10:22" ssh-ed25519 '
    + KEY
    + "\n"
)
PORTED = (
    'restrict,port-forwarding,command="/usr/sbin/nologin",permitopen="10.200.1.10:8080" ssh-ed25519 '
    + KEY
    + "\n"
)
OUTSIDE = (
    'restrict,port-forwarding,command="/usr/sbin/nologin",permitopen="192.168.1.10:22" ssh-ed25519 '
    + KEY
    + "\n"
)
CERT = (
    'cert-authority,principals="alice",restrict,port-forwarding,command="/usr/sbin/nologin",'
    'permitopen="10.200.1.10:22" ssh-ed25519 ' + KEY + "\n"
)
CERT_PORT = CERT.replace(":22", ":8080")
TOKEN = "s3cret"


@pytest.fixture
def access(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("jump_access", ROOT / "scripts" / "jump-access.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    state = {"status": 200, "body": GOOD, "calls": [], "down": False}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers["Content-Length"])
            state["calls"].append((self.headers["Authorization"], self.rfile.read(n)))
            self.send_response(state["status"])
            self.end_headers()
            self.wfile.write(state["body"].encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = tmp_path / "url"
    token = tmp_path / "token"
    url.write_text(f"http://127.0.0.1:{server.server_port}/internal/jump-access\n")
    token.write_text(TOKEN + "\n")
    for f in (url, token):
        f.chmod(0o600)
    monkeypatch.setattr(mod, "URL_FILE", url)
    monkeypatch.setattr(mod, "TOKEN_FILE", token)
    monkeypatch.setattr(mod, "CACHE", tmp_path / "cache")
    mod.state = state
    mod.server = server
    mod.url_file = url
    yield mod
    server.shutdown()
    server.server_close()


def age(mod, seconds):
    for f in mod.CACHE.iterdir():
        t = f.stat().st_mtime - seconds
        os.utime(f, (t, t))


def stop(mod):
    """The control plane goes away: its port refuses connections."""
    mod.server.shutdown()
    mod.server.server_close()


def test_normal_answer_is_printed_with_the_token(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    auth, body = access.state["calls"][0]
    assert auth == "Bearer " + TOKEN
    assert b'"user": "jump"' in body


def test_certificate_answer(access):
    access.state["body"] = CERT
    assert access.answer("ca", "ssh-ed25519-cert-v01@openssh.com", KEY) == CERT


def test_empty_answer_is_printed_as_nothing_and_clears_the_cache(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    access.state["body"] = ""
    assert access.answer("jump", "ssh-ed25519", KEY) == ""
    stop(access)
    assert access.answer("jump", "ssh-ed25519", KEY) == ""


def test_empty_answer_for_an_unknown_key_leaves_no_cache_file(access):
    access.state["body"] = ""
    for i in range(3):
        assert access.answer("jump", "ssh-ed25519", KEY[:-1] + "ABC"[i]) == ""
    assert not access.CACHE.exists() or not list(access.CACHE.iterdir())


def test_empty_answer_removes_the_cache_file(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    assert len(list(access.CACHE.iterdir())) == 1
    access.state["body"] = ""
    assert access.answer("jump", "ssh-ed25519", KEY) == ""
    assert not list(access.CACHE.iterdir())


def test_store_prunes_entries_older_than_max_age(access):
    access.CACHE.mkdir()
    old = access.CACHE / "old"
    old.write_text(GOOD)
    t = old.stat().st_mtime - access.MAX_AGE - 1
    os.utime(old, (t, t))
    fresh = access.CACHE / "fresh"
    fresh.write_text(GOOD)
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    names = {f.name for f in access.CACHE.iterdir()}
    assert "old" not in names and "fresh" in names and len(names) == 2


def test_cap_stops_new_cache_files(access, monkeypatch):
    monkeypatch.setattr(access, "MAX_ENTRIES", 2)
    access.state["body"] = CERT
    for blob in (KEY, KEY + "A", KEY + "B"):
        assert access.answer("ca", "ssh-ed25519-cert-v01@openssh.com", blob) == CERT
    assert len(list(access.CACHE.iterdir())) == 2
    # an existing entry is still refreshed when the cache is full
    first = access.cache_path("ca", "ssh-ed25519-cert-v01@openssh.com", KEY)
    t = first.stat().st_mtime - 60
    os.utime(first, (t, t))
    access.answer("ca", "ssh-ed25519-cert-v01@openssh.com", KEY)
    assert first.stat().st_mtime > t


def test_cap_frees_room_once_old_entries_are_pruned(access, monkeypatch):
    monkeypatch.setattr(access, "MAX_ENTRIES", 1)
    access.answer("jump", "ssh-ed25519", KEY)
    age(access, access.MAX_AGE + 1)
    access.answer("jump", "ssh-ed25519", KEY + "A")
    assert [f.name for f in access.CACHE.iterdir()] == [
        access.cache_path("jump", "ssh-ed25519", KEY + "A").name
    ]


def test_outage_inside_the_cache_window_uses_the_last_good_answer(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    stop(access)
    age(access, access.MAX_AGE - 60)
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD


def test_outage_after_the_cache_window_prints_nothing(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    stop(access)
    age(access, access.MAX_AGE + 60)
    assert access.answer("jump", "ssh-ed25519", KEY) == ""


def test_outage_for_a_key_never_seen_prints_nothing(access):
    stop(access)
    assert access.answer("jump", "ssh-ed25519", KEY) == ""


def test_error_status_falls_back_to_the_cache(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    access.state["status"] = 503
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    access.state["status"] = 403
    access.state["body"] = '{"ok":false}'
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD


@pytest.mark.parametrize("body", ["garbage\n", GOOD.rstrip("\n"), GOOD + "extra\n", "\xe9\n", '{"ok":true}'])
def test_malformed_answer_prints_nothing(access, body):
    access.state["body"] = body
    assert access.answer("jump", "ssh-ed25519", KEY) == ""
    assert not access.CACHE.exists() or not list(access.CACHE.iterdir())


def test_malformed_answer_does_not_replace_the_cache(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    access.state["body"] = "garbage\n"
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD


@pytest.mark.parametrize("body", [OUTSIDE, GOOD + OUTSIDE])
def test_line_outside_the_allowed_targets_prints_nothing(access, body):
    access.state["body"] = body
    assert access.answer("jump", "ssh-ed25519", KEY) == ""


def test_declared_port_is_allowed_for_keys_but_not_for_certificates(access):
    access.state["body"] = PORTED
    assert access.answer("jump", "ssh-ed25519", KEY) == PORTED
    access.state["body"] = CERT_PORT
    assert access.answer("ca", "ssh-ed25519-cert-v01@openssh.com", KEY) == ""


def test_user_must_match_the_line_shape(access):
    access.state["body"] = CERT
    assert access.answer("jump", "ssh-ed25519", KEY) == ""
    access.state["body"] = GOOD
    assert access.answer("ca", "ssh-ed25519-cert-v01@openssh.com", KEY) == ""


def test_bad_arguments_never_reach_the_control_plane(access):
    assert access.answer("root", "ssh-ed25519", KEY) == ""
    assert access.answer("jump", 'x"', KEY) == ""
    assert access.answer("jump", "ssh-ed25519", 'a"b') == ""
    assert access.state["calls"] == []


def test_writable_token_file_is_refused(access):
    access.TOKEN_FILE.chmod(0o666)
    assert access.answer("jump", "ssh-ed25519", KEY) == ""
    assert access.state["calls"] == []


def test_missing_settings_print_nothing(access):
    access.url_file.unlink()
    assert access.answer("jump", "ssh-ed25519", KEY) == ""


def test_group_writable_cache_entry_is_ignored(access):
    assert access.answer("jump", "ssh-ed25519", KEY) == GOOD
    stop(access)
    for f in access.CACHE.iterdir():
        f.chmod(0o666)
    assert access.answer("jump", "ssh-ed25519", KEY) == ""
