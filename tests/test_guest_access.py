"""The guest sshd helper prints Carrel's answer, a recent cached one in an outage, or nothing."""

import importlib.util
import io
import json
import os
import time
import urllib.error
from pathlib import Path

import pytest

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIabc carrel:alice"


def load(tmp_path, monkeypatch):
    path = Path(__file__).parents[1] / "scripts" / "guest-access.py"
    spec = importlib.util.spec_from_file_location("guest_access", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    config = tmp_path / "guest.json"
    config.write_text(json.dumps({"vmid": 7, "token": "t", "report_base": "http://10.1.1.1:8080"}))
    module.CONFIG = config
    module.CACHE = tmp_path / "state" / "guest-access.json"
    module.CACHE_OWNER = os.getuid()
    return module


class Reply(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def serve(monkeypatch, result, seen=None):
    def urlopen(request, timeout):
        if seen is not None:
            seen.append((request.full_url, json.loads(request.data), timeout))
        if isinstance(result, Exception):
            raise result
        return Reply(result if isinstance(result, bytes) else json.dumps(result).encode())

    monkeypatch.setattr("urllib.request.urlopen", urlopen)


def run(module, capsys, what, user="user"):
    code = module.main(["guest-access.py", what, user])
    return code, capsys.readouterr().out


GOOD = {"ok": True, "principals": ["alice", "project:demo"], "keys": KEY + "\n"}


def test_normal_answer(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    seen = []
    serve(monkeypatch, GOOD, seen)
    assert run(module, capsys, "principals") == (0, "alice\nproject:demo\n")
    assert run(module, capsys, "keys") == (0, KEY + "\n")
    assert seen[0] == ("http://10.1.1.1:8080/internal/guest-access", {"vmid": 7, "token": "t"}, 5)


def test_outage_inside_the_cache_window(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, GOOD)
    run(module, capsys, "keys")
    serve(monkeypatch, urllib.error.URLError("down"))
    assert run(module, capsys, "keys") == (0, KEY + "\n")
    assert run(module, capsys, "principals") == (0, "alice\nproject:demo\n")


def test_outage_after_the_cache_window(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, GOOD)
    run(module, capsys, "keys")
    data = json.loads(module.CACHE.read_text())
    data["at"] = time.time() - module.MAX_AGE - 5
    module.CACHE.write_text(json.dumps(data))
    serve(monkeypatch, urllib.error.URLError("down"))
    assert run(module, capsys, "keys") == (0, "")
    assert run(module, capsys, "principals") == (0, "")


def test_a_refused_guest_gets_nothing_and_loses_the_cache(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, GOOD)
    run(module, capsys, "keys")
    serve(monkeypatch, urllib.error.HTTPError("u", 403, "no", {}, None))
    assert run(module, capsys, "keys") == (0, "")
    assert not module.CACHE.exists()


def test_a_server_fault_uses_the_cache(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, GOOD)
    run(module, capsys, "keys")
    serve(monkeypatch, urllib.error.HTTPError("u", 500, "boom", {}, None))
    assert run(module, capsys, "keys") == (0, KEY + "\n")


@pytest.mark.parametrize(
    "bad",
    [
        {"principals": ["alice"], "keys": 'command="id" ' + KEY + "\n"},
        {"principals": ["alice"], "keys": KEY + "\nnot a key\n"},
        {"principals": ["Alice"], "keys": KEY + "\n"},
        {"principals": ["alice\nroot"], "keys": KEY + "\n"},
        {"principals": "alice", "keys": KEY + "\n"},
        {"principals": ["alice"], "keys": None},
        [],
        b"not json",
    ],
)
def test_a_malformed_answer_prints_nothing(tmp_path, monkeypatch, capsys, bad):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, bad)
    assert run(module, capsys, "keys") == (0, "")
    assert run(module, capsys, "principals") == (0, "")
    assert not module.CACHE.exists()


@pytest.mark.parametrize("user", ["Root", "a b", "../x", "", "x" * 40, "a\nb"])
def test_a_bad_user_name_is_refused_without_a_call(tmp_path, monkeypatch, capsys, user):
    module = load(tmp_path, monkeypatch)
    seen = []
    serve(monkeypatch, GOOD, seen)
    assert run(module, capsys, "keys", user) == (1, "")
    assert seen == []


def test_a_cache_others_can_write_is_ignored(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, GOOD)
    run(module, capsys, "keys")
    module.CACHE.chmod(0o666)
    serve(monkeypatch, urllib.error.URLError("down"))
    assert run(module, capsys, "keys") == (0, "")


def test_a_cache_of_another_owner_is_ignored(tmp_path, monkeypatch, capsys):
    module = load(tmp_path, monkeypatch)
    serve(monkeypatch, GOOD)
    run(module, capsys, "keys")
    module.CACHE_OWNER = os.getuid() + 1
    serve(monkeypatch, urllib.error.URLError("down"))
    assert run(module, capsys, "keys") == (0, "")
