"""The release image job prepares the vendor image build-templates.py pins (#1253)."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_the_release_image_uses_the_pinned_vendor_image():
    workflow = (ROOT / ".github/workflows/release-please.yml").read_text()
    templates = (ROOT / "scripts/build-templates.py").read_text()
    url = re.search(r"VENDOR: (\S+)", workflow).group(1)
    sha512 = re.search(r"VENDOR_SHA512: ([0-9a-f]{128})", workflow).group(1)
    name = re.search(r'cache / "(debian-13-genericcloud-[^"]+)"', templates).group(1)
    assert url.endswith("/" + name) and url.rsplit("/", 1)[0] + "/" in templates
    assert f'"{sha512}"' in templates


def load_build_templates(tmp_path, monkeypatch):
    import importlib.util

    path = ROOT / "scripts/build-templates.py"
    spec = importlib.util.spec_from_file_location("build_templates", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "PVE", tmp_path)
    return module


def conf(pve, node, vmid, text):
    path = pve / "nodes" / node / "qemu-server" / f"{vmid}.conf"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if node == "n1":
        local = pve / "qemu-server"
        local.mkdir(exist_ok=True)
        (local / f"{vmid}.conf").write_text(text)


def test_a_rerun_reuses_its_template_and_a_new_image_takes_a_free_vmid(tmp_path, monkeypatch):
    # The first run's development images sit at 9010 and 9011; another node
    # holds 9012 (#1276 review).
    module = load_build_templates(tmp_path, monkeypatch)
    conf(tmp_path, "n1", 9010, "name: carrel-template-debian-13-aaa\ntemplate: 1\n")
    conf(tmp_path, "n1", 9011, "name: carrel-template-ubuntu-24.04-bbb\ntemplate: 1\n")
    conf(tmp_path, "n2", 9012, "name: other\n")
    ct = tmp_path / "nodes" / "n2" / "lxc" / "9013.conf"
    ct.parent.mkdir(parents=True)
    ct.write_text("hostname: ct\n")
    assert module.template_vmid("debian-13-minimal-ccc") == 9014
    conf(tmp_path, "n1", 9014, "name: carrel-template-debian-13-minimal-ccc\ntemplate: 1\n")
    assert module.template_vmid("debian-13-minimal-ccc") == 9014


def test_an_empty_cluster_starts_at_9010(tmp_path, monkeypatch):
    module = load_build_templates(tmp_path, monkeypatch)
    assert module.template_vmid("debian-13-minimal-ccc") == 9010


def test_a_retry_replaces_an_import_that_stopped_part_way(tmp_path, monkeypatch):
    # qm set imported the disk, then a later step failed (#1277).
    module = load_build_templates(tmp_path, monkeypatch)
    partial = "name: carrel-template-debian-13-minimal-ccc\ntags: carrel-template\nscsi0: local-lvm:vm-9010-disk-0\n"
    conf(tmp_path, "n1", 9010, partial)
    assert module.template_vmid("debian-13-minimal-ccc") == 9010
    calls = []

    def run(*args):
        calls.append(args[:2])
        return "{}"

    monkeypatch.setattr(module, "run", run)
    module.build(9010, "debian-13-minimal-ccc", "/tmp/image.qcow2", "local-lvm")
    assert calls[0] == ("qm", "destroy") and ("qm", "create") in calls and calls[-1] == ("qm", "template")


def test_a_vm_someone_else_made_under_the_name_is_refused(tmp_path, monkeypatch):
    module = load_build_templates(tmp_path, monkeypatch)
    conf(tmp_path, "n1", 9010, "name: carrel-template-debian-13-minimal-ccc\n")
    assert module.template_vmid("debian-13-minimal-ccc") == 9011
    monkeypatch.setattr(module, "run", lambda *a: pytest.fail("ran " + " ".join(map(str, a))))
    with pytest.raises(RuntimeError, match="occupied"):
        module.build(9010, "debian-13-minimal-ccc", "/tmp/image.qcow2", "local-lvm")
