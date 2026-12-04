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


def done(name, vmid, storage="local-lvm"):
    return f"name: carrel-template-{name}\ntags: carrel-template\ntemplate: 1\nscsi0: {storage}:base-{vmid}-disk-0\n"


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
    conf(tmp_path, "n1", 9010, done("debian-13-aaa", 9010))
    conf(tmp_path, "n1", 9011, done("ubuntu-24.04-bbb", 9011))
    conf(tmp_path, "n2", 9012, "name: other\n")
    ct = tmp_path / "nodes" / "n2" / "lxc" / "9013.conf"
    ct.parent.mkdir(parents=True)
    ct.write_text("hostname: ct\n")
    assert module.template_vmid("debian-13-minimal-ccc", "local-lvm") == 9014
    conf(tmp_path, "n1", 9014, done("debian-13-minimal-ccc", 9014))
    assert module.template_vmid("debian-13-minimal-ccc", "local-lvm") == 9014
    # On another storage the template is not this one: a fresh VMID.
    assert module.template_vmid("debian-13-minimal-ccc", "new-zfs") == 9015


def test_an_empty_cluster_starts_at_9010(tmp_path, monkeypatch):
    module = load_build_templates(tmp_path, monkeypatch)
    assert module.template_vmid("debian-13-minimal-ccc", "local-lvm") == 9010


def test_a_retry_replaces_an_import_that_stopped_part_way(tmp_path, monkeypatch):
    # qm set imported the disk, then a later step failed (#1277).
    module = load_build_templates(tmp_path, monkeypatch)
    partial = "name: carrel-template-debian-13-minimal-ccc\ntags: carrel-template\nscsi0: local-lvm:vm-9010-disk-0\n"
    conf(tmp_path, "n1", 9010, partial)
    assert module.template_vmid("debian-13-minimal-ccc", "local-lvm") == 9010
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
    assert module.template_vmid("debian-13-minimal-ccc", "local-lvm") == 9011
    monkeypatch.setattr(module, "run", lambda *a: pytest.fail("ran " + " ".join(map(str, a))))
    with pytest.raises(RuntimeError, match="occupied"):
        module.build(9010, "debian-13-minimal-ccc", "/tmp/image.qcow2", "local-lvm")


def test_a_snapshot_section_never_makes_a_tenant_vm_look_like_an_import(tmp_path, monkeypatch):
    # A snapshot keeps old settings in the same file (#1277 review).
    module = load_build_templates(tmp_path, monkeypatch)
    snap = "\n[before]\nname: carrel-template-debian-13-minimal-ccc\ntags: carrel-template\n"
    conf(tmp_path, "n1", 9010, "name: customer-db\ntags: carrel;tenant-1\n" + snap)
    conf(tmp_path, "n1", 10100, "name: customer-db\ntags: carrel;tenant-1\n" + snap)
    assert module.template_vmid("debian-13-minimal-ccc", "local-lvm") == 9011
    monkeypatch.setattr(module, "run", lambda *a: pytest.fail("ran " + " ".join(map(str, a))))
    for vmid in (9010, 10100):
        with pytest.raises(RuntimeError, match="occupied"):
            module.build(vmid, "debian-13-minimal-ccc", "/tmp/image.qcow2", "local-lvm")


def test_a_template_whose_conversion_has_not_finished_is_left_alone(tmp_path, monkeypatch):
    # qm template writes template: 1 before the disk becomes a base volume,
    # and a PVE worker may still finish it (#1303 review).
    module = load_build_templates(tmp_path, monkeypatch)
    text = "name: carrel-template-debian-13-minimal-ccc\ntags: carrel-template\ntemplate: 1\nscsi0: local-lvm:vm-9010-disk-0\n"
    conf(tmp_path, "n1", 9010, text)
    assert module.state(text, "debian-13-minimal-ccc", "local-lvm") == "converting"
    assert (
        module.state(done("debian-13-minimal-ccc", 9010, "old"), "debian-13-minimal-ccc", "local-lvm") is None
    )
    monkeypatch.setattr(module, "run", lambda *a: pytest.fail("ran " + " ".join(map(str, a))))
    with pytest.raises(RuntimeError, match="no base disk yet"):
        module.build(9010, "debian-13-minimal-ccc", "/tmp/image.qcow2", "local-lvm")
