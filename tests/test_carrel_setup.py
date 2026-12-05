"""carrel-setup derives the site file and config.json of a host installed from the install image (#1481)."""

import importlib.util
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
OWN = {
    "origin": "https://carrel.example.org",
    "issuer": "https://sso.example.org/realms/lab",
    "admin_group": "carrel-admin",
    "member_group": "carrel-member",
}


def load():
    spec = importlib.util.spec_from_file_location("carrel_setup", ROOT / "scripts" / "carrel-setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_site_file_is_one_host_with_no_public_address():
    site = load().site_file("pve1", "192.168.1.20")
    assert site == {
        "site": "lab",
        "storage": "local-lvm",
        "underlay_interface": "vmbr0",
        "nodes": [{"name": "pve1", "address": "192.168.1.20"}],
        "exit_nodes": ["pve1"],
        "ssh_jump": True,
    }
    assert "public" not in site


def test_config_takes_the_domain_from_the_origin():
    module = load()
    config = module.control_config(module.site_file("pve1", "192.168.1.20"), dict(OWN))
    assert config["domain"] == "example.org"
    assert config["site"] == "lab"
    assert config["ssh_jump"] is True
    assert "public_address" not in config
    assert config["nodes"] == [{"name": "pve1", "target": "pve1"}]
    assert config["oidc"] == {"admin_groups": ["carrel-admin"], "member_groups": ["carrel-member"]}
    assert "cloudflare_token" not in config


def test_config_carries_the_client_and_the_dns_provider():
    module = load()
    values = dict(OWN, client_id="carrel-lab", audience="carrel-lab", cloudflare_zone="example.org", cloudflare_token="t")
    config = module.control_config(module.site_file("pve1", "192.168.1.20"), values)
    assert config["oidc"]["client_id"] == "carrel-lab"
    assert config["oidc"]["audience"] == "carrel-lab"
    assert (config["cloudflare_zone"], config["cloudflare_token"]) == ("example.org", "t")


@pytest.mark.parametrize(
    "change",
    [
        {"origin": "http://carrel.example.org"},
        {"origin": "https://carrel.example.org/mcp"},
        {"origin": "https://carrel.example.org:8443"},
        {"origin": "https://example"},
        {"domain": "other.org"},
        {"cloudflare_zone": "example.org"},
    ],
)
def test_config_refuses_what_carrel_would_refuse(change):
    module = load()
    with pytest.raises(SystemExit):
        module.control_config(module.site_file("pve1", "192.168.1.20"), dict(OWN, **change))


def test_the_two_sets_are_told_apart():
    module = load()
    assert module.missing(dict(OWN)) == ([], [])
    assert module.missing({"origin": OWN["origin"]}) == ([], ["issuer", "admin_group", "member_group"])
    assert module.missing({k: v for k, v in OWN.items() if k != "origin"}) == (["origin"], [])


def test_a_missing_set_names_the_main_site():
    result = subprocess.run(
        ["python3", str(ROOT / "scripts" / "carrel-setup.py"), "--origin", OWN["origin"]],
        capture_output=True,
        text=True,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode != 0
    assert "--issuer, --admin-group, --member-group missing" in result.stderr
    assert "main site" in result.stderr


def test_first_boot_values_are_all_filled_in():
    template = (ROOT / "scripts" / "first-boot.sh").read_text()
    holes = set(re.findall(r"^[a-z_0-9]+=@([A-Z_0-9]+)@", template, flags=re.M))
    assert holes == {"TAG", "SHA256", "ARCHIVE_URL"}
    maker = (ROOT / "scripts" / "make-install-image.sh").read_text()
    for hole in holes:
        assert f"@{hole}@" in maker
