"""The release image job prepares the vendor image build-templates.py pins (#1253)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_the_release_image_uses_the_pinned_vendor_image():
    workflow = (ROOT / ".github/workflows/release-please.yml").read_text()
    templates = (ROOT / "scripts/build-templates.py").read_text()
    url = re.search(r"VENDOR: (\S+)", workflow).group(1)
    sha512 = re.search(r"VENDOR_SHA512: ([0-9a-f]{128})", workflow).group(1)
    name = re.search(r'cache / "(debian-13-genericcloud-[^"]+)"', templates).group(1)
    assert url.endswith("/" + name) and url.rsplit("/", 1)[0] + "/" in templates
    assert f'"{sha512}"' in templates
