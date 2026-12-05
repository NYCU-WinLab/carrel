#!/usr/bin/env bash
# Make the carrel install image (issue #1481): the official Proxmox VE ISO,
# wrapped so that it installs Proxmox VE without a question and then runs
# first-boot.sh, which installs the node side of one pinned carrel release.
#
#   make-install-image.sh --iso proxmox-ve_9.3-1.iso --release v0.40.0
#       [--output carrel-v0.40.0.iso] [--ssh-key root.pub]
#       [--country tw] [--timezone Asia/Taipei] [--keyboard en-us]
#       [--fqdn carrel.home.arpa]
#       [--archive-url URL --archive-sha256 HEX]
#
# Run it on Debian or Proxmox VE with proxmox-auto-install-assistant and
# xorriso installed. The source ISO is not changed.
#
# What the image does on the machine it boots:
#   - The boot menu waits for a key: its first entry says that it erases the
#     disk, and nothing is erased before a person chooses it.
#   - It installs on the machine's first disk (ext4, with an LVM thin pool
#     for guests), takes its address from DHCP and keeps it as a static one.
#   - When the install is done the machine turns itself off: pull the stick
#     and turn it on again.
#   - first-boot.sh gives the host a root password of its own and shows it on
#     the console. --ssh-key adds a public key that signs in as root.
#
# The release is pinned twice: by tag, and by the SHA-256 of its archive,
# read once here from the release's SHA256SUMS. --archive-url and
# --archive-sha256 name another copy of the archive, for a mirror or a build
# that is not released yet.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
iso="" release="" output="" ssh_key="" country=tw timezone=Asia/Taipei keyboard=en-us fqdn=carrel.home.arpa
archive_url="" archive_sha256=""
die() {
	echo "make-install-image.sh: $*" >&2
	exit 1
}

while (($#)); do
	case $1 in
	--iso) iso=$2; shift 2 ;;
	--release) release=$2; shift 2 ;;
	--output) output=$2; shift 2 ;;
	--ssh-key) ssh_key=$2; shift 2 ;;
	--country) country=$2; shift 2 ;;
	--timezone) timezone=$2; shift 2 ;;
	--keyboard) keyboard=$2; shift 2 ;;
	--fqdn) fqdn=$2; shift 2 ;;
	--archive-url) archive_url=$2; shift 2 ;;
	--archive-sha256) archive_sha256=$2; shift 2 ;;
	-h | --help) awk 'NR > 1 && /^#/ {sub(/^# ?/, ""); print; next} NR > 1 {exit}' "$0"; exit 0 ;;
	*) die "unknown argument $1" ;;
	esac
done

[[ -n $iso && -f $iso ]] || die "--iso <the Proxmox VE ISO> is required"
[[ $release =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--release is a release tag, such as v0.40.0"
[[ -z $ssh_key || -f $ssh_key ]] || die "--ssh-key $ssh_key is not a file"
if [[ -n $archive_url && -z $archive_sha256 || -z $archive_url && -n $archive_sha256 ]]; then
	die "--archive-url and --archive-sha256 go together"
fi
for value in "$country" "$timezone" "$keyboard" "$fqdn"; do
	[[ $value =~ ^[A-Za-z0-9._/+-]+$ ]] || die "'$value' holds a character an answer file value cannot"
done
for tool in proxmox-auto-install-assistant xorriso openssl curl; do
	command -v "$tool" >/dev/null || die "$tool is not installed"
done

name=carrel-$release-linux-amd64
if [[ -z $archive_url ]]; then
	base=https://github.com/zyx-tw/carrel/releases/download/$release
	archive_url=$base/$name.tar.gz
	# Exactly the archive's line: a missing or doubled line must not pass.
	archive_sha256=$(curl -fsSL "$base/SHA256SUMS" | awk -v f="$name.tar.gz" '$2 == f {print $1; n++} END {if (n != 1) exit 1}') ||
		die "$release has no SHA256SUMS line for $name.tar.gz"
fi
[[ $archive_sha256 =~ ^[0-9a-f]{64}$ ]] || die "the archive's SHA-256 must be 64 lowercase hex digits"
# The URL is written into first-boot.sh between quotes, through sed.
[[ $archive_url =~ ^https?://[A-Za-z0-9._~:/%+=@-]+$ ]] || die "--archive-url must be a plain http or https URL, with no query"

output=${output:-carrel-$release.iso}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The same fetch and check first-boot.sh makes, made here first: an image
# pinned to an archive that is gone, changed or older than carrel-setup
# would fail on every machine it installs.
curl -fsSL -o "$work/$name.tar.gz" "$archive_url" || die "cannot fetch $archive_url"
echo "$archive_sha256  $work/$name.tar.gz" | sha256sum -c --strict --quiet 2>/dev/null ||
	die "the archive at $archive_url does not match the SHA-256 $archive_sha256"
# Listed to a file: grep -q on a pipe would end tar early, which pipefail reports.
tar -tzf "$work/$name.tar.gz" >"$work/archive.list"
grep -qxF "$name/scripts/carrel-setup.py" "$work/archive.list" ||
	die "$release is older than the install image: its archive has no scripts/carrel-setup.py"
rm -f "$work/$name.tar.gz"

keys=""
if [[ -n $ssh_key ]]; then
	keys="root-ssh-keys = [$(grep -vE '^\s*(#|$)' "$ssh_key" | sed 's/["\\]/\\&/g; s/.*/"&"/' | paste -sd, -)]"
fi
# Nobody learns this password: first-boot.sh replaces it with the host's own.
hash=$(openssl passwd -6 "$(openssl rand -base64 24)")

cat >"$work/answer.toml" <<EOF
[global]
keyboard = "$keyboard"
country = "$country"
fqdn = "$fqdn"
mailto = "root@localhost"
timezone = "$timezone"
root-password-hashed = "$hash"
reboot-mode = "power-off"
$keys

[network]
source = "from-dhcp"

[disk-setup]
filesystem = "ext4"
filter.DEVTYPE = "disk"

[first-boot]
source = "from-iso"
ordering = "fully-up"
EOF
proxmox-auto-install-assistant validate-answer "$work/answer.toml" >/dev/null ||
	die "the answer file did not validate: $(proxmox-auto-install-assistant validate-answer "$work/answer.toml" 2>&1 | tail -n 3)"

sed -e "s|@TAG@|$release|" -e "s|@SHA256@|$archive_sha256|" -e "s|@ARCHIVE_URL@|'$archive_url'|" \
	"$here/first-boot.sh" >"$work/first-boot.sh"
! grep -q '^[a-z_0-9]*=@[A-Z_0-9]*@' "$work/first-boot.sh" || die "first-boot.sh still holds a value to fill in"
chmod 755 "$work/first-boot.sh"

proxmox-auto-install-assistant prepare-iso "$iso" --fetch-from iso --answer-file "$work/answer.toml" \
	--on-first-boot "$work/first-boot.sh" --output "$work/prepared.iso" --tmp "$work" >/dev/null

# The prepared image starts the install by itself after 10 seconds. Make the
# menu wait instead, and say on its first entry what choosing it does.
xorriso -osirrox on -indev "$work/prepared.iso" -extract /boot/grub/grub.cfg "$work/grub.cfg" >/dev/null 2>&1
chmod u+w "$work/grub.cfg"
entry="Install carrel (ERASES the first disk)"
sed -i -e 's/^\( *set timeout\)=10$/\1=-1/' \
	-e "0,/menuentry 'Install Proxmox VE (Automated)'/s//menuentry '$entry'/" "$work/grub.cfg"
if ! grep -q '^ *set timeout=-1$' "$work/grub.cfg" || ! grep -qF "menuentry '$entry'" "$work/grub.cfg"; then
	die "the boot menu of $iso is not the one this script knows: the image would install without asking"
fi
# In place, as the assistant itself changes an image: writing a new image
# with the boot records replayed fails on this ISO's partition table.
xorriso -boot_image any keep -dev "$work/prepared.iso" -map "$work/grub.cfg" /boot/grub/grub.cfg >/dev/null 2>&1 ||
	die "xorriso could not write the boot menu into the image"
mv -f "$work/prepared.iso" "$output"

echo "$output"
echo "  carrel $release, archive sha256 $archive_sha256"
echo "  image sha256 $(sha256sum "$output" | cut -d' ' -f1)"
