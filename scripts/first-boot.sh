#!/bin/bash
# The first boot of a host installed from the carrel install image
# (make-install-image.sh, issue #1481). The Proxmox installer runs it once,
# as root, when the system is fully up. It installs the node side of carrel:
#
#   1. a root password of this host's own, shown on the console
#   2. the pinned release archive, checked against the digest in this file
#   3. the site file, derived from the host (carrel-setup site-file)
#   4. install.sh: the network, CT 100 and CT 101
#
# It stops there: the control plane needs a name and a sign-in, which
# carrel-setup takes. Every step can run again; the console message names
# this file when a step fails. make-install-image.sh fills in the 4 values
# between @ signs.
set -euo pipefail

tag=@TAG@
sha256=@SHA256@
archive_url=@ARCHIVE_URL@
root_password=@ROOT_PASSWORD@ # "random": set one here; "keep": the image's own

log=/var/log/carrel-first-boot.log
home=/usr/local/lib/carrel-install
issue=/etc/issue.d/carrel.issue
exec >>"$log" 2>&1
echo "== $(date -Is) first-boot.sh $tag"

# The console is the only screen this host has: say what is going on there.
say() {
	install -d -m 755 /etc/issue.d
	printf '%s\n' "$@" "" >"$issue"
	agetty --reload || true
}
failed() {
	say "carrel could not finish installing on this machine." \
		"The reason is at the end of $log." \
		"To try again, sign in as root and run: bash $home/first-boot.sh"
}
trap failed ERR

install -d -m 755 "$home"
# The installer deletes its copy after this run, so keep one to run again.
[[ $0 -ef $home/first-boot.sh ]] || install -m 700 "$0" "$home/first-boot.sh"

credential=""
if [[ $root_password == random ]]; then
	# Every host made from one image would share the image's password.
	if [[ ! -f $home/root-password ]]; then
		(umask 077 && head -c 15 /dev/urandom | base32 | tr '[:upper:]' '[:lower:]' | sed 's/.\{6\}/&-/g; s/-$//' >"$home/root-password")
		echo "root:$(cat "$home/root-password")" | chpasswd
	fi
	credential="Sign in here as root with the password $(cat "$home/root-password")"
fi
say "carrel is installing on this machine. This takes a few minutes." "$credential"

name=carrel-$tag-linux-amd64
if [[ ! -x $home/$name/scripts/install.sh ]]; then
	work=$(mktemp -d "$home/fetch.XXXXXX")
	# The network can still be settling at first boot.
	curl -fsSL --retry 10 --retry-delay 6 --retry-all-errors -o "$work/$name.tar.gz" "$archive_url"
	echo "$sha256  $work/$name.tar.gz" | sha256sum -c --strict --quiet
	tar -xzf "$work/$name.tar.gz" -C "$work"
	rm -rf "${home:?}/$name"
	mv "$work/$name" "$home/$name"
	rm -rf "$work"
fi
scripts=$home/$name/scripts

install -d -m 700 /var/lib/carrel/setup
python3 "$scripts/carrel-setup.py" site-file >/var/lib/carrel/setup/cluster.json
[[ -f /root/.ssh/carrel-admin ]] || ssh-keygen -q -t ed25519 -N '' -C carrel-admin -f /root/.ssh/carrel-admin
"$scripts/install.sh" --site /var/lib/carrel/setup/cluster.json --admin-key /root/.ssh/carrel-admin.pub

install -d -m 755 /etc/carrel
printf '{"release": "%s", "scripts": "%s"}\n' "$tag" "$scripts" >/etc/carrel/install.json
printf '#!/bin/sh\nexec python3 %s/carrel-setup.py "$@"\n' "$scripts" >/usr/local/sbin/carrel-setup
chmod 755 /usr/local/sbin/carrel-setup

address=$(python3 -c 'import json; print(json.load(open("/etc/carrel/site.json"))["nodes"][0]["address"])')
say "carrel $tag is installed on this machine, at $address." \
	"$credential" \
	"Next: run carrel-setup. It asks for the name and the sign-in of this site."
echo "== $(date -Is) first-boot.sh done"
