# Operator handbook

For anyone who runs a carrel site: install it, upgrade it, back it up and configure it. Start with
[Minimal install](#minimal-install); the sections after it are the reference. WinLab's own values
are in [B09](#b09).

## Minimal install

One Proxmox host becomes a site with a working MCP endpoint. Each step ends with a check and the
output it should print. Do not go on until the check passes.

You need:

- A Proxmox VE host and a root shell on it.
- Guest storage on that host: a ZFS pool, or an LVM thin pool (`local-lvm`, what the Proxmox
  installer makes on a disk without ZFS).
- A public IPv4 address for the host, with its gateway and VLAN.
- A DNS name for carrel, such as `carrel.example.org`, in a zone you control.
- An OpenID Connect issuer (such as Keycloak) whose tokens carry a `groups` claim.
- Your SSH public key, in a file such as `admin.pub`.

### 1. Get the release

```sh
tag=v0.30.0
base=https://github.com/zyx-tw/carrel/releases/download/$tag
curl -fsSLO $base/carrel-$tag-linux-amd64.tar.gz
curl -fsSLO $base/SHA256SUMS
sha256sum -c SHA256SUMS
tar xzf carrel-$tag-linux-amd64.tar.gz
```

Check: `sha256sum -c` prints `carrel-v0.30.0-linux-amd64.tar.gz: OK`.

### 2. Write the 2 files

```sh
raw=https://raw.githubusercontent.com/zyx-tw/carrel/$tag/sites/example
curl -fsSLO $raw/cluster.json
curl -fsSLO $raw/config.json
```

Replace each value with your own. [`sites/example/README.md`](../sites/example/README.md) says what
each key is. `cluster.json` describes the host and its network; `config.json` is the control
plane's configuration.

Check:

```sh
carrel-$tag-linux-amd64/dist/carrel -check-config -config config.json
```

It prints `{"configuration":"ok"}`. Anything else names the key to fix.

### 3. Name and certificate

Carrel needs a certificate for its own name. Pick one:

- Let carrel do it: add `cloudflare_zone` and `cloudflare_token` to `config.json`. Carrel writes
  the DNS record and gets the certificate through DNS-01.
- Do it yourself: point the name at the public address (on a site with
  [no public address](../sites/example/README.md#no-public-address), at the first exit node's
  underlay address, in your own DNS), and after step 4 place a certificate
  (from any certificate authority) as `fullchain.pem` and `privkey.pem` under
  `/var/lib/carrel/certificates/live/_origin/` in CT 100 (owner `carrel`, mode 0600 for the key).

The details are under step 4 of [Install a site](#install-a-site).

Check: `getent hosts carrel.example.org` prints the public address. With Cloudflare, run this
check after step 4.

### 4. Install

First a dry run, which prints each change and makes none:

```sh
CARREL_DRY_RUN=1 carrel-$tag-linux-amd64/scripts/install.sh --site cluster.json \
  --admin-key admin.pub --release $tag --config config.json
```

Check: the last line is `install.sh: <host> is installed.`

Then the same command without `CARREL_DRY_RUN=1`. It sets up the network, creates the control
plane container (CT 100) and the gateway container (CT 101), imports the default VM image that the
release carries (checked against `debian-13-minimal.SHA256SUMS`), writes `config.json` into CT 100
and installs the release.

Check: run the same command again. Its last 2 lines are:

```
{"version": "0.30.0", "unchanged": true}
install.sh: <host> is installed.
```

Running it again is always safe: it repairs what is missing and leaves a healthy site alone.

### 5. Reach it

With a DNS provider, carrel gets its certificate and writes its address record within about a
minute of the install. Until then the check cannot connect.

Check:

```sh
curl -s https://carrel.example.org/healthz
```

It prints `{"modified":false,"release":true,"revision":"...","service":"carrel","status":"ok","version":"0.30.0"}`.

Check that the MCP endpoint asks for sign-in:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://carrel.example.org/mcp
```

It prints `401`.

### 6. Connect an agent

```sh
claude mcp add --transport http carrel https://carrel.example.org/mcp
```

Sign in through your issuer when the client asks. Any MCP client that supports OAuth works the
same way.

Check: ask the agent to run `whoami`. It answers with your username; a member of
`oidc.admin_groups` is an admin.

### Next

- More nodes: [Install a site](#install-a-site), `install.sh --join`.
- Upgrades: [Upgrade and rollback](#upgrade-and-rollback).
- Optional features stay off: [Turn a feature on](#turn-a-feature-on) says how to add each one.
- A blank machine and no shell: [Install from a stick](#install-from-a-stick).

## Install from a stick

A stick installs Proxmox VE and the node side of carrel on a blank machine, with no shell. It suits
one host on a network that has DHCP and reaches the internet, with no public address. The steps
of [Minimal install](#minimal-install) up to its step 4 are done by the stick; the name and the
sign-in are given afterwards with one command.

### 1. Make the image

On a Debian or Proxmox VE host with `proxmox-auto-install-assistant` and `xorriso`:

```sh
tag=v0.40.0
curl -fsSLO https://enterprise.proxmox.com/iso/proxmox-ve_9.3-1.iso
scripts/make-install-image.sh --iso proxmox-ve_9.3-1.iso --release $tag
```

Check: it prints `carrel-v0.40.0.iso`, the SHA-256 of the release archive the image is pinned to and
the SHA-256 of the image. Check the Proxmox ISO against
[its published checksum](https://enterprise.proxmox.com/iso/SHA256SUMS) first.

Write the image to a stick of 2 GB or more (`dd`, or any tool that writes an ISO image).
`--ssh-key root.pub` adds a public key that signs in as root; `--country`, `--timezone`,
`--keyboard` and `--fqdn` set what the Proxmox installer would ask.

### 2. Boot the machine from the stick

The boot menu waits. Its first entry is `Install carrel (ERASES the first disk)`: nothing is erased
until someone chooses it. The other entries are the Proxmox installers, unchanged.

The install asks nothing:

- It uses the first disk of the machine (ext4, with the LVM thin pool `local-lvm` for guests) and
  leaves other disks alone.
- It takes the address from DHCP and keeps it as a static one. Reserve that address for the machine
  on the DHCP server, so no other device is given it later.

When the install is done the machine turns itself off. Pull the stick and turn the machine on.

### 3. Wait for the console message

On its first start the machine runs `first-boot.sh`: it sets a root password of this machine's own,
fetches the pinned release, checks its digest, derives the site file from the host and runs
`install.sh` for the network, CT 100 and CT 101.

Check: the console shows

```
carrel v0.40.0 is installed on this machine, at 192.168.1.20.
Sign in here as root with the password <4 groups of 6 letters and digits>
Next: run carrel-setup. It asks for the name and the sign-in of this site.
```

If it says that carrel could not finish installing, the reason is at the end of
`/var/log/carrel-first-boot.log`, and the message names the command that runs the step again.

### 4. Give the name and the sign-in

Sign in on the console, or over SSH, and run `carrel-setup`. It takes 2 sets of values:

- The name: `--origin`, and how its certificate comes: `--certificate` and `--key` for a pair you
  place, or `--cloudflare-zone` and `--cloudflare-token-file` for a zone carrel gets one from.
- The sign-in: `--issuer`, `--admin-group` and `--member-group`, with `--client-id` and `--audience`
  when the issuer's client is not called `carrel-mcp`.

```sh
carrel-setup --origin https://carrel.example.org \
  --certificate fullchain.pem --key privkey.pem \
  --issuer https://sso.example.org/realms/lab \
  --admin-group carrel-admin --member-group carrel-member
```

Run on the console with a value left out, it asks for it. The issuer needs a client whose
callback is `<origin>/oauth/callback` (see [Identity provider](#identity-provider)). A set left
out is meant to come from the main site (PLAN 8.4, Federation), which does not exist yet, so today
both sets are required.

Check: it prints the answer of `/healthz`, then the DNS record to add and the line that connects
an agent:

```
{"modified":false,"release":true,"revision":"...","service":"carrel","status":"ok","version":"0.40.0"}
Point carrel.example.org at 192.168.1.20 in your DNS, then connect an agent:
  claude mcp add --transport http carrel https://carrel.example.org/mcp
```

Then continue with step 6 of [Minimal install](#minimal-install).

## Turn a feature on

A minimal install runs the core alone. Each row below is one optional feature: the setting that
switches it on, what to run after it, what it needs from outside carrel and how to check it. While
a feature is off, `catalog_get` says so with a reason and a `turn_on` that names its row here:
site features under `sites[].features`, control plane features under `control_plane`.

What to run is one of 2 things:

- After a `config.json` edit: on the first exit node, check the file with
  `pct exec 100 -- /usr/local/bin/carrel -check-config -config /etc/carrel/config.json`, then
  `pct exec 100 -- systemctl restart carrel`. An unknown key stops carrel, so check first.
- After a site file edit: `scripts/deploy-go.py --host root@<first exit node> --release vX.Y.Z`
  from a workstation. It runs `configure-nodes.py` on every node, even on a healthy release.
  `install.sh` again does not: it changes nothing on a healthy host.

| Feature | Setting | Then run | Needs from outside carrel | Check |
| --- | --- | --- | --- | --- |
| DNS provider and ACME | `cloudflare_zone` and `cloudflare_token` in `config.json`, both or neither | Restart carrel | A Cloudflare zone that holds `domain`, and a token that edits its DNS | `sites[].features.site_names` is available, and the log has no `dns_provider_off` |
| Public entry | `public` in the site file and `public_address` in `config.json`: ports, public addresses and domains for members. Without them the site answers only on the first exit node's underlay address (see [No public address](../sites/example/README.md#no-public-address)). `no_gateway` in both files turns the gateway off | `deploy-go.py --host`, then restart carrel | A public IPv4 address with its gateway and VLAN; for names, the DNS provider or a placed certificate | `sites[].features.public_entry` and `sites[].features.domains` are available, and `curl https://<name>/healthz` answers |
| Agent certificates | `agent_identity` in the site file | The steps in [Certificate sign-in](#certificate-sign-in) | A step-ca with a JWK provisioner for the agents | `control_plane.agent_certificates` is available, and `node_list` shows `certificate_expires` per node |
| Control plane backup host | `backup_target` in the site file | `deploy-go.py --host`, then the forced command on the host (see [Install a site](#install-a-site)) | A host outside the cluster that takes SSH | `control_plane.backup_host` is available, and `pct exec 100 -- systemctl start carrel-backup.service` logs `backup_complete` |
| Freeze | The release's `freeze.tar.gz` under `plugins` in the site file, and `/etc/carrel/plugins/freeze.env` on each node | `scripts/configure-freeze-plugin.py` on each node, then `deploy-go.py --host` (see [The freeze plugin](#the-freeze-plugin)) | A PVE storage for backups, shared on a cluster; a Proxmox Backup Server also verifies them | `sites[].features.machine_freeze` is available |
| NetBox | `netbox` in `config.json`, with `"enabled": true` | Restart carrel | NetBox 4.5 or later with the cluster, the owner and the `vmid` custom field (see [NetBox sync](#netbox-sync)) | `control_plane.netbox` is available, and `machine_get` shows `netbox.last_synced` |
| Telemetry | `telemetry_url`, and `telemetry_token_file` for a collector that needs a token, in `config.json` | Restart carrel | An OTLP/HTTP collector (see [Telemetry](#telemetry)) | `control_plane.telemetry` is available, and the collector receives `service.name=carrel` |
| Lab SSH user CA | `ssh_user_ca` in `config.json` | Restart carrel; a VM made before the CA takes it from `machine_reset_access` | A user CA that signs your members' keys (see [Lab SSH CA](#lab-ssh-ca)) | `control_plane.ssh_user_ca` is available, and a new machine's `machine_get` shows `ssh_user_ca` |
| Portal keys | `portal_keys_url` and `portal_keys_token_file` in `config.json` | Restart carrel | A portal that serves members' SSH keys (see [Keys from the portal](#keys-from-the-portal)) | `control_plane.portal_keys` is available, and a machine made with no key trusts the member's portal key |
| Alumni schedule | `keycloak_url`, `keycloak_realm`, `keycloak_client_id` and `keycloak_client_secret_file` in `config.json` | Restart carrel | A confidential Keycloak client with the `view-users` role (see [Lab SSH CA](#lab-ssh-ca)) | `control_plane.alumni_schedule` is available, and the log has no `alumni_check_unknown` |
| IPv6 | `ipv6` in the site file and `ipv6_prefix` in `config.json`, the same prefix | `deploy-go.py --host`, then restart carrel | A routed IPv6 prefix (/32 to /52) and a WireGuard peer that routes it | `sites[].features.ipv6` is available, and `machine_create` with `ipv6=true` works |
| Client VPN | On with the public address (the Public entry row) | Nothing | UDP 31001 to 31254 open to the public address upstream | `vpn_client_add` returns a config, and a client completes a handshake |
| Services | `service_hosts` in `config.json` | Restart carrel | A service host VM that runs `carrel-svcd` | `sites[].features.services` is available, and `service_deploy` reaches `deployed` |

## Templates and node configuration

Prepared VM templates move operating-system updates and base-package installation out of the member
creation path. On the sandbox, use `scripts/prepare-template.py` with a verified vendor qcow2 and its
SHA-256. Select `debian-13-minimal` for the minimal environment, or `debian-13` / `ubuntu-24.04`
for the development environment with the verified official Node.js archive. Preparation discovers
the actual ext4 root partition, preserves its numbering, retains security updates, removes machine
identity and SSH keys, and emits a hashed manifest. Copy the prepared image/manifest to the node,
then run `scripts/build-templates.py --prepared-dir <directory> --image debian-13-minimal --vmid-base <fresh-id>` there.
Repeat `--image` to import several images; omitting it retains the two-development-image workflow.
Allow at least 6 GiB of free image workspace plus space for the libguestfs appliance cache.
The script keeps libguestfs scratch files and its appliance cache in `<output-dir>/.guestfs`, so a
small shared tmpfs `/tmp` cannot fill halfway, and stops at once when the output directory has less
than 6 GiB free. It also stops with the fix when the host kernel is root-only (set `SUPERMIN_KERNEL`
to a readable copy). Before apt runs it checks that the appliance resolves the Debian mirror; when
`passt` gets no DHCP lease it retries with a task-local shim that selects libguestfs's SLIRP
fallback, without replacing the shared installation or resolver.
APT index failures abort preparation; a failed candidate must not be activated.
After verifying the candidates, pass their generated `templates.json` to
`scripts/deploy-go.py --artifacts <sandbox-built-directory> --templates <directory>/templates.json`.
The deployment merges candidates into the existing template map, validates immutable templates,
updates the catalog's installed-environment metadata, and retains rollback copies. The prepared
minimal template is required before activating 0.9.0; it never falls back to a development image.
Keep previous generations for rollback. Existing template IDs are never overwritten.
Each node keeps its own `templates.json` and imports the same prepared image at VMIDs from its own
block of 20 (PLAN 6.1), because a clone copies the template from the node's own guest storage.
`build-templates.py` refuses a VMID that exists on another node. The guest storage id is `storage`
in `/etc/carrel/node.json`, a ZFS pool or an LVM thin pool (`local-lvm`, what the
Proxmox installer makes on a disk without ZFS). Set it before `configure-reader.py` and template import. `configure-reader.py` creates the read-only
PVE API token that node-agent uses on every node; it lives in `/etc/pve/priv/carrel-reader.json`,
which the cluster shares and only root reads.
Several nodes are listed in `/etc/carrel/config.json` as
`"nodes": [{"name": "carrel01", "target": "carrel-node-01"}, ...]`, where `target` is a `Host` in
`/etc/carrel/ssh_config`. A new machine goes to the node that admits it with the most admission
memory left, and the new machines of one deployment share a node. Each machine record keeps its
node, and every machine request goes to that node. The first node must reconcile; the others catch
up on the next pass. The configuration also needs `origin` (default `https://carrel.<domain>`),
`issuer` and `database`, and `"public_address": "<IPv4>"` on a site with a public address; it is decoded into a typed `Config` at startup, so a misspelt or unknown key stops
the control plane with an error instead of acting as an empty value (`internal/carrel/config.go`
lists every key and its default). The
first node terminates TLS and publishes ports on that address. The control plane issues carrel's
own certificate (live pair `_origin` under `certificate_dir`) through DNS-01. A DNS record points at
the public address only after the gateway confirmed it holds the matching certificate.
New VM disks are full clones on the guest storage (only written blocks use space on ZFS), so they migrate directly. Requested extra packages still
refresh APT and install during initialization. Daily unattended security updates stay enabled.
Without a prepared manifest, the original templates retain their first-boot package installation.

## Install a site

`scripts/install.sh` runs steps 1 to 3 below on one host, in order. Run it as root from a checkout
of this repository on each node:

```sh
# The first exit node: the network, then CT 100 and CT 101.
scripts/install.sh --site sites/<site>/cluster.json --admin-key admin.pub
# Every other node: join the first node's Proxmox cluster, then the network.
scripts/install.sh --site sites/<site>/cluster.json --join <first node>
```

- The host must be listed under `nodes` in the site file.
- Guest storage (`storage`, or `--storage`) must be a ZFS pool or an LVM thin pool, the same id on
  every node.
  - On a thin pool the node cannot tell what a snapshot alone holds, so the snapshot quota and
    disk admission count each snapshot at the size of its disk.
  - A thin pool also has a metadata area that fills up apart from its data and stops every write
    when full. `capacity_get` reports it as `thin_metadata_used`, and the fuller of data and
    metadata sets the disk watermark. Grow it with `lvextend --poolmetadatasize` before it
    reaches 80 percent.
    When `lvs` gives no valid reading, growth stays blocked, `thin_metadata_used` is left out and
    `thin_metadata_readable` is `false`; telemetry sends `carrel.node.storage.metadata_unreadable`.
    Run `lvs` on the node to find out why.
- `--join` runs `pvecm add <node> --use_ssh 1` once, on a host with no guests.
  - Root on the joining host must reach `root@<node>` by that name without a prompt: its key in the
    node's `authorized_keys`, and the node's host key in its `known_hosts` under that name.
  - `pvecm add` exits 0 when it stops early, so `install.sh` checks for `/etc/pve/corosync.conf`.
- Root's `authorized_keys` must be the cluster's shared file, a link to `/etc/pve/priv/authorized_keys`.
  A host made from a cloud image before Proxmox was installed keeps its own file, and `install.sh`
  stops: append its lines to the shared file, without cloud-init's `no-port-forwarding,...` lines
  that refuse root, then make the link.
  - Afterwards, run `scripts/bootstrap-platform.py --firewall` on the first exit node.
  - Then run `install.sh` again on every other node with the new site file. Each node's
    `carrel_tenant_host` table accepts VXLAN and BGP only from the peers it was written with and
    drops the rest before `carrel_infra` sees them, so until then the new node's guests reach
    nothing on the old nodes.
- `--prepared-dir`, `--image` and `--vmid-base` pass through to `build-templates.py`.
  - With `--release` v0.30.0 or newer and no `--prepared-dir`, the image comes from the release
    and is checked against its `debian-13-minimal.SHA256SUMS`.
  - Without `--vmid-base`, each image reuses this node's template of the same name, or takes the
    first VMID from 9010 that no node uses.
- `--release <tag>` installs that release on the first exit node; `--config` writes CT 100's
  `config.json` when it has none (v0.30.0 or newer).
- Running `install.sh` again repairs; on the first exit node it rewrites the infra firewalls.
- `CARREL_DRY_RUN=1` prints each change instead of making it.

With `--release` and `--config`, `install.sh` also does step 4 and installs the release, as in
[Minimal install](#minimal-install). The steps one by one (PLAN 8.1):

1. Every node: copy `sites/<site>/cluster.json` to `/etc/carrel/site.json`, set `"storage"` in
   `/etc/carrel/node.json`, then run `scripts/install-network.py`. The site file's
   `content_storage` names the storage for CT templates (`vztmpl`), ISOs and imports; each kind
   defaults to `local`. A shared storage keeps one copy per site.
   `apt_mirrors` (`debian`, `ubuntu`) points new VMs and CTs at a package mirror;
   Debian's security archive stays upstream.
2. First exit node: `scripts/bootstrap-platform.py --admin-key <public key>` creates CT 100 and CT 101.
   After a node joins the site, or when `JUMP_FIREWALL` changes, run
   `scripts/bootstrap-platform.py --firewall` on the first exit node: it rewrites only the infra
   firewalls. The infra CTs leave through the site file's `management_interface`, which defaults
   to `underlay_interface`.
   Optional site file fields for this step: `infra_nameserver` (CT 100 and CT 101's resolver,
   default `1.1.1.1`) and `jump_exempt_sources` (networks many members share, such as a campus
   NAT, that the jump host's sshd never locks out).
   Each entry in `nodes` may carry an optional `mac`, the node's underlay MAC in lowercase
   `aa:bb:cc:dd:ee:ff` form. When every peer has one, the VXLAN and BGP accept rules match the
   peer's source MAC as well as its address, so a host on a shared node network cannot pass by
   forging only the address. If some peers lack a `mac`, the rules stay address only and
   `install-network.py` warns. The MAC check covers the same layer 2 segment only and does not
   stop a host that forges the MAC too; on a shared network prefer a dedicated VLAN or interface,
   or an encrypted underlay (PLAN 6.3).
   `install-network.py` also takes `evpn_asn` (default 65009) and `vrf_vxlan` (default 99999)
   for a site whose network already uses those numbers.
3. Every node: `scripts/build-templates.py` imports the prepared images (below).
4. CT 100: write `/etc/carrel/config.json` from `sites/<site>/config.example.json`, mode 0640.
   `domain` is the site's own DNS zone, where tenants get `*.<slug>.<domain>` (required, no
   default); `public_host` is the name members reach SSH ports and the jump host at (default
   `carrel.<domain>`). Both are fixed for the life of a site: names already handed out keep them.
   `site` names the site in `catalog_get` and in the comment carrel writes on each DNS record
   it owns, `carrel:<site>:tenant:<n>` or `carrel:<site>:grant:<id>`. A site with no `site`
   writes `carrel:b09:`, the tag every site wrote before tags named the site. Carrel takes only
   records with its own tag as its own. Two sites that share a zone need a different `site`
   each, or each takes the other's records for its own. Set `site` before the site publishes a
   name: a site that changes it finds its existing records foreign until their comments are
   changed to the new tag at the DNS provider.
   A config may instead list its site under `sites`, one entry with `name`, `public_address`,
   `nodes`, `fetch`, `no_gateway`, `service_hosts` and `ipv6_prefix`, in place of the flat keys
   of the same names (`site` becomes `name`). Use one form or the other. A config lists 1 site
   until each site has its own desired state and exit node (#1036).
   The DNS provider is optional. A site that sets neither `cloudflare_zone` nor
   `cloudflare_token` runs without one: members register, machines, networks and public ports
   work, and `catalog_get` shows the feature `site_names` as unavailable. Names under `domain`
   (`domain_add` with `sub`, an HTTPS publication of `deployment_apply`, a service preview, a
   `service_link` with `previews`, a request for a name in the site's zone) fail with
   `unsupported` before anything is written, and carrel logs `dns_provider_off` when it starts. A
   zone added with `zone_add` brings its own token and keeps working. Carrel then neither issues
   nor renews the certificate of its own name and writes no record for it. The operator points the
   name at `public_address` and places a certificate for it (from any certificate authority) as
   `<certificate_dir>/live/_origin/fullchain.pem` and `privkey.pem` (default `certificate_dir`
   `/var/lib/carrel/certificates`; owner `carrel`, mode 0600 for the key). The next reconcile gives
   the pair to the gateway, which then serves the origin, with or without tenants (#994). To
   replace it, write the new files and run `reconcile_run`. The maintenance pass logs
   `origin_certificate_missing` while there is no pair and `origin_certificate_expiring` (with
   `days_left`) once fewer than 30 days remain, at most once a day. Setting only one of the two keys is
   a mistake: registration stays paused, as before. Decide before the first tenant registers:
   with no provider the slug of a new tenant is not checked against the records of the zone, so
   turning a provider on later can meet a slug that an existing record already uses. Do not
   turn a provider off on a site that has names under `domain`: remove those names first.
   Carrel keeps such names as they are, stops renewing their certificates and moving their
   records, adds no new one, and logs `site_names_paused` on every maintenance pass. A member
   can still remove them, and carrel then leaves their DNS records for the operator. Such a
   leftover record carries the comment `carrel:<site>:grant:<id>` of the removed grant, so a later
   grant of the same name meets it as foreign: delete the record at the provider before that
   name is granted again, or approve the new grant with `adopt`. Once a kept certificate
   expires the gateway leaves that name out and carrel logs `gateway_certificate_expired` on
   every reconcile.
   The HTTPS gateway is optional too. A site that publishes no name sets `"no_gateway": true`
   in the site file before `bootstrap-platform.py` runs and in `config.json`. CT 101 is then
   the tenant resolver alone, with no Caddy; the node forwards no port 80 or 443 to it; carrel
   sends it the hosts file only; and `domain_add`, `domain_request`, `domain_transfer`,
   `domain_proxy`, `zone_add`, an HTTPS publication, a service preview and `service_link` with
   previews fail with `unsupported` (feature `domains`). An SRV name is the exception (feature
   `srv_names`, #1005): it points at a public port the node forwards, so `domain_request` with
   kind `srv`, its approval and `domain_add` under the grant still work, and the start check
   does not count it. The 2 files must agree:
   `gateway-sync.py` takes the hosts alone only where it finds no Caddy, and refuses it where
   Caddy is installed, so a mismatch shows as a failed gateway sync. Carrel does not start
   with `no_gateway` while published names other than SRV names remain: remove them with
   `domain_remove` first.
   Converting a site that has a gateway to none, in order:
   1. Remove every published name except SRV names with `domain_remove`.
   2. Set `"no_gateway": true` in the site file and in `config.json`.
   3. On the node, run `pct exec 101 -- systemctl disable --now caddy` and
      `pct exec 101 -- rm /usr/local/bin/caddy`. `bootstrap-platform.py` stops and says so
      where it still finds Caddy.
   4. Run `bootstrap-platform.py`, then restart carrel. The next grant maintenance pass
      removes the address record of each grant that carrel wrote; carrel approves no domain
      request but an SRV one, and publishes no new address record. A record carrel did not write
      stays.

   Converting a site with no gateway to one, in order:
   1. Remove `no_gateway` from the site file and from `config.json`.
   2. Run `bootstrap-platform.py`. It installs the pinned Caddy in CT 101 and enables the
      unit, so HTTPS comes back after a reboot of the CT.
   3. Restart carrel. The next reconcile starts serving names, and grant maintenance
      publishes the address records again.

   With no gateway nothing serves the control plane's own name either, so such a site is
   reached through another site's control plane or on the infra network.
5. Workstation, with binaries built on the sandbox:

```sh
python3 scripts/deploy-go.py --host root@192.168.19.101 --artifacts /path/to/sandbox-built/dist
```

`deploy-go.py` copies the release to the first exit node and runs `scripts/install-control.py`
there. It creates the reader token, installs the node programs on every node, sets every node's
sshd to keys only when the site file has `"ssh_keys_only": true` (no passwords, root by key;
issue #56), and installs or
upgrades the control plane service and its backup timer. An upgrade waits for idle jobs, keeps
database, configuration, OAuth and certificates, and saves a private rollback archive; a failed
health check puts the previous binary, units and the first exit node's programs back. Nothing is compiled on the
workstation or a node. A deploy with `--artifacts` removes `/var/lib/carrel/installed.json`, the record
of the last finished release, so the next `install.sh --release` installs that release again instead
of printing `unchanged`.
Existing route/NAT state remains in place. See [rollout record 15.9](b09-rollout-record.md#159-go-control-plane-06-2026-10-02)
for the reader credential and rollback details. Secrets travel through SSH stdin and protected files.

With `"node_ssh_ca"` in the site file, root on every node also takes a lab SSH certificate whose
principal is listed there. Keys keep working beside certificates.

```json
"node_ssh_ca": {"key": "<the lab user CA public key>", "principals": ["<member>", "svc:<portal service>"]}
```

A principal is a member name, or `svc:<slug>` for everyone a portal service grants. To add or
remove someone, change `principals` in `/etc/carrel/site.json` on the first exit node, then run
`python3 configure-nodes.py` from the newest `/var/lib/carrel/go-upgrade-*` directory there, or
deploy again. Removing `node_ssh_ca` removes the CA files while `ssh_keys_only` stays on; the
node sshd step does not run without it. A certificate already issued keeps working until it
expires (at most 24 hours). A run that fails on a node puts that node's previous drop-in and CA
files back.

Deploy a published release with `deploy-go.py --host <first exit node> --release vX.Y.Z`: it
downloads the release archive, checks it against the release's `SHA256SUMS`, and installs the
binaries and scripts from the archive. `--artifacts` deploys a development build instead, and
`/healthz` then reports `"release": false`.

After a deploy, `node_list` shows the control plane's build (`control_plane`), each node's
`programs` (the release they came from and node-agent's digest) and `stale_nodes`, the nodes whose
programs came from another release. A failed upgrade restores the programs on the first exit node
only, so the other nodes show up there until the next successful deploy.

`node_list` also shows each node's `inventory.services`: the state of `pve-cluster`, `pvestatd`,
`pve-firewall`, `corosync` (on a clustered node) and `proxmox-firewall` (when enabled). A node
with any of them not `active` has `services_ok: false` and is named in `degraded_nodes`. Start the
unit by hand and restart its dependents: a unit that failed on a dependency at boot stays failed.

The `carrel-backup.timer` makes a consistent SQLite backup with config, SSH keys and certificates
each day and sends it off the cluster to the SSH target `carrel-backup`: `scripts/backup-target.py`,
a forced command on a host outside the cluster, keeps 14 daily archives under
`/var/lib/carrel-backups`, mode 0600. The site file names that host, as
`"backup_target": {"address": "192.0.2.9", "port": 22, "host_key": "ssh-ed25519 AAAA..."}` (the
host's `/etc/ssh/ssh_host_ed25519_key.pub`); `configure-nodes.py` writes its `carrel-backup` entry
and pins the key, and replaces a hand-written entry. On a private address, run
`bootstrap-platform.py --firewall` too. On the host, install the script as
`/usr/local/lib/carrel/backup-target.py` and give root's `authorized_keys` the line
`restrict,command="/usr/local/lib/carrel/backup-target.py" <CT 100's /etc/carrel/service_key.pub>`.
A site without `backup_target` has no backup: each night logs `backup_failed`.
These are sensitive archives. They do not contain tenant disks and are not a replacement for PBS.
To restore the control plane (rehearsed on staging, #571):

1. If CT 100 still runs, stop it from writing:
   `systemctl stop carrel carrel-backup.timer carrel-backup.service`. Copy `/var/lib/carrel`
   aside, the database with its `-wal` and `-shm` files and `site-marks.json` included.
   If CT 100 is gone, run `scripts/bootstrap-platform.py --admin-key <public key>` on the first
   exit node; it creates CT 100 and leaves CT 101 to 103 running.
2. Copy the newest archive from the backup host into CT 100 and unpack it in a scratch directory.
   Create the service account if it is missing:
   `id carrel || useradd --system --home-dir /var/lib/carrel --shell /usr/sbin/nologin carrel`.
3. Put the files back:
   - `carrel.db` in `/var/lib/carrel/`, with no `-wal` or `-shm` files beside it;
   - `etc/carrel/` in `/etc/carrel/`;
   - `certificates/`, `zones/` and `sources/` in `/var/lib/carrel/`;
   - each `files/<path>` at `<path>` (the telemetry and portal keys tokens, and the private site CA, see step 5);
   - on a CT 100 that survived, the `site-marks.json` you copied aside: it is newer than the archive;
     on a rebuilt CT 100, `/var/lib/carrel-backups/site-marks.json` from the backup host, which
     carrel sends at start, after each approval, and every hour (#1236). The copy can lag: carrel
     logs `site_marks_offsite_failed` while it does. If the file is missing, or the last log lines
     before the loss show that warning, raise the marks by hand before you approve a site: in
     `/var/lib/carrel/site-marks.json`, set
     `next_site_id` and `next_octet` above every site id and octet a site agent or NetBox still shows.
   Then set the ownership: `/var/lib/carrel` and the files under it `carrel:carrel`,
   `/etc/carrel/config.json` `root:carrel` mode 0640, keys and tokens owned by `carrel`, mode 0600.
   Create `/var/lib/carrel/restore-in-progress`: the installer then accepts operations the archive
   caught midway, which only the restored service can finish, and removes the file once healthy.
   Jobs that had changed nothing, and any `reconcile_run`, are cancelled instead (their owner may
   have cancelled them since);
   the installer lists them under `cancelled_by_restore`, and their owners submit them again.
   An installer older than this file refuses any active operation. With such a release, take an
   earlier nightly archive with none, or install a release that has the file: it migrates the
   database as an upgrade would.
   If the install fails, delete the file by hand before any later upgrade.
4. A node that lost its own files takes `nodes/<name>/{node.json,templates.json,site.json}` back
   under `/etc/carrel`, mode 0644 root, before the service starts: a node without its `site.json`
   fails every reconcile.
5. If the site has private sites, put the private site CA back with the other files. The marker of
   step 3 also holds every private site (#1237): the archive may show one active that was revoked
   after it, so the service gives none a peer, a route, an agent sign-in or a certificate until
   step 8 lifts the hold. A release from before the hold (#1245) has none: install a release
   that has it in step 6.
   Before step 6, check on the exit node that `wg show wg-sites peers` prints nothing: a revoke
   whose exit node update failed may have left a peer, and the hold only stops new ones. Remove
   a leftover with `wg set wg-sites peer <key> remove`.
   While held, a member's call to a machine on a private site fails, and a guest there may lose
   its saved keys until the hold lifts. If the install fails during a restore, the service stays
   stopped: the release it fell back to may not know the hold.
   An archive from before #571 has no `files/`; its private sites must pair again.
6. Install with `deploy-go.py` the release that made the archive (the newest release on the site
   at the archive's date), or a newer one, which migrates the database as an upgrade would; for a
   site with private sites, at least the first release with the hold (#1245). It starts the service on the
   restored database.
7. Before anything else:
   - Check again that the exit node holds no private site peer (step 5).
   - Run `site_revoke` for every private site revoked after the archive.
   - Do not run `reconcile_run` yet: it sweeps freeze backups that no record names. A machine
     frozen after the archive shows as not frozen, and its freeze backup is its only copy. List
     the protected backups on the site's backup storage, and copy each one that no frozen machine
     names before the first `reconcile_run`.
   - Find guests that no machine names: a `tenant-<n>` tag on a VMID that no machine of tenant `<n>`
     has (`machine_list` with that tenant and `detail=full`, which shows each `vmid`). Those were
     made after the archive. Let the owner save what they need, then remove them
     (`pct destroy` or `qm destroy`). A new machine can take such a VMID, and on the same tenant and
     node carrel would take the old guest for the new machine.
8. Then run `reconcile_run` with `restore_done: true`, which lifts the hold on private sites. The
   hold ends only after a pass that every node took and whose exit node applied the sites. A
   reconcile that fails, or one that lists `release_missed_nodes`, keeps the hold and takes the
   sites' peers back: fix those nodes and run it again. No private site gets a new certificate
   until the hold ends.
   Check that `node_list` shows every node connected and that a member's name and port answer,
   and create and delete one machine.

On staging this took 2 minutes 45 seconds from a destroyed CT 100 to a healthy service, with the
archive at hand.

A restore loses every change after the archive: machines made or frozen after it (step 7),
approvals, and revocations of private sites (step 7). Site ids and octets handed out after the
archive are not handed out again: the backup host keeps the marks (step 3). A site paired after the
archive pairs again. A WARN `site_marks_offsite_failed` means the latest marks have not reached the
backup host yet; carrel sends them again every hour.
The `request_approve` result carries `site_marks_offsite` (`status`, `sent_at`, `next_site_id`,
`next_octet`, `error`): the last copy attempt, so an admin sees a lagging copy without the log.

While the control plane is down, names over HTTPS, public ports, guests' DNS and outbound traffic
keep working. The jump host asks the control plane at each login (#1369): a key or certificate it
got an answer for in the last 30 minutes keeps working for that long, and every other jump login is
refused until the control plane is back. That includes the minute or so a deploy stops carrel.
Connections that are already open stay. MCP and every change stop, and node agents retry until it
is back.

A backup lists the SSH target of a node that did not answer, or whose files exceeded 256 KiB, as
`missing_nodes`, and the service logs a warning. `carrel -backup` asks the running control service to make the backup, over the
control socket `/var/lib/carrel/control.sock` (mode 0600, user `carrel`), because only the service
reaches nodes on the agent transport. When the service does not answer (it is stopped, or stops
midway), the timer makes the backup
itself and logs `backup_without_server`; an agent node it cannot reach over SSH is listed in
`missing_nodes`.
`/var/lib/carrel` is owned by `carrel:carrel`;
`/etc/carrel/config.json` is `root:carrel` mode 0640; `node_key` and `service_key` are owned by `carrel`, mode 0600.

CT 100 has up to 2 SSH keys. `node_key` reaches `node-agent.py` on nodes that still use SSH, and
exists only while one does (see "The node key" below).
`service_key` reaches the 2 forced commands outside the nodes: `gateway-sync.py` in CT 101 and
`backup-target.py` on the backup host. `configure-nodes.py` makes `service_key` and installs it in
CT 101 beside `node_key` while that exists, so a failed deploy that puts back the older
`ssh_config` still reaches it. Nothing connects to the jump host in CT 102 (#1395). It does not reach
the backup host. There, ssh offers `node_key` first, so a backup that lands does not prove the
`service_key` line works. Move the backup host in this order:

1. Add a line for `/etc/carrel/service_key.pub` with the same forced command as the `node_key` line.
2. Remove the `node_key` line.
3. In CT 100, run `systemctl start carrel-backup.service` and check that the journal says
   `backup_complete`. If it fails, put the `node_key` line back and check the new line.

### Install a private site

A member's own Proxmox host behind their NAT becomes a private site (PLAN 8.4). It has no CT 100,
CT 101 or public address, takes nothing over SSH from the lab, and reaches the lab over 1
WireGuard tunnel. Install it from a release archive, not a checkout:

Before the steps, the host needs what any carrel node needs:

- Proxmox VE installed, with a bridge (such as `vmbr0`) on its uplink. The site file's
  `underlay_interface` names that bridge.
- A ZFS pool or an LVM thin pool for guests: `install.sh` refuses a directory storage.
- The CT templates the lab's `templates.json` names, downloaded to `local`, such as
  `pveam download local debian-13-standard_13.6-1_amd64.tar.zst`. Without them a container
  create fails with `storage_unavailable`.

1. Write a site file with `"private": true`. It lists `nodes`, `underlay_interface` and `storage`,
   and must not set `exit_nodes`, `public`, `public_entries` or `ipv6`. `uplink_interface` names
   the interface the site's traffic leaves by; without it, the interface of the default route.
2. Download `carrel-<tag>-linux-amd64.tar.gz` and its `SHA256SUMS` from the release, and unpack
   the archive's `scripts/` to run `install.sh` from it.
3. Run it as root with the archive and its digest:

   ```sh
   scripts/install.sh --site site.json \
     --agent-archive carrel-<tag>-linux-amd64.tar.gz --agent-sha256 <digest from SHA256SUMS>
   ```

   A digest that does not match stops it before anything changes. Another node of the same site
   adds `--join <first node>`.
4. Pair the node, then start its agent. The member gets the token, `pairing_url` and
   `ca_sha256` from `site_pair`, and an admin approves the request (see "Pairing listener"):

   ```sh
   /usr/local/lib/carrel/carrel-agent -pair <pairing_url> -ca-sha256 <ca_sha256> -node <node> < token
   systemctl start carrel-agent
   ```

What the node then does by itself:

| Part | What it does |
|---|---|
| Egress | Each node is its own SDN exit and masquerades its tenants out of its uplink (`carrel_snat`). |
| EVPN | Peers and the underlay filter cover the site's own nodes only; a single node takes VXLAN and BGP from nobody. |
| Resolver | `carrel-resolver` answers its guests at their gateway `10.O.N.1`, with `.internal` names from node-agent and the rest from the node's resolvers. |
| Readiness | The agent relays its guests' reports and key pulls from `10.O.N.1:8080` to the control plane. |
| Tunnel | `wg-lab` reaches the owner's lab `/24` and the jump host. Its key, `/etc/carrel/wg/site.key`, is made at install. |

The tunnel comes up over the next maintenance reconciles:

1. The agent reports the site's key.
2. The lab exit node adds its peer and reports its own key.
3. The site gets the exit node as its peer.

On the lab side the exit node needs UDP 31300 open on its public address.

A machine on a private site takes a port of the lab's public address only after an admin approves
that machine and port (#1102). The member files `port_request` with `machine` and `port`, adding
`public_port` for a special port or leaving it out for a port of the tenant's block. After the
approval, `port_open` publishes that target and no other. The exit node DNATs the port as usual,
then gives the flow `10.200.0.5` as its source before it enters the tenant VRF. The guest's default
route leaves by its owner's uplink, so an answer to the client's own address would not come back.
The guest sees `10.200.0.5`, not the client. `carrel_site` admits into the site only that source,
to the approved address and port. A site that is revoked, or that has no tunnel key yet, keeps its
grants, but the exit node gets none of them.

A lab name works the same way. The member files `domain_request` with an exact name, `machine` and
`target_port`. The grant names that machine (its allocation, so a later machine with the same VMID
does not inherit it) and that port, and serves no other target. It is never transferred. After
the approval, `domain_add` with that name, machine and port publishes it. A `sub` name under the
tenant's own zone stays refused for a private site's machine. The gateway proxies to the machine
over the tunnel from its own address, `10.200.0.2`, which is what the guest sees. `carrel_infra`
lets the gateway reach the private pool over TCP, and `carrel_site` admits only the approved
address and port. The site's tunnel carries `10.200.0.2/32` only while it has such a name.

The owner may instead open a machine on their own address, at their own router. carrel only
records that: `port_open` with `address` (the owner's public IP or host name), `public_port` (the
port the router opens), `machine`, `port` and `proto` stores a row that `port_list` shows under
`own_address_ports`. No node, no gateway and no quota sees it. The lab's addresses, private and
reserved addresses, and names in the zones carrel manages are refused. `port_close` with the
row's `own-` ID removes it, and deleting the machine removes it too.

A live test on a real NAT'd Proxmox host stays in #570.

## Upgrade and rollback

### Order

1. Upgrade the control plane first, with `deploy-go.py --host <first exit node> --release vX.Y.Z`.
2. Then upgrade each site's node programs, agents and plugins, one site at a time. Check
   `node_list` for `stale_nodes` before the next site.

A control plane serves its own agent protocol version and the one before it (#561). So an agent
one release behind keeps working while its site waits, and a site must not skip a release of the
control plane.

### What a rollback needs

Release N always reads the data release N-1 wrote. Going back from N to N-1 depends on the
database:

- **N adds no schema migration:** roll back by binaries alone. Deploy N-1 again, or let a failed
  health check restore it.
- **N appends to `schemaMigrations`:** N-1 refuses the newer database. Restoring the
  pre-migration copy (see [Database schema](#database-schema)) loses every write since the upgrade.
  The release notes of such a release say so.

### Roll back the running release

On the first exit node, run `python3 /var/lib/carrel/<newest go-upgrade-*>/install-control.py rollback`.
It undoes the upgrade that installed the running release:

- It picks the newest stage whose `release.json` matches the installed one and whose previous
  release differs. A newer upgrade that failed and put the previous release back is skipped, and so
  is a deploy of the release that was already running.
- It puts back the previous binary, units, configuration and node programs, and waits for the
  previous version's health check.
- When that upgrade migrated the database, it stops and names `--database`. With `--database`, it
  first unpacks and checks the database copy taken before the upgrade while carrel still runs. Then
  it stops carrel and puts the copy in place, and every write since is lost. If that step fails,
  carrel starts again on the running release.
- It holds the node's deploy lock, so no deploy or second rollback runs beside it. Running it again
  goes one more upgrade back.
- Once the previous version is healthy, it runs the previous release's own node step from the
  newest kept stage of that release whose `configure-nodes.py` matches its recorded hash.
  `configure-nodes.py` copies the restored node programs and `release.json` to the other nodes and
  rewrites `config.json`, carrel restarts and must pass the health check again, and every
  `carrel-agent` restarts on the restored binary and must reach the control plane, as after a
  deploy. Without such a stage it says so and leaves the other nodes and the agents at the newer
  release: deploy the previous release again so every node matches.
- It leaves `carrel-deployd` in CT 100 and `carrel-fetch` in CT 103 at the newer release. Deploy the
  previous release again when those must match too.

## Node agent

A node reaches the control plane over SSH by default. On the agent transport (PLAN 8.6),
`carrel-agent` on the node connects out to the control plane instead and runs each job through
the same `node-agent.py`. Any site node can use it. The other nodes reach `10.200.0.3:8443` by a host
route through the first exit node (no NAT): `carrel-agent.service` adds it before it starts, from the
node's own underlay address, so `agent_source` is that address. The infra firewall
(`bootstrap-platform.py --firewall` rewrites it) admits port 8443 from the site nodes' underlay
addresses only. Each other node has its own token in `/etc/carrel/agent-tokens/<node>` on the first
exit node, copied to `/etc/carrel/agent-token` on the node together with the CA certificate.

To move the first exit node to the agent:

1. Add `"agent_nodes": ["<first exit node>"]` to `sites/<site>/cluster.json` and copy it to
   `/etc/carrel/site.json` on that node.
2. Deploy as usual with `deploy-go.py`. `configure-nodes.py` then:
   - makes a CA in `/etc/carrel/agent-ca/` on the node (root only, 10 years) and a listener
     certificate for `10.200.0.3` (825 days; any deploy with less than 90 days left renews it);
   - copies the listener certificate and key to CT 100 under `/etc/carrel/agent/` and sets
     `agent_listen`, `agent_cert_file` and `agent_key_file` in `config.json`;
   - makes the node's token in `/etc/carrel/agent-token` (mode 0600, kept across deploys) and
     writes `transport`, `agent_token_sha256` and `agent_source` into the node's `config.json` entry;
   - once the new control plane answers its health check, writes `/etc/carrel/agent.json` and
     starts `carrel-agent.service`. A failed deploy never touches a running agent. The deploy
     then waits up to 60 seconds for the agent's `agent_connected` log line and fails loudly
     without it.
3. Check it: `node_list` shows the node, and `journalctl -u carrel-agent` on the node shows
   `agent_started` and no `claim_failed`.

To move another node to the agent, after the first exit node runs it:

1. Run `bootstrap-platform.py --firewall` on the first exit node first, so the infra firewall
   admits port 8443 from the other nodes' underlay addresses. Without that rule the node's agent
   never connects.
2. Add the node to `agent_nodes` in `sites/<site>/cluster.json`, copy it to
   `/etc/carrel/site.json` on the first exit node, and deploy. The deploy makes the node's token
   in `/etc/carrel/agent-tokens/<node>` on the first exit node, pushes the CA, token,
   `agent.json`, binary and unit to the node over SSH, starts the agent after the health check,
   then waits up to 60 seconds for `agent_connected` in `journalctl -u carrel-agent` on that node
   and fails loudly without it.
3. Check it as above, on that node.

To go back to SSH, remove the node from `agent_nodes`, and from `agent_identity.certificate_nodes`
if it is there, in the same edit, and deploy again: the node's entry loses
its transport, `config.json` loses the listener keys, and the agent stops after the health
check. The CA, the token and the certificate files stay, so moving back needs no new ones.

The node key. While any node uses SSH, the deploy keeps `/etc/carrel/node_key` in CT 100, its
`node-agent.py` line in the cluster-wide `authorized_keys`, and its line in CT 101.
Once every node is in `agent_nodes` and on the agent in `config.json`, the deploy removes them
last, after the control plane is healthy and every agent has connected
(`configure-nodes.py --retire-node-key`, which prints `{"node_key": "removed"}`). It changes
nothing until the gateway and the jump host answer with `service_key` alone. The
`IdentityFile /etc/carrel/node_key` line under `Host *` in `/etc/carrel/ssh_config` stays: ssh
skips a missing file, and a release from before #604 needs the line when it makes a new key.

Move the backup host to `service_key` first (above): the deploy does not check it. From then on:

- A node whose agent is not polling has no console and no jobs until it polls again. Root SSH
  with your own key or a lab certificate is the way in.
- `carrel -backup` without the running service saves no node files, and logs
  `backup_complete_without_nodes`.
- To put a node back on SSH, remove it from `agent_nodes`, and from
  `agent_identity.certificate_nodes` if it is there, in the same edit, and deploy: the deploy makes
  a new key and writes the lines again before the control plane starts. A rollback, or a deploy of
  a release from before #604, does the same.

Consoles (`machine_console_url`) go through the agent too, once the agent says it can stream: its
claims carry `capabilities: ["stream"]`, and `node_list` shows them under `agent`. The claim hands
out the console, the agent connects back to `/sites/v1/agent/streams/<id>` with the same token, and
that connection carries `node-agent.py`'s stdin and stdout. An agent that has not polled in the
last 90 seconds, or one from before streams, leaves the console on SSH. Restarting the agent cuts
open consoles, as a dropped SSH session does; the member reloads the page.

The listener serves only `10.200.0.3:8443`, TLS 1.3. The infra firewall drops tenant traffic to
`10.200.0.3` on any port but 8080; port 8443 is open only to the other site nodes' underlay
addresses, arriving on the underlay interface. A request needs the node's token and must come from
the node's `agent_source`: `10.200.0.1` for the first exit node, the node's underlay address for
any other. Stopping the agent lets running jobs finish: systemd waits up to 4 hours 30 minutes
(`TimeoutStopSec`), the longest a root op runs. To rotate a token, on the first exit node create
`/etc/carrel/agent-token.rotate` for the first exit node's own token, or
`/etc/carrel/agent-tokens/<node>.rotate` for another node's, and deploy again. A failed health
check keeps the first exit node's old token; a rotated token of another node takes effect at the
next deploy that passes the health check. Do not delete the token file: the restored configuration would then name a token no file
holds.

### Certificate sign-in

An agent can sign in with a client certificate from the lab step-ca instead of its token (#601).
The certificate names one node, `<node>.<site>.agent.carrel.winlab.tw`, comes from the
`carrel-agents` JWK provisioner, is for client use only and lasts 7 days. The agent renews it
itself over mTLS once a third of its life has passed, so the only secret on the node is the
agent's own key in `/etc/carrel/agent-identity/`. The provisioner's private key stays with the
operator: the CA lists its public key only, and no signing secret sits on the site or in its
backup.

The site file turns it on:

```json
"agent_identity": {
  "ca_url": "https://ca.winlab.tw",
  "lab_root": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
  "provisioner": "<the carrel-agents key id>",
  "certificate_nodes": [],
  "domain": "agent.carrel.winlab.tw"
}
```

`domain` is the suffix of each agent certificate's name, `<node>.<site>.<domain>`.

With `agent_identity`, a deploy writes the lab root to `/etc/carrel/lab-root.pem` on every agent
node and to `/etc/carrel/agent/lab-root.pem` in CT 100, adds the certificate fields to each
`agent.json`, and sets `agent_client_ca_file` and `agent_provisioner` in `config.json`. The
listener then asks for a client certificate but does not require one. A node in
`certificate_nodes` gets `agent_certificate` in its `config.json` entry instead of
`agent_token_sha256`: the control plane takes only a certificate for that name, from that
provisioner, chained to the lab root, checked on every request. The source address check stays.
A node not listed keeps its token, and its agent presents the certificate beside the token once
it has one.

To move a node to certificate sign-in:

1. Add `agent_identity` with an empty `certificate_nodes` and deploy.
2. On the operator machine, mint a one-time token for the node's name:
   `step ca token <node>.<site>.agent.carrel.winlab.tw --provisioner carrel-agents --key <the
   provisioner's private JWK> --ca-url https://ca.winlab.tw --root <lab root>`.
3. Enrol the node over root SSH, with the token on stdin, never in arguments:
   `ssh root@<node> '/usr/local/lib/carrel/carrel-agent -config /etc/carrel/agent.json -enroll'`
   and paste the token. The agent makes a P-256 key, gets the certificate and logs `enrolled`.
4. Restart the agent (`systemctl restart carrel-agent`) so it presents the certificate at once;
   otherwise it picks it up within the hour.
5. Add the node to `certificate_nodes` and deploy. `node_list` then shows
   `certificate_expires` under the node's agent.

To go back to the token, remove the node from `certificate_nodes` and deploy: the token file
was never removed.

Expiry and outages. The agent checks its certificate every hour and logs `certificate_renewed`,
or `certificate_renew_failed` while the CA cannot renew it. The control plane logs a WARN
`agent_certificate_expiring` once an hour when a node's certificate has less than 48 hours left,
and `node_list` shows `certificate_expiring`. Every node renews on the same schedule, so a CA
outage of more than about 4 days lets every node's certificate run out together, and every job
on a certificate node then waits. The CA renews no expired certificate: enrol the node again
(steps 2 to 4). Root SSH to the nodes does not depend on the agent, so it stays the way in.
Break-glass, when the lab CA itself is down, is the operator's personal root key: it signs in
to every node with no CA, then either enrol the nodes once the CA is back or remove them from
`certificate_nodes` and deploy to go back to tokens.

A console stream that is already open is not cut when the certificate expires; the next request
is refused.

The CA keeps no revocation list for these certificates: a stolen agent key works until its
certificate expires, at most 7 days. To cut one node off at once, remove it from `agent_nodes`
and deploy, then enrol it again with a new key before adding it back.

### Pairing listener

A member's private site pairs over a public listener of its own (PLAN 8.4, #1092). It is off
until all 5 keys are set in `config.json`:

| Key | Value |
|---|---|
| `pairing_listen` | the address it binds, such as `10.200.0.3:8444`; never the same as `agent_listen` |
| `pairing_url` | what the site's agent dials, `https://<lab public address>:<port>` with no path |
| `pairing_cert_file`, `pairing_key_file` | the certificate it serves, which must name the host of `pairing_url` |
| `pairing_ca_file` | exactly 1 CA certificate that the listener certificate chains to |

The control plane checks these at start. `site_pair` then shows the token, `pairing_url` and
`ca_sha256` (the SHA-256 of the CA certificate's DER), which the agent pins. The lab gateway needs
a DNAT from the public port to `pairing_listen`; nothing goes through Caddy.

On a site with an exit node, the deploy sets all of this from 1 line in the site file (#1147):

```json
"pairing_listener": true
```

It needs `agent_nodes` and `public`. Each deploy then:

1. signs the listener certificate from the agent CA for the public address, valid 825 days,
   and signs it again when less than 90 days are left or the address changed;
2. copies it, its key and the agent CA to `/etc/carrel/agent/pairing*.pem` in CT 100;
3. makes the private site CA in CT 100 once, in `/etc/carrel/private-site-ca/`, readable by
   `carrel` only, valid 10 years; a later run keeps it;
4. sets the 7 keys: `pairing_listen` `10.200.0.3:8444`, `pairing_url`
   `https://<public address>:8444`, and the 5 files.

The node adapter DNATs public port `8444` to `10.200.0.3:8444` and keeps the client's address. The
infra firewall admits that DNAT: after the first deploy with the line, run
`bootstrap-platform.py --firewall` on the first exit node once. Port 8444 is never granted to a
tenant. Remove the line and deploy again to close the port and drop the 7 keys; the files stay.
The private site CA's key lives in CT 100 and its backup only. If it is lost, the next deploy makes
a new CA, and each private site gets a certificate from it at its next renewal.

The listener serves `POST /sites/v1/pair` and the agent routes of stored private sites only. It
admits no lab node. A redeem files a `private_site` request, which an admin approves or rejects
with `request_approve` and `request_reject` (`dry_run` previews the site name).

Approval checks the member's personal tenant, their allowance of 1 site and the request's key
again, then stores the site active in 1 transaction with the request. It issues:

- the site id, a serial that is never reused;
- the next octet `O` of the pool `10.1` to `10.99` (without `10.10`), as the prefix `10.O.0.0/16`.
  The pool is a high-water mark, so an octet stays with its site after the site is removed. When it
  is used up, approval fails with `capacity_exhausted` (`pool: private_site_octets`);
- the site name: the member's slug, or the slug with `-2`, `-3` and so on when an earlier site holds
  it;
- the node name `s<id>-<node>`.

A request does not expire; reject one that is no longer wanted.

#### Private site certificates

The agent of an approved site fetches its client certificate by sending its redeem again, with the
same token and key (#1153). While the site is active, the answer (`200`, `state: active`) carries a
certificate for that key, valid 7 days, and sending the redeem again renews it. A revoked site gets
the same `403` as an unknown token.

The certificate comes from a CA of its own, set with both keys:

| Key | Value |
|---|---|
| `private_site_ca_cert_file`, `private_site_ca_key_file` | the private site CA and its key |

It must not be `pairing_ca_file` or the lab root in `agent_client_ca_file`. Without it, a fetch
answers `503` and no private agent signs in. The certificate is for client use only, names the
node `s<id>-<node>` and carries the URI `urn:carrel:site:<id>:<node>`; nothing is copied from the
agent's request.

On the member's Proxmox host, `carrel-agent -pair` does the agent's side (#1149). It reads the token
on stdin and takes `pairing_url`, `ca_sha256` and the node name as flags:

```sh
carrel-agent -pair https://140.113.60.184:8444 -ca-sha256 <ca_sha256> -node pve < token
```

It makes a key in `/etc/carrel/private-site.key`, trusts the listener by the pin alone and redeems
the token. It sends the same token and key again every 30 seconds until an admin approves the site,
then writes the certificate, the pinned CA, the token (for renewal) and `/etc/carrel/agent.json`.
It never replaces a lab node's `agent.json`. Interrupted, it can be run again with the same token.
The agent then renews its certificate by sending its redeem again.

`-pair` only trusts a directory it can check by mode. The configuration directory must belong to the
running user and no group or other user may write it, and each directory above it must belong to
root or that user and be writable by no one else (or sticky). A `-config` path with `..` is
refused; give the full path. The check reads mode bits only. An effective ACL write grant shows in
the group bits and is refused, but a default ACL is not checked: do not put an ACL write grant on
`/etc/carrel` or its parents. A `/etc/carrel` of
mode 0775 (some packages, or a umask of 002) now fails `-pair` with a clear error; run
`chmod 0755 /etc/carrel` first.

The pairing listener asks for a client certificate but does not require one. On every agent
request it checks that the certificate chains to the private site CA, that the site is active and
holds that node, that the agent claims as that node, and that the certificate's key is the one the
approved request holds. Jobs reach a private node only for its owner's machines, and its answers are checked as untrusted
(#1170 to #1177).

Approval keeps the next site id and octet in `site_marks_file` too, `site-marks.json` next to the
database by default, and writes it before the approval commits. A restore of an older store rewinds
the store's own marks and its audit log, but approval takes the larger of both, so it never hands
out an id or octet again (#1155). A missing file counts as no marks, so never restore or delete it
along with the store. With `site_marks_file` unset (an in-memory database), approval refuses with
`unavailable`.

### Plugins

A plugin is a service on a unix socket, `<name>.sock`, in the agent's `plugin_dir`
(`/run/carrel/plugins` by default; #564, #660). The contract is `proto/plugin/v1/plugin.proto`.
To write one, see [`plugins.md`](plugins.md).

- The agent trusts the directory only when its own user owns it and nobody else can write to it.
  Otherwise it reports one entry named `plugin-dir` with the reason, and runs no plugin.
- The same holds for every parent of `plugin_dir` up to `/` (#666): none may be a symlink, be owned
  by anyone but root or the agent's user, or be writable by group or others (a sticky directory
  such as `/tmp` is accepted). A plugin unit must never own `/run/carrel`, for example through
  systemd `RuntimeDirectory=` with `User=`: it could replace `plugins`.
- Every claim carries a report of each socket: name, version, contract, operations, and whether
  the node can run it. The report is at most 30 s old. `node_list` shows it per node.
- The agent serves the contract revisions in `PluginContracts`, the current and the previous one.
  A plugin built for another revision is reported with a message that names what to install, and
  every call to it is refused with `plugin_refused`.
- A job with `"op": "plugin"` runs in the agent, not in `node-agent.py`. `call` is `start`, `get`
  or `cancel`, and `idempotency_key` names the operation. `plugin_unavailable` means the plugin
  did not answer: ask again with the same key once it is back.

#### Plugin tools

Each operation a node reports is a tool named `<plugin>_<operation>` (#661). No core change and
no restart are needed: the tool is listed while some node reports the plugin as supported, and is
gone once none does. Clients cache tool lists, so a member may need to reconnect to see a new one.

- An operation is admin-only unless the plugin sets `member`. A member operation must require a
  top-level `machine`. carrel checks that machine against the caller's tenant and passes the
  plugin its VMID, never the name.
- `read_only` operations are also listed on `/mcp/read-only`. A read, and a call with `dry_run`,
  answers at once on one node, as a core read does: no operation, one audit row. An operation
  that sets `dry_run` in its description gets `dry_run` on the start, and must answer `done` in
  its first reply. For any other operation carrel answers a dry run itself, `state` planned: a
  plugin built before the field would run the operation for real.
- A plugin's result keys are added to the answer, as a core tool's result. carrel's own keys
  (`ok`, `error`, `operation`, `state` and the like) are never taken from a result.
- A plugin that fails an operation with `error_code` `invalid`, `conflict`, `not_found`,
  `quota_exceeded`, `capacity_exhausted` or `unsupported` gives the caller that code, its own
  message and the keys of `error_details`. Any other failure is `plugin_failed`.
- An operation may name a `toolset` of the tool contract, such as `machines`, to be listed there
  as well as under `plugins`. `destructive` and `idempotent` become the tool's hints.
- Over HTTP, `GET /v1/tools` lists the tools the caller may call, plugin tools included (marked
  `"plugin": true`). `POST /plugins/v1/tools/<tool>` calls a plugin tool, with the tool's arguments as
  the JSON body. Both take the same bearer token as `/mcp`, and a call is checked and gated as on `/mcp`. Send the same arguments
  with the same `idempotency_key` to poll the operation.
- The control plane checks the arguments against the schema before the call is queued, and again
  against the schema of the node that runs it. A schema may not use `$ref` outside itself, or declare
  `tenant`, `idempotency_key`, `dry_run`, `detail` or `wait_seconds`.
- A core tool's name wins. `catalog_get` lists the plugin tools under `sites[].plugins.tools`. It lists each
  operation left out, with the reason, under `left_out`.
- A call is an operation. On the node with the call's machine, or the first undrained node with
  the plugin, it starts the plugin operation with the key `<operation id>-<run>`. It then polls until done,
  and keeps `progress` and `message` on the operation. A restart polls the same key again.
  `operation_retry` asks after the same key while the last run may still be going. It starts a
  new run under a new key only once the last run is known to have ended.
- The node that runs a call decides its access. A node that reports other `member` or
  `read_only` flags than the first node does not run the tool, as during a rolling update.
- A queued call waits up to 5 minutes for a node to report the plugin (`waiting_for_plugin`),
  as after a control plane restart. A plugin that cannot be reached for 10 minutes fails the
  call with `backend_unavailable`.

#### Plugin objects

A plugin can declare kinds of objects its operations make on a machine, such as a disk snapshot
(#663). carrel keeps a record of each object, so quota, admission and the core actions read it at
once, as they read carrel's own rows. The records are in the `plugin_objects` rows.

- A plugin declares its quota dimensions, each with a default limit, and its object kinds. A kind
  names what one object charges: an amount per object, or times the machine's `cpu`, `memory_mb`
  or `disk_gb`. A dimension may not have the name of one carrel counts itself, such as
  `snapshots`; the operations are then left out, with the reason.
- An operation names its `object_kind`, its `object_effect` (`create`, `delete`, `use` or
  `list`) and the required string parameter that names the object. It must also require
  `machine`. A `list` is `read_only`, names no parameter and answers with the machine's records
  of the kind.
- A dimension marked `measured` counts, once the nodes have sampled the tenant's storage, what
  the tenant's disk objects hold, as `snapshot_gb` does. A create then adds nothing yet, and a
  tenant already over the limit gets no more. Without a fresh sample it counts what was charged.
- An object operation answers as a core action does. carrel adds `delta`, `quota_before` and
  `quota_after`, the record under the kind's name (`snapshot`), the list under its plural
  (`snapshots`) and, for a kind charged to a measured dimension, the storage sample under
  `<kind>_storage` with `<dimension>_counts` (`held` or `declared`). A kind whose keys would be
  carrel's own is left out.
- A disk kind's record keeps the machine's resources and NICs at creation. A `rewinds`
  operation on it is refused once they changed, and while a resize is pending.
- An operation that declares `confirm` requires a string `confirm` that repeats the object's
  name. carrel checks it before anything changes, as a core rollback does.
- Before a create starts, carrel checks the name is free, charges the tenant's quota and, for a
  kind with `disk`, checks the node's storage as for a snapshot. It records the object as
  `creating` and sends the record's id to the plugin as `reservation`. A plugin must refuse a
  start of an object operation without one: an agent built before the field drops it. The agent
  starts it only if the plugin declares the object now as the report carrel charged by did.
- carrel drops a record only on proof the object does not exist: a first start the agent or the
  plugin refused for the run that made the record, or a delete the plugin fails with `not_found`. Any other failure keeps it
  charged and holding. A delete of the object clears it.
- A kind's `holds` names what its objects block: `freeze`, `migrate` (also `node_drain`, which
  leaves the machine with `has_plugin_objects`), `backfill` and `delete`. A kind without
  `delete` dies with its machine: `machine_delete` frees its charge and forgets the records.
- A record keeps the holds it was made with, and the plugin's dimensions keep their limits, while
  no node reports the plugin. An admin sets a plugin dimension with `quota_set` as any other.
- With several sites, `quota_set` and `quota_request` take an optional `site` for a per-site
  dimension (`vcpu`, `memory_mb`, `disk_gb`, `frozen_gb`, `snapshots`, `snapshot_gb`). It writes the
  site's override row and leaves the tenant limit alone; `quota_set` refuses a value below that
  site's usage. Omit `site` for the tenant-wide limit. A grant with an expiry restores the site's
  previous limit, or drops the override if it had none.

#### Plugin operations on a machine

An operation whose schema requires `machine` gets the machine's facts with the start, as
`machine`: VMID, kind, node, CPU, memory, disk, power state and `configuration`, a digest of
what a disk rewind must find unchanged (#663).

- `stopped`: the guest must be stopped while the operation runs. carrel refuses a paused guest,
  and a machine that is provisioning, deleting, migrating or resizing. It shuts a running guest
  down gracefully before the start. A dry run reports `downtime_expected`.
- Once the run has ended, carrel starts the guest again if it was running, and waits for a report
  from the new boot. The result says `power_state` and `power_state_restored`.
- A run whose fate is unknown, such as a plugin that stopped answering, leaves the guest stopped:
  the plugin may still be writing its disk. The error says `machine_left_stopped`. The machine is
  fenced (`plugin_fence`): every other operation on it is refused until `operation_retry` asks
  after the same run and restores the guest when it ends.
- When a retry cannot settle the run (the plugin lost its state, or keeps answering that it has
  no record), clear the fence with `machine_unfence`. It reads the node first and refuses while
  the guest has an active Proxmox task or holds a lock. A lock with no task is stale: check the
  guest, run the `qm unlock` or `pct unlock` the error names, then run it again. The fenced
  operation ends there: `operation_retry` refuses it, because a retry would resume it with the
  power it recorded before the fence. Submit the action again. The guest stays stopped until
  someone starts it.
- A plugin object whose kind holds `delete` outlives a VM that vanished outside carrel: the sweep
  drops the machine, the record stays, keeps charging the tenant and counts against the first
  node's disk, and the plugin cannot delete it without the machine. Check the storage, remove the
  object by hand if it still exists, then forget the record with `plugin_record_forget`
  (`tenant`, `vmid`, `plugin`, `kind`, `record`, `confirm`). It only drops the record and is
  refused while a machine or frozen machine has the VMID, or for up to 2 hours (the plugin run limit)
  after a delete of the record was sent and never heard to end. Until then no new machine of the tenant gets that VMID.
- The tool needs a record whose machine row is already gone. A VM deleted outside carrel while its
  row is `ready` keeps its row: the sweep drops only rows already `deleting`, and `machine_delete`
  refuses a machine whose plugin records hold `delete`. Disable the plugin object first (such as
  `backup_disable`), or recreate the VM, before you delete it.
- Each new run reads the guest's power again, so a retry never runs on a guest the last run
  brought back.
- A run that succeeded is not repeated: when the guest does not come back, a retry only starts it.
- `rewinds`: the operation may bring the disk back to an earlier state. It must also be
  `stopped`. carrel treats the guest's access files as unknown and pushes the principals again.
- The start carries a digest of what carrel did around the operation (`operation_spec`). The agent
  starts it only if the plugin declares the same now. A plugin must refuse a `stopped` start whose
  `machine` does not say `power_state` stopped: an older agent sends none.

#### Installing plugins

The site file lists the plugins a site runs (#662). carrel installs them on every agent node and
removes every plugin the list no longer names:

```json
"plugins": [
  {"name": "snapshot", "version": "1.0.0", "url": "https://github.com/<org>/<repo>/releases/download/v1.0.0/snapshot.tar.gz",
   "sha256": "<64 lowercase hex digits>"}
]
```

- `deploy-go.py` reads the list from `/etc/carrel/site.json` on the host, downloads each `url` and
  checks its `sha256`. The nodes need no outbound access. A bad entry or a wrong checksum stops the
  deploy before anything changes.
- After the control plane is healthy, `configure-nodes.py --agent-service` unpacks each artifact to
  `/usr/local/lib/carrel/plugins/<name>/<version>` and points `current` at it. A plugin restarts
  only when its version or its unit changed. A plugin that changed must then answer Describe and Probe (`carrel-agent -check-plugin`); if it does not, `current` returns to the previous version, which stays, and the run fails. Older versions and their artifacts are removed once the new one answers.
- carrel writes the units, not the artifact. `carrel-plugin-<name>.socket` holds
  `/run/carrel/plugins/<name>.sock`, owned by root with mode 0600. systemd starts
  `carrel-plugin-<name>.service` on the first connection, as a dynamic user that can write only
  its state directory. A plugin that keeps failing is restarted every 5 s, and its socket stays.
- `network: true` lets the plugin open network sockets; without it, it has unix sockets only.
  `env_file: true` reads `/etc/carrel/plugins/<name>.env`, which the operator writes, for
  credentials such as an API token. Make it root's, mode 0600: other plugins can read
  `/etc/carrel`.
- Every plugin service is capped at `TasksMax=256`, `MemoryMax=512M` and `CPUQuota=100%`, so a
  leaking or forking plugin cannot starve the node. Raise one per plugin with `tasks_max`,
  `memory_max` (such as `2G`) or `cpu_quota` (such as `200%`) in its site file entry.
- A plugin removed from the list loses its units and program. Its state directory stays, so a
  plugin listed again keeps its operations.

The artifact is a `.tar.gz` with an executable `plugin` at its top. It serves the contract on the
socket systemd passes it as fd 3 (`LISTEN_FDS=1`), and keeps its state in `$STATE_DIRECTORY`.

#### The snapshot plugin

`plugins/snapshot` takes, deletes and rolls back disk snapshots through the PVE HTTP API (#663).
It has its own release, tagged `snapshot-v<version>`, whose `snapshot.tar.gz` a site file lists
with `network: true` and `env_file: true`. Until the core snapshot tools are removed, their
names win and the plugin's tools are left out.

1. Run `scripts/configure-snapshot-plugin.py` as root on every node that runs the plugin. It
   makes the token `root@pam!carrel-snapshot` with `VM.Audit`, `VM.Snapshot` and
   `VM.Snapshot.Rollback` on `/vms`, and nothing else: power stays with carrel. The secret is
   kept in `/etc/pve/priv/carrel-snapshot.json`, so every node uses one token.
2. The script writes `/etc/carrel/plugins/snapshot.env` (root's, mode 0600) with the API URL, the
   token and this node's PVE name, read from `/etc/pve/local`: it can differ from the host name.
3. It copies the cluster CA to `/etc/carrel/plugins/snapshot-ca.pem`, mode 0644. The plugin's
   dynamic user cannot read `/etc/pve/pve-root-ca.pem`. A second run keeps the token; one that
   finds the token without its secret replaces it. `--remove` takes all of it away.

The plugin saves each run under its idempotency key before it sends the request, and the task's
UPID once PVE answers. A plugin that restarts follows the same task; one whose answer was lost
finds the task by its type and start time, and sends the request again only when PVE has none.
A snapshot name has at least 2 characters: PVE refuses a one-character name.

#### Database schema

The database keeps its schema version in `PRAGMA user_version` (#565). At start carrel refuses a
version newer than it knows, and applies each missing migration in its own transaction. Before the
first one it copies the whole database to `<database>.schema-<from>-<stamp>` (mode 0600) and logs
`schema_migrated` with the copy's path as `backup`. For each version it migrated from it keeps
that newest copy and the oldest earlier one, logged as `first_backup`, and deletes any in between.
Openers wait on `<database>-schema.lock`, so the service and the backup timer never migrate at
once. To roll back across a migration, stop carrel and restore the `backup` copy, or the store
backup, before starting the older release; `first_backup` holds the data from before the first
upgrade, without anything written since. Releases from this one on refuse a newer database; earlier ones
do not check the version.

#### Rolling back to a release before the snapshot plugin

1. Stop carrel first (`systemctl stop carrel`). `carrel -move-snapshots-back` refuses unless
   `carrel.service` is inactive or failed, and while another carrel process holds the store's
   lock file (`<database>.lock`).
2. Run `runuser -u carrel -- carrel -move-snapshots-back` with the newer binary: as the service's
   user, so the lock file and the database stay the service's. It moves the plugin's snapshot records
   back to core rows, so the older release charges each snapshot once. It also removes the
   plugin's tool and quota site rows, so the older release does not treat `snapshots` and
   `snapshot_gb` as plugin dimensions or route snapshot calls to plugin tools. It refuses, changing
   nothing, while a snapshot operation runs or a record is not ready.
3. Start the older release.

A deploy (`scripts/deploy-go.py`) restores the previous binaries when the new version fails its
health check, but it does not run the move back. A failed deploy after the forward move committed starts
the older release with the records still in the plugin ledger, which is how a collision below
happens. After such a rollback, stop carrel and run the move back with the newer binary as above.

If the older release took a snapshot under a name the plugin ledger already holds, it recorded
the existing PVE snapshot as `ready` again, without taking a new one: PVE keeps one snapshot per VM
and name. When the core row and the record agree on configuration and size, both moves merge them
and name the core row they gave up: the move back under `replaced`, the forward move under
`dropped` in the `snapshot_migration` log.

When they differ, a member deleted that snapshot on the older release and took a new one under
other resources, and only PVE can tell which row is right. Both moves then stop with `has a core
row and a plugin record that differ` and change nothing. Compare the 2 rows with
`qm config <vmid> --snapshot <name>`, then, with carrel stopped and the store backed up, delete the
wrong one (`snapshots/<vmid>-<name>` or `plugin_objects/snapshot/snapshot/<vmid>/<name>` in
`objects`) and run the move again. Do not touch PVE, or the tenant loses that snapshot.

#### The backup plugin

`plugins/backup` gives members daily backups of their machines on the site's backup storage, the
newest 7 kept, and a restore over the machine (#572). See
[`plugins/backup/README.md`](../plugins/backup/README.md) for the tools and the token.

1. Run `scripts/configure-backup-plugin.py --backup-storage <storage> --guest-storage <storage>`
   as root on every node that runs the plugin. It makes the token `root@pam!carrel-backup`, apart
   from the freeze plugin's, and writes `/etc/carrel/plugins/backup.env` and `backup-ca.pem`.
2. List the release's `backup.tar.gz` in the site file with `network: true` and `env_file: true`.
3. A site with no backup storage leaves the plugin unsupported: `catalog_get` lists the tools
   under `sites[].plugins.left_out` with the reason.

- Each backup's note is `carrel-backup <site> <allocation id> <run key>`. Never remove such a
  backup by hand while its machine has a schedule; `backup_disable` removes them all.
- Nothing sweeps backups whose schedule record is gone (after `plugin_record_forget`, or a
  restore of an older control plane). List the backup storage, find notes whose allocation id no
  machine has (`machine_get` with `detail=full` shows `allocation_id`), and remove those by hand.
- The plugin removes the state file of a finished run after 30 days, once a day.
- The plugin does not wait for a Proxmox Backup Server's verification. A backup that failed it is
  removed at the next run, and the 7 newest of the others stay.
- A machine with a schedule cannot be deleted, frozen, moved or given a larger disk until its owner
  runs `backup_disable`. A restore is refused while the machine has snapshots.
- A removal Proxmox refuses with 400, 401 or 403 fails the run at once; fix the token, then run
  `backup_disable` again.
- The token no longer holds `Sys.Audit` on the node. After you upgrade the plugin on every node,
  run the configure script once on any node; it removes the old `/nodes` ACLs and the
  `CarrelBackupNode` role. An older plugin still asks for `Sys.Audit` in its Probe, so upgrade it
  first.

#### The freeze plugin

`plugins/freeze` backs a stopped machine up to the backup storage, waits for a Proxmox Backup Server
to verify it (a storage of any other type verifies nothing, and the plugin goes on once the backup
task ended well), and removes the machine; the backup task protects the backup as it writes it; it also restores a frozen machine and removes
freeze backups (#664, #720). carrel calls it under its own `machine_freeze` and `machine_thaw`: none
of its operations is listed as a plugin tool. A frozen machine is a record of the plugin's `frozen`
kind in `plugin_objects` (`freeze/frozen/<vmid>/<vmid>`), which keeps the machine row it froze with.

- List the release's `freeze.tar.gz` in the site file with `network: true` and `env_file: true`,
  on every node that may run a machine.
- Write `/etc/carrel/plugins/freeze.env` (root's, mode 0600) on each node with the variables in
  [`plugins/freeze/README.md`](../plugins/freeze/README.md): the token, this node's PVE name, the
  backup storage (`CARREL_BACKUP_STORAGE`), the guest storage (`CARREL_GUEST_STORAGE`) and the
  site's name (`CARREL_SITE`, the site file's `site`). Copy the cluster CA to
  `/etc/carrel/plugins/freeze-ca.pem`, mode 0644.
- The token needs the privileges that README lists; Probe names any that are missing, and
  `catalog_get` shows the reason under `sites[].features.machine_freeze`.
- The backup storage may be any PVE storage that holds backups. On a cluster of more than one node
  it must be shared, or Probe says unsupported. `node_list` shows under the node's `plugins` which
  of the 2 a freeze does there: wait for the verification, or go on with none.
- Each node must list the storage's backups within 3 seconds, or Probe says unsupported there. A
  node that logs `pvestatd: status update time (10.9 seconds)` checks a storage slowly: on NFS, let
  the node reach TCP port 111 of the server, or have the server reject the port.
  A thaw lists the backup again when it starts, within the 5 seconds the agent gives one plugin
  call, so a node with a slow storage cannot start a thaw either.
- On a Proxmox Backup Server, the account PVE signs in to the PBS with needs `Datastore.Prune` on
  the datastore (for example the role `DatastorePowerUser`), besides `DatastoreBackup`. Without it
  PVE's removal task fails: the plugin reports the backup as kept and protects it again, so thawed
  and deleted machines leave their backups behind. Probe checks the PVE token only, not this
  account.
- After the backup storage changes, a node lists the old one as a former storage, so a machine
  frozen there still thaws from it. Nothing sweeps a former storage: once no frozen machine names
  it, remove its leftover `carrel-freeze` backups by hand, then run
  `configure-freeze-plugin.py --forget-backup-storage` on every node that lists it.
- Upgrade carrel and the plugin together. A plugin from this release answers `verification: none`
  on a storage that is no Proxmox Backup Server, and an older carrel marks such a frozen machine
  `backup_unexpected`. A deploy that stopped half way can leave an older plugin on some nodes: a thaw
  placed there refuses a backup that only the newer plugin reads, and its retry stays on that node.
  Finish the deploy on every node, then run `operation_retry`.
- `backup_storage` and `freeze_verify_wait` in `config.json` are read and ignored from this release
  on; `freeze_release` and `frozen_total_gb` stay.
- A thaw runs on the node carrel places the machine on, so every node needs the plugin.

At its first start this release moves every core frozen row into a record (`frozen_migration` in
the log). It refuses to start, changing nothing, while a freeze, a thaw or a delete of a frozen
machine still runs, while a thaw is begun, or when a row names no carrel backup or still has a
machine row: finish those with the older release first.

#### Rolling back to a release before the freeze plugin

1. Stop carrel (`systemctl stop carrel`).
2. Run `runuser -u carrel -- carrel -move-frozen-back` with the newer binary. It moves the frozen
   machine records back to core rows, so the older release keeps their VMIDs, names and addresses
   taken. It refuses, changing nothing, while a freeze or a thaw runs, while a thaw is begun, while
   a machine names a backup a failed freeze kept (`freeze_backup`) or has a freeze run whose end
   carrel has not heard (`freeze_runs`), which the older release's sweep would not keep.
3. Start the older release. Its node agent thaws a backup the plugin made: each row names the volume
   and its storage.

A failed deploy that restores the previous binaries, and `install-control.py rollback`, run the
move back with the newer binary before they put the older one in place. If it refuses or cannot run,
nothing is put back and carrel stays stopped on the newer release; the deploy says why. Fix what it
names, then roll back again, or start carrel to stay on the newer release. A
rollback with `--database` puts back a copy from before the upgrade, which holds the core rows, and
skips the move back.

## Serve tenants from a public-suffix base domain

Let's Encrypt counts 50 new certificates per registered domain per 7 days. While tenants live under
`winlab.tw`, every tenant wildcard shares that one count with the lab's other sites, so carrel stops
at 30 (`certificate_budget`, PLAN 6.4). A base domain that is on the Public Suffix List (PSL) makes
each `<slug>.<base>` its own registered domain with its own count.

**Only for a new site.** Carrel cannot move an existing site to another `domain` today. Each tenant
domain row keeps its full name (`site.alice.winlab.tw`), and `checkTenantName`
(`internal/carrel/gateway_sources.go`) fails the whole gateway build unless the name is
`<sub>.<slug>.<domain>`. The tenant pair is checked against `probe.<slug>.<domain>` and the origin
pair against the new `origin` host, and `EnsureOriginCertificate` keeps the old origin pair until
renewal is due. So once `domain` changes on a site with tenant domains or an origin pair, every
gateway build fails at once: the gateway keeps its last config, nothing new reaches it for any
tenant, and the new carrel name is never served while the restarted control plane refuses the old
one. Moving existing tenants needs code first (route rename and a coordinated certificate
replacement), tracked on #1391. Do not change `domain` on a running site.

Do the steps in this order on a site that has not started yet.

1. **Register the domain.** Choose it with the maintainer; the choice is tracked on #1370. Use a
   domain that carries nothing else, because tenants get every name under it.
2. **Submit the PSL pull request** to `publicsuffix/list` for the base domain. When it is merged,
   check that the entry is in the published list (`curl -s
   https://publicsuffix.org/list/public_suffix_list.dat | grep -x '<base domain>'`). Let's Encrypt
   uses its own copy of the list, updated with its releases, so wait at least one more Let's
   Encrypt release after the list shows the entry before step 5. Set the flag too early and carrel
   counts per tenant while Let's Encrypt still counts per base domain.
3. **Create the Cloudflare zone** for the base domain and a token that covers only that zone (DNS
   edit, no other zone). Then check it:
   - `dig +short NS <base domain>` returns the Cloudflare name servers.
   - Add a test TXT record in the dashboard and see it from a public resolver
     (`dig +short TXT test.<base domain> @1.1.1.1`); delete it afterwards.
   - List the records already in the zone. Carrel only changes records that carry its owner
     comment (`carrel:...`); a record without one at a name carrel needs blocks it.
     Remove such records before the first start.
4. **Register the new callback at the IdP**: `https://carrel.<base domain>/oauth/callback`, before
   carrel starts, or nobody can sign in.
5. **Set the config** in `config.json` (keys in `internal/carrel/config.go`):

   ```json
   {
     "domain": "<base domain>",
     "domain_is_public_suffix": true,
     "origin": "https://carrel.<base domain>",
     "cloudflare_zone": "<zone id of the base domain>",
     "cloudflare_token": "<the narrow token>"
   }
   ```

   `domain` is the zone tenants get `*.<slug>.<domain>` in. `origin` must be a host under `domain`
   (config validation refuses any other). Then start carrel.
6. **Check it works.** Publish a name for a test tenant with `domain_add` and wait until the
   operation is done, not `waiting` with `waiting_for_certificate`; then
   `curl -sI https://<sub>.<slug>.<base domain>` answers over a valid certificate, and so does
   `https://carrel.<base domain>`. Two `domain_add` calls do not prove the budget is per tenant
   (a shared count under 30 passes as well); that rule is covered by
   `TestCertificateBudgetIsPerTenantOnAPublicSuffix` in `internal/carrel/certificate_budget_test.go`.
   If a `domain_add` waits for a certificate with a `ready_at`, check `domain_is_public_suffix` and
   `domain` and restart carrel.

**Rollback.** Before any certificate is issued, stop carrel and restore the previous
`config.json`. After that, reverting the config alone is not a rollback: issued pairs have moved
the live certificate pointers and the gateway checks them against the configured names, so the
same gateway build failure as above follows. Treat the site as committed to the new domain once
the first certificate is issued.

## Import sources

`machine_import` needs two Proxmox API tokens, both with privilege separation. Staging (#902)
ran with exactly these privileges:

- **Source** (the old host, registered with `source_add`): `VM.Audit`, `VM.Migrate`,
  `VM.Config.Disk`, `VM.Config.CDROM`, `VM.Config.Cloudinit`, `VM.PowerMgmt` and `Pool.Audit` on a
  pool that holds only the guests to import, and `PVEAuditor` on `/storage`. The token then sees
  no other guest.
- **Target** (the node named by `import_target_node`): `Sys.Audit`, `Sys.Incoming`,
  `VM.Allocate`, `VM.Audit`, `VM.PowerMgmt`, `VM.Config.*` (`Disk`, `CDROM`, `Cloudinit`, `CPU`,
  `Memory`, `Network`, `Options`, `HWType`), `Datastore.AllocateSpace`, `Datastore.Audit` and
  `SDN.Use` on `/`. Without `Sys.Audit` the source's `remote_migrate` fails at once, because it
  reads `/cluster/status` on the target.

Put the source secret in `source_dir/<name>.secret` and the target secret in
`source_dir/_target.secret` (owner `carrel`, mode 0600), then call `source_add` without `secret`.
The control plane must reach the source's API port. The infra firewall drops its traffic to
private ranges, so a source on a private address goes in the site file
(`sites/<site>/cluster.json`, installed as `/etc/carrel/site.json`) as
`"import_sources": ["192.168.20.5"]` (`"address:port"` for a port other than 8006); then run
`bootstrap-platform.py --firewall` on the first exit node. Remove the entry and run it again once
the imports are done. On `import_target_node`, the storage named by
`import_hop_storage` (default `local`) must accept `images` and `rootdir`; a stock `local` does
not, and the migration then fails after the guest was shut down. Revoke both tokens after the
imports. The source guest stays stopped with `lock: migrate`, which keeps it from starting next to
the imported copy; remove the lock (`pct unlock` or `qm unlock`) only to roll back or to delete it.

The guest's existing names and public ports come over in the same call with `grants` (PLAN 10.6):
`{"domains": [{"name": "old.winlab.tw", "adopt": true}], "ports": [{"public_port": 25565}]}`.
`dry_run` lists them, and a name that already has records in the zone needs `adopt: true`. The
confirmed import writes them as approved grants, each with an approved request whose reason names
the source and guest, together with the machine record and before it changes anything on the
source. A name's records keep pointing at the old host until the guest runs on the target, or until
the tenant publishes the name with `domain_add` (`name`); ports open with `port_open`
(`public_port`). An import that fails before the source changes gives its grants back, so
`operation_retry` asks for them again. A grant left unused is released after 30 days.

`dry_run` and `confirm` refuse a guest under Proxmox HA, with `protection` set, with a detached
(`unusedN`) disk, with an ISO attached, or with disks on both ZFS and other storage. Fix those on
the source first. Once carrel asked the source to shut a guest down or change it, a failure keeps the
machine as `import_failed`, like a failure after the migration started.

## Roll back an imported machine

`machine_import` moves a guest with `qm remote-migrate` or `pct remote-migrate` (PLAN 10.6). The
source on the old host ends stopped with `lock: migrate` and stays that way for 14 days as the
rollback (PLAN 10.7). To go back:

1. Stop the carrel machine and delete it with `machine_delete`, so the address and names are free.
   A machine still `imported_unverified` (verification did not finish) is refused by the node: destroy
   the guest on `import_target_node` with `qm destroy <vmid>` or `pct destroy <vmid>` first, then
   `machine_delete` releases the record. The import's grants stay with the tenant and are released
   30 days after their last use.
2. On the old host, clear the lock: `qm unlock <vmid>` for a VM, `pct unlock <vmid>` for a CT.
3. Start the source: `qm start <vmid>` or `pct start <vmid>`.
4. Point the Cloudflare records back at the old gateway and check from outside the campus.

Disks that were dropped before the move (the cloud-init disk) are not restored; recreate one if
the old guest needs it. If the import report says `pct stop` was used instead of `pct shutdown`,
check the guest's filesystem after the first start.

A machine in state `import_failed` failed after the source was asked to migrate it: the guest may
exist on `import_target_node` under that VMID, so carrel keeps the record, the VMID and the quota.
Check the target with `qm config <vmid>` or `pct config <vmid>` and the source's task log, then
either finish the move by hand or remove the partial guest on the target and delete the machine.

## Identity provider

`issuer` in `config.json` names the OIDC provider members sign in with. Carrel reads its
`/.well-known/openid-configuration` for the signing keys and the authorize, token and revoke
endpoints. A provider without discovery, or a document whose `issuer` differs or whose endpoint
uses another scheme, gets Keycloak's paths under the issuer. `issuer` must be an https URL, and a
trailing `/` is ignored. The sign-in callback requires `iss` (RFC 9207) only when discovery says
`authorization_response_iss_parameter_supported` is true. A provider whose discovery lists no
`revocation_endpoint` is not asked to revoke. Carrel refuses redirects from the provider.

The `oidc` block names the provider's claims and groups. With `issuer` set, `admin_groups` and
`member_groups` are required: there is no default, and a config without them does not start. The
other fields are optional. WinLab's B09 values are in `sites/b09/config.example.json`:

```json
"oidc": {
  "audience": "carrel-mcp",
  "client_id": "carrel-mcp",
  "client_secret_file": "/etc/carrel/oidc-secret",
  "username_claim": "preferred_username",
  "groups_claim": "groups",
  "admin_groups": ["winlab-admin"],
  "member_groups": ["lab-member/112", "lab-member/master"],
  "project_group_prefix": "winlab-projects/"
}
```

- `audience` is the `aud` every token carries.
- `client_id` is the client Carrel signs members in with. A token names it in `azp`, or in
  `client_id` when it has no `azp` (RFC 9068).
- `client_secret_file` is a file holding the secret of a confidential client. Carrel sends it with
  every token and revocation request. Empty: a public client.
- `admin_groups` and `member_groups` are patterns over group names without the leading `/`:
  `staff/*` matches `staff/phd` but not `staff/phd/old`. A token in none of them is refused.
- `audience` and `client_id` default to `carrel-mcp`, `username_claim` to `preferred_username` and
  `groups_claim` to `groups`.
- A group `<project_group_prefix><name>` makes the member a member of project tenant `<name>`.
  With no `project_group_prefix` there are no project tenants, and the alumni schedule leaves
  existing project tenants alone.
  Carrel stores the tenant as `winlab-projects/<name>` whatever the prefix, so a new prefix keeps
  existing project tenants.

A bad pattern stops the service at start. Carrel keeps its own OAuth proxy, since many providers
have no dynamic client registration: a claude.ai team connector can instead use its own OAuth
client with `client_id`.

## Keys from the portal

With `portal_keys_url` and `portal_keys_token_file` in `config.json`, a creation that has no key
in the request or the tenant reads its creator's key from the portal:

```json
"portal_keys_url": "https://portal.winlab.tw/api/ssh-keys/services/carrel",
"portal_keys_token_file": "/etc/carrel/portal-keys-token"
```

The URL is https, and is a portal SSH service's route (a portal admin makes the service on `/keys/services`);
the file holds its read key, mode 600. carrel asks for one username at a time, the caller's own,
when the call arrives, and keeps the key type and key only. Without these two settings nothing
changes.

The portal key goes into the machine once, at creation. A retried creation (`operation_retry`,
by anyone) uses the key the first attempt read. A key removed from the portal later stays on the
machines made with it. carrel-keys follows the tenant's saved keys only. On the jump host a saved
key opens every machine of the tenant, and a key copied into a machine record opens only that
machine.

## How fast access ends

A member or key that loses access keeps it for at most 24 hours. This is the accepted limit
(#358, #282): a lab certificate stays valid until it expires, on the jump host and on the
machine, and nothing checks a revocation list. A saved key removed with `ssh_key_remove` stops
working on the jump host at the next login, and on a machine that runs carrel-keys at its next
pull. A machine without carrel-keys keeps the keys it was created with. To end access at once,
remove the key from the machine itself or stop the machine.

## Lab SSH CA

With `ssh_user_ca` in `config.json`, every new VM and CT trusts SSH user certificates from the
lab CA (`https://ca.winlab.tw`) for its creator:

```json
"ssh_user_ca": "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEypPi2eUS00sJeJA9ebfrquCmA8reWrgdWSL4yGkfm4bKEuRyPmVJoM72JdUwzhH/v3VWkAkfPQ6sxMtzgruck="
```

The value is one public key with no comment (`public/ssh_user_ca.pub` in `NYCU-WinLab/pki`).
carrel takes the caller's Keycloak `preferred_username` when the call arrives; a caller cannot
name another. In a project tenant (`winlab-projects/<name>`) the principal is `project:<name>`
instead, so every current member of that Keycloak group logs in: the portal puts
`project:<name>` in a member's certificate for each such group. Someone who leaves the group keeps
access until their certificate expires (at most 24 hours). A VM gets `/etc/ssh/ssh_user_ca.pub`, `/etc/ssh/sshd_config.d/50-carrel-user-ca.conf`
(`TrustedUserCAKeys` and `AuthorizedPrincipalsFile /etc/ssh/principals/%u`) and
`/etc/ssh/principals/user` through cloud-init, before sshd first starts; a CT gets the same files
for `root` at creation. ISO installs and images that serve their own ports get nothing. Existing
machines are not changed. Without the setting nothing changes.

Carrel also writes the same drop-in as `/etc/ssh/sshd_config.d/40-carrel-guest-access.conf`, to
replace the one a v0.36.0 template baked in. sshd takes the first value it reads, so on a guest
made with `ssh_user_ca` Carrel's CA settings (`TrustedUserCAKeys`, `AuthorizedPrincipalsCommand`)
win over an image drop-in sorted after `40-`, such as `45-tenant-ssh-policy.conf`. An image that
must keep certificate login off should not be given `ssh_user_ca`. Who may log in is unchanged:
the principals still come from Carrel at login.

A VM made before the lab CA has no CA files. Its owner runs `machine_reset_access`, or recreates
the machine. The reset writes the CA key, the 2 sshd drop-ins, `guest-access.py` and
`/etc/carrel/guest.json` at the next boot, together with the keys. The answer then has
`ca: installed`, and the machine record gets `ssh_user_ca`, `ca_principals` (the caller's
principal, by the same rule as a new VM) and `ca_sync: pull`. A reset skips the CA for a VM that
already has `ssh_user_ca` and for a caller without a portal username. A reset is only for a VM
that Carrel configures through cloud-init, so a CT made before the CA is recreated.

The old admin backfill tool and its node op, which mounted a stopped VM's disk on the node, are
gone, so the node kernel no longer parses a filesystem the tenant controls. Existing guests keep
the old principals path until their owners reset or recreate them: the `principals` answer, the
carrel-keys puller and the principals file push stay while any machine created before the
login-time helper exists.

Check a reset on staging before a release that changes it. Reset a VM made without the CA, then:

1. `machine_get` shows `ssh_user_ca`, `ca_principals` and `ca_sync` on the record.
2. A lab certificate logs in as `user`.
3. `machine_access` with `grant` lets a second member in, and `revoke` refuses the next login.
4. The machine has a new `guest_reports` row after the boot.

The alumni schedule and the portal username lookup need a Keycloak client. Prerequisite:
`keycloak_url`, `keycloak_realm`, `keycloak_client_id` and `keycloak_client_secret_file` must be
configured, and `keycloak_url` + `/realms/` + `keycloak_realm` must equal `issuer`
(`sites/b09/config.example.json` has no such fields, add them).

The Keycloak client must be a separate one: the lookup uses the client credentials grant and then calls
`GET /admin/realms/<realm>/users`, so it needs a confidential client with service accounts enabled, and its
service account needs a narrow realm-management role (`view-users` or `query-users`). The checked-in
`sites/b09/keycloak-client.json` (`carrel-mcp`) is public with service accounts disabled and cannot be reused.
Provision the new client and put its secret in `keycloak_client_secret_file`. Startup validation
passes without this, so a wrong client only shows up when the lookup runs.

The alumni schedule (PLAN 10.3) uses the same client once an hour, and suspends a tenant whose grace has
run out. A member has left when the account is disabled or gone, or is in `alumni_group` (default
`lab-member/alumni`) and in no admin group, no member group and no other group beside it (such as
`lab-member/student`). Give its service account `view-users` (not only `query-users`): a role that hides some of a
user's groups would make a current member look like an alumnus. Project tenants also need
`group-by-path` and the group's members, which `view-users` covers. A 404 counts as "gone" only while the
admin API answers other calls, and any other failure changes nothing for that tenant. Before the first
deploy that carries the schedule, read the grace fields in `tenant_list`: a grace recorded more than
`alumni_grace_days` ago suspends its tenant on the first pass if Keycloak still says it left. Bring one
back with `tenant_resume`; its machines stay stopped.

Never change the cloud-init instance id of a VM by hand: it reruns first boot and regenerates the host keys.
A VM created after #1372 has a pinned id (`carrel-<uuid4>`) in its meta snippet
`local:snippets/carrel-<vmid>-meta.json`, so changing its user-data or migrating it does not rerun
first boot. An older VM has no snippet; its id comes from the SHA-1 of its stored user-data and
network bytes, so never regenerate those files. Only `machine_reset_access` changes a pinned id, on purpose.

Staging check for the pinned id, on a new VM:

1. Change its user-data and migrate it to another node.
2. Run `cloud-init status` and compare the SSH host keys with the ones from before: they are
   unchanged and first boot did not rerun.
3. Run `machine_reset_access`, then check again: first boot does run (`cloud-init status` shows a
   new run). The reset file keeps the host keys, so they stay the same.
The `machine_access` message that tells owners to add files by hand applies only to a machine
without `ca_sync`; a machine created with the CA has a puller and the message no longer applies.

`machine_access` lets the tenant name other members who may log in with a certificate: grant and
revoke take portal usernames, and the machine's principals file becomes its own principal followed
by the grants. A VM's guest reporter (`scripts/guest-report.py`) sends the file it has and writes the
list Carrel answers, so a change lands within 15 seconds while the VM runs; a CT's node pushes the
file with `pct push` when the grants change, so the CT must be running. The machine record keeps
`ca_sync` (`pull` or `push`); a machine created before it has no puller, and the tool says so instead
of saving a grant it cannot apply. `machine_get` shows the list and whether the machine has it
(`lab_ca.applied`). A grant needs no new certificate (the username is in every member's), hand
edits of the principals file are replaced on the next change, and on a CT a grant logs in as root.

The jump host takes the same certificates on its own user, `ca`, so a member needs no saved key:
`ssh -J ca@carrel.winlab.tw user@<address>` (`ssh_jump_certificate` in `machine_get`). `jump@` keeps
taking only keys. A separate user, because the client offers the certificate from `step ssh login`
before its keys and sshd uses the first line that matches: on `jump@` a certificate line would shut a
member out of service ports and teammates' machines that their keys open.

sshd asks the control plane at each login (#1369). `configure-nodes.py` points it at
`scripts/jump-access.py` for `jump` and `ca` (`Match User jump,ca`, `AuthorizedKeysCommandUser nobody`,
`AuthorizedKeysFile none`), and installs the script, the `ca` user and the sshd file. The helper posts
the offered key or certificate to `POST /internal/jump-access` on CT 100 and prints the lines the
control plane answers:

- A key offered to `jump`: the saved key's line, with the machines and ports it opens.
- A user certificate offered to `ca`: one line that forwards to port 22 of every machine whose
  principals file names one of the certificate's principals, so `ca@` reaches exactly the machines
  that let the certificate log in. One line, because sshd uses only the first line that matches.

sshd still checks the certificate's signature, validity period and principal itself. The helper
refuses any answer that is not a forward to a tenant machine (port 22 only for `ca`). Without
`ssh_user_ca` the control plane answers no certificate. A revoked key or grant is gone at the next
login; a connection that is already open stays.

Nothing is pushed to the jump host (#1395, #1396). It keeps no keys file and no certificate map, and
the control plane no longer logs in to CT 102. The helper keeps the last good answer for each key
for 30 minutes. A member who logged in shortly before a control plane outage keeps access for that
long; a key with no kept answer is refused until the control plane is back.

The deploy asks before it stops the control plane. `install-control.py` runs the new helper in CT 102
as `nobody` with `--check` while the old release still serves. When the control plane does not answer,
or CT 102 cannot run a command within 60 seconds, the deploy stops there and the old release keeps
serving. As its last step the deploy asks again and prints a warning when there is no answer. That is the first
check on a first install, on a restore, and for a jump host this deploy configured. To ask by hand, in
CT 102:

```sh
runuser -u nobody -- python3 /usr/local/lib/carrel/jump-access.py --check; echo $?
```

`0` means the control plane answered. `1` prints the reason: the url or token file is missing or
writable by others, or the control plane gave no usable answer.

What the jump host needs, in order, from the first exit node:

1. Run `scripts/bootstrap-platform.py --firewall` (or the site's firewall step), so CT 102's firewall has
   `OUT ACCEPT -dest 10.200.0.3 -p tcp -dport 8080` and the infra nft rules let `10.200.0.4` reach
   `10.200.0.3:8080`. Until then the helper cannot reach the control plane and every jump login is refused.
2. Run `scripts/deploy-go.py` (it ships `jump-access.py`; its install runs `configure-nodes.py` and then starts
   carrel). The run makes the shared token once in CT 100 (`/etc/carrel/jump-access-token`, `carrel` only, mode
   0600), names it as `jump_access_token_file` in `config.json`, and installs the same value in CT 102 as
   `/etc/carrel-jump/access-token` (owned by `nobody`, mode 0600, because the helper runs as `nobody`) with
   `access-url` beside it. The token is never printed.
3. In CT 102, check `sshd -T -C user=jump,host=h,addr=10.200.0.3 | grep authorizedkeys` and the same for
   `user=ca`: the command is `jump-access.py %u %t %k` and the keys file is `none`. Then log in once by key
   and once by certificate.

Upgrading from a release that pushed (0.38.0 or older). Deploy 0.35.0 or newer first and check a
login: from 0.35.0 the jump host asks at login and the pushed files are only a second source. The first
deploy of a release without the push then removes, in CT 102, `jump-sync.py`, `jump-cert.py`,
`/etc/carrel-jump/jump`, `/etc/carrel-jump/certs.json`, the generation files under
`/var/lib/carrel-jump`, and the control plane's forced-command lines in root's `authorized_keys`.
`configure-nodes.py` does this after sshd has the new file. A site bootstrapped earlier keeps
`AuthorizedKeysFile .ssh/authorized_keys /etc/carrel-jump/%u` in `carrel-jump.conf`; the `Match` block
overrides it for both users, so a line left in a keys file admits nobody.

Going back to a release that pushed:

- `install-control.py rollback` puts the older binary back and runs the older release's
  `configure-nodes.py`. That installs `jump-sync.py` and `jump-cert.py` in CT 102 again, from the copies
  the node keeps in `/usr/local/lib/carrel` (a deploy never removes them), and the older control plane
  pushes once they are there. Until then it logs `jump_sync_failed` (6 lines in the staging run), and
  logins keep working through the login-time check.
- After a failed deploy, the installer restores the older binary alone. That control plane logs
  `jump_sync_failed` and answers `jump: unavailable`, because CT 102 no longer takes its push. Logins keep
  working through the login-time check. Deploy again, or run the older stage's `configure-nodes.py`
  (`/var/lib/carrel/go-upgrade-<stamp>/configure-nodes.py`) and restart carrel.
- `bootstrap-platform.py` of this release writes `carrel-jump.conf` without the
  `AuthorizedKeysFile ... /etc/carrel-jump/%u` line. Where it has run, an older release's pushed keys
  file is not read after going back, and logins use the login-time check alone. Run the older release's
  `bootstrap-platform.py` to get the line back.
- `deploy-go.py --release` from a newer checkout still stages `jump-sync.py` and `jump-cert.py` when the
  release archive has them, so 0.38.0 and older install as before.

## Telemetry

With `telemetry_url` in `config.json`, the control plane exports to any OTLP/HTTP collector
(OpenTelemetry Collector 0.166.0 tested). Without it nothing leaves the control plane.

```json
"telemetry_url": "https://otel.example:4318",
"telemetry_token_file": "/etc/carrel/telemetry-token"
```

- `telemetry_token_file` is optional. When set, the file holds a bearer token, mode 600, read on
  every send, and the URL must be https.
- Without a token the URL may be http, for a collector on the same host or a private network.
- Requests go to `/v1/logs`, `/v1/metrics` and `/v1/traces` as JSON, uncompressed.
- Sending never blocks a request. A collector that does not answer costs one
  `telemetry_export_failed` line on stderr a minute.

A stock collector needs only the OTLP receiver:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
exporters:
  debug: {}   # replace with your backend
service:
  pipelines:
    logs: {receivers: [otlp], exporters: [debug]}
    metrics: {receivers: [otlp], exporters: [debug]}
    traces: {receivers: [otlp], exporters: [debug]}
```

### Signals

Every record carries the resource attributes `service.name` (`carrel`), `service.version` and
`service.instance.id` (the host name of `origin`), so one collector can hold several sites.

| Signal | What | Attributes |
|---|---|---|
| Logs | every WARN and ERROR record, at most 20 a minute per message | the record's own, such as `code` |
| Metrics | `carrel.node.*` gauges, once a minute per node (PLAN 9.1 lists them) | `node` |
| Metrics | `carrel.backup.age`, once a minute: seconds since the last complete control backup landed, or since the service started when none has | none |
| Traces | one span per tool call; arguments and results stay out | `carrel.tool`, `carrel.outcome`, `carrel.tenant` (a number) |

The gauges are what the Proxmox metric server does not export: admission's committed and limit
for vCPU, memory and disk, the real use of the pool and the memory, snapshots, and the memory the
running VMs need. Export node and guest metrics with the Proxmox OpenTelemetry metric server.

### Alerts worth having

carrel sends no alerts itself. Point an alerting service at the collector's backend:

| Alert | Rule |
|---|---|
| Pool filling | `carrel.node.storage.utilization` above 0.7 warns, above 0.85 is an error |
| Thin metadata unreadable | `carrel.node.storage.metadata_unreadable` equal to 1 is an error (growth is blocked) |
| Memory saturated | `carrel.node.memory.utilization` above 0.9 |
| Node unreadable | `carrel.node.reachable` below 1 |
| Repair or backup failed | ERROR records such as `reconcile_failed`, `backup_failed`, `certificate_issuance_failed`, `gateway_config_rejected` |
| No backup | `carrel.backup.age` above 93600 (26 hours) is an error |
| Out of room, guest not up | WARN `operation_failed` with `code` `capacity_exhausted` or `guest_not_ready` |
| Site silent | no new `carrel.node.reachable` point for 10 minutes; run the alerting outside the site |

## Service environment key

`service_env_key` encrypts service environments and registry credentials. To rotate it:

1. Generate a new key: `openssl rand -base64 32`.
2. In `/etc/carrel/config.json`, move the current key into `service_env_old_keys` and put the new
   key in `service_env_key`. Restart carrel.
3. New uploads are sealed with the new key. Values sealed earlier (every kept version, the rollback
   target included, and every service's registry credentials) stay sealed with their old key
   until you re-seal them.
4. Count what each key still opens: `carrel -reseal-service-values -dry-run`. It prints
   `{"counts":{"current":N,"old:0":N,"none":N},...}`, where `old:i` is the i-th entry of
   `service_env_old_keys` (from 0). Then re-seal with `carrel -reseal-service-values`, which
   changes only values an old key opens, in one transaction. Run it with the same config and
   database as the service, and take a backup first.
5. When a key's count is zero, remove it from `service_env_old_keys` and restart carrel. A count
   under `none` is values no key opens; those fail as below until the member uploads them again.

Copy the old key exactly: a wrong old key passes validation, and the versions it should open fail.

A version no configured key opens fails when a service host builds it: the host reports
`environment: ... cannot be decrypted with any configured key` (or `registry credentials: ...`),
and the control plane logs `service_value_open_failed`. The member uploads the environment again
with `service_env`, which builds a new version. For registry credentials, the member uploads
them again with `service_registry`, then deploys again.

### Service host keys

Each service host's `carrel-svcd` makes its own key on the first start (`/etc/carrel-fn/env.key`)
and registers the public key. From then on service environments and registry credentials are
sealed to that key, and
carrel cannot open them; `-reseal-service-values` counts them under `host` and leaves them alone.
The first registration seals the host's older values again, then runs `VACUUM` and empties the
write-ahead log, so the database files keep no copy under `service_env_key`. Backups taken before
still hold those copies: they open with `service_env_key`, so keep that key as secret as the
backups until they expire.

After a service host is rebuilt, its agent logs `the control plane holds another key for this
host` with the new fingerprint, and versions sealed to the old key fail. Check the fingerprint on
the host's log, then on the control plane run:

```sh
carrel -trust-service-host-key fn01=SHA256:...
```

Members then upload each service's environment again with `service_env`, after the trust:
an upload before it is sealed to the old key and fails on the rebuilt host.

Rolling carrel or `carrel-svcd` back to a release before host keys is one way for these values: an
older carrel answers 409 for them, and an older `carrel-svcd` keeps asking for them. Members upload
the environments again after such a rollback.

## NetBox sync

carrel can push machines, networks, addresses, published ports and virtual addresses to NetBox. It
is off unless `config.json` has a `netbox` section with `"enabled": true`, `url`, a `token` or
`token_file`, the NetBox `cluster` name and an `owner` (NetBox 4.5+):

```json
"netbox": {"enabled": true, "url": "https://netbox.example", "token_file": "/etc/carrel/netbox-token",
           "cluster": "carrel", "owner": "carrel", "vmid_field": "vmid"}
```

The NetBox operator creates the cluster, the owner and an integer custom field (default `vmid`) on virtual
machines first. Every object carrel creates carries the owner, and carrel changes only objects with
that owner, so scope the token's permissions with it. PLAN 9.4 has the mapping and the permissions.
`machine_get` shows `netbox.last_synced` and `netbox.last_error` for each machine.

The client VPN's addresses sync with no more setup. To show each tenant's WireGuard interface as a NetBox
tunnel too, create a tunnel group, give it carrel's owner, and set `"tunnel_group": "<its name>"`; the token then
needs the `vpn.*` and `dcim.interface` permissions of PLAN 9.4.
Unsetting `tunnel_group` later leaves the tunnels carrel made in NetBox; the NetBox operator removes them.
When the token may create tenants only inside a tenant group, set `"tenant_group": "<its name>"` so each
carrel tenant joins that group.
To let members see their own tenants in NetBox, create a text custom field on tenants and set
`"subject_field": "<its name>"`: each tenant then carries its Keycloak subject (`user:<sub>` or
`winlab-projects/<name>`), which a NetBox permission can match against the signed-in member.

## Database machines

A database machine (`machine_create` with `database`) is a Debian 13 VM with two disks: the boot disk
(`scsi0`) and a data disk (`scsi1`, ext4, label `carrel-pgdata`) mounted at `/var/lib/postgresql`. The
first boot formats the data disk, moves the cluster onto it and writes `/home/user/database.env`.

A branch (`database.branch_of`) of such a machine never copies the parent's boot disk:

1. `branch_copy` on the node clones the template into the branch's VMID, as for any new VM.
2. `branch_data_copy` takes a ZFS snapshot of the parent's data disk, makes a full copy of it and
   attaches the copy as the branch's `scsi1`. The parent keeps running. The copy is full, not a
   snapshot clone, because Proxmox cannot migrate a linked disk on local storage (#1371). So the
   100 GiB limit stays and now counts the data disk.
3. `create` configures the VM. It refuses to start a branch whose `scsi1` is not the recorded copy,
   and it never adds an empty data disk to a branch.
4. First boot mounts the copy by its label, gives the role a new password and writes the branch's
   own `database.env`. It never makes a filesystem and never copies a cluster onto the disk.

Both node steps run before the machine's create job, with carrel's writer released. A copy that fails
leaves the record in `error`; the member deletes the branch and makes it again. The failed copy frees
its own volume. A copy cut off with the node agent (a crash or a reboot) cannot, so `machine_delete`
frees a data copy that the branch's config does not name.

A data-disk branch needs ZFS guest storage on the node: only a snapshot gives the copy one point in
time. On an LVM thin pool the branch is refused before anything is made ("needs ZFS guest storage").
A database on such a node can still be created; it cannot be branched.

When the first boot of a branch fails, `cloud-init status --long` in the guest names the reason:

| Message | Meaning |
|---|---|
| `this branch has no copy of its parent's data disk` | No filesystem labelled `carrel-pgdata` is attached |
| `the copy of the parent's data disk holds no database` | The parent's own first boot never finished |
| `the parent's data is not for PostgreSQL <N>` | The template installs another major version than the parent runs |

What the branch does not get: packages, `/etc/postgresql` edits, and anything else on the parent's boot
disk. This replaces the machine-id and host-key reset that a whole-disk copy needed (#1260).

A database made before the data disk (#1374) has no `scsi1`. Its branch is still a full clone of the
whole disk, at most 100 GiB, and its first boot detects the copy and takes a new identity. Nothing
migrates such a database; a member who wants the new layout dumps and restores into a new database.

## Known limits

Lost-key console recovery remains unavailable. Control backups include SQLite, configuration and
certificates, not tenant disks. Full tenant disaster restoration and install-from-scratch acceptance
remain separate release gates.

## B09

WinLab's own site. Its files are `sites/b09/cluster.json` and `sites/b09/config.example.json`.

- Guest storage: the ZFS pool `local-zfs`.
- Shared storage for CT templates, ISOs and imports (`content_storage`): the NFS storage `rs822rp1`.
- Package mirror (`apt_mirrors`): NYCU's.
- `jump_exempt_sources`: `140.113.0.0/16`, the campus NAT.
- `site`: `b09`, so DNS records carry `carrel:b09:`, the tag a site with no `site` also writes.
- OIDC groups: `winlab-admin` for admins, the `lab-member/...` groups for members, and project
  tenants under `winlab-projects/` ([Identity provider](#identity-provider)).
- Rollout history: [b09-rollout-record.md](b09-rollout-record.md).
