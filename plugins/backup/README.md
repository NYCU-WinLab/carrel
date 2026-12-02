# backup

The carrel plugin for scheduled backups of running machines (#572): `backup_enable`,
`backup_disable`, `backup_run`, `backup_restore` and `backup_list`, through the Proxmox VE HTTP API.

A member turns a machine's daily backup on with `backup_enable`. carrel keeps a `schedule`
record for the machine and charges the tenant's `backups_gb` quota 7 times the machine's
`disk_gb`. Each `backup_run` writes a snapshot-mode backup to the site's backup storage while the
machine keeps running, then keeps the machine's newest 7 backups. A backup that failed a Proxmox
Backup Server's verification counts for nothing and is removed. `backup_restore` restores one
over the stopped machine, refused when the machine's CPU, memory, disks or NICs changed since
that backup. `backup_disable` removes every backup of the machine. A machine with a schedule
cannot be deleted, frozen, moved or given a larger disk, and a restore is refused while the machine has snapshots.

Every backup carries the note `carrel-backup <site> <allocation id> <run key>`. The allocation id
is carrel's id of the machine, so a VMID used again later never shows the first machine's backups.
The freeze plugin's sweep reads only `carrel-freeze` notes.

## Install

1. Run `scripts/configure-backup-plugin.py --backup-storage <storage> --guest-storage <storage>`
   as root on every node that runs the plugin. It makes the token `root@pam!carrel-backup`, writes
   `/etc/carrel/plugins/backup.env` and copies the cluster CA to
   `/etc/carrel/plugins/backup-ca.pem`.
2. List the release's `backup.tar.gz` in the site file with `network: true` and
   `env_file: true`.

The environment holds:

| Variable | Meaning |
|---|---|
| `CARREL_PVE_URL` | `https://localhost:8006` unless set |
| `CARREL_PVE_TOKEN` | `PVEAPIToken=<user>!<token>=<secret>` |
| `CARREL_PVE_NODE` | this node's PVE name |
| `CARREL_PVE_CA` | `/etc/carrel/plugins/backup-ca.pem` unless set |
| `CARREL_BACKUP_STORAGE` | the backup storage; without one, Probe says the site has none |
| `CARREL_GUEST_STORAGE` | the guest storage a restore puts the disks on |
| `CARREL_SITE` | the site file's `site` |

The token needs `VM.Audit` and `VM.Backup` on `/vms`;
`Datastore.Audit`, `Datastore.AllocateSpace` and `Datastore.Allocate` on the backup storage;
`Datastore.AllocateSpace` on the guest storage; `Sys.Audit` on the node; and `SDN.Use` on
`/sdn/zones/tenants` and `/sdn/zones/private`.

## Build

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=1.0.0" -o plugin ./plugins/backup/cmd/plugin
tar -czf backup.tar.gz plugin
```

## Test

```sh
go test -race ./plugins/backup/
```

The tests run the plugin against a fake PVE API over TLS.
