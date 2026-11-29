# freeze

The carrel plugin for parking machines (#664): carrel's `machine_freeze` and `machine_thaw` run its `freeze` and `thaw` operations through the
Proxmox VE HTTP API. A frozen machine is a record of the `frozen` object kind; it charges
`frozen_gb` and keeps the machine's name, address, domains and ports.

`freeze` runs: the plugin takes a stop-mode backup of the stopped machine to the backup
storage (`vzdump`, which also protects the backup), waits for the backup server to verify it, then removes the machine
from the node. A failed, unverified or cancelled backup is removed and the machine stays.
Only a Proxmox Backup Server verifies a backup. The cluster's storage configuration gives the storage's type
before the backup starts, and the run keeps it: on any other type (a directory, NFS) the plugin does
not wait, and goes on once the backup task ended well and the backup is on the storage with a size
(#992). The type decides, never a backup that lacks a verification state: on a Proxmox Backup Server
such a backup is one that is not verified yet. The result's `backup.verification` is `ok` or `none`. If the
removal itself fails the backup is kept, since a half removed machine leaves it the only whole copy.
The PVE task's UPID is stored under the idempotency key in `$STATE_DIRECTORY`, so a restarted plugin
finds the task again. The core checks the site's release list (public IPs, special ports and
domains) before it calls the plugin; the plugin refuses a running machine and one with snapshots.
carrel does not route to the plugin until the last sub-issue of #664.

`thaw` restores the backup under the old VMID (`qmrestore` or `vzrestore`, every disk to the
site's guest storage, as the node agent does), checks that the guest is there, unlocked and named as the frozen record
says, and returns. It never removes the backup: until carrel has committed the live row the backup is the only copy. carrel sends the frozen record's facts as the machine:
`vmid`, `kind`, `name`, `backup_volid`, `backup_storage` and `backup_note`. A restore that fails
keeps the backup, and a half it left locked is removed. PVE destroys a locked guest only with
`skiplock`, which only `root@pam` may set and never an API token: when it refuses, the thaw fails
with the backup kept and says so, and an admin on the node removes the half with
`qm unlock <vmid> && qm destroy <vmid> --purge` (`pct` for a container) and asks again. Unlocking
alone is not enough: an unlocked half looks like the machine or like another guest. A thaw that
finds a guest with the machine's name while the backup is still on the storage, and did not restore
it in its own run, refuses and keeps the backup; an admin removes the guest as above if it is a
half, or removes the backup with `frozen-delete` if it is the machine. The result always carries
`thaw_backup` (`volid`, `note`) and `backup_removed` is false; carrel removes the backup afterwards
with `frozen-delete`. A thaw asked again with the same key returns the saved result and changes nothing.

Two operations are for admins only. `frozen-delete` removes a frozen machine's backup (`volid`, and
`note` to match the record), and with `vmid`, `kind` and `name` first removes a cut-off restore of
that machine. `backup-sweep` lists the freeze backups no record names (`keep` notes, `keep_keys`
run keys, `keep_volids`) and, only when `older_than` is given, removes the listed ones older than
that many seconds. PVE removes a backup in a task, which the plugin follows across calls and never
waits for inside one: `frozen-delete` stays running until the task ends, and the sweep lists a removal
whose task still runs under `pending`. A freeze note names the site (`carrel-freeze <site> <key>`), as the node agent's
did since #202: the sweep, and `frozen-delete` without a `note`, touch only this site's backups on
the site's backup storage, so another site may freeze into the same datastore.

## Settings

The plugin reads its own environment, never the control plane config:

| Variable | Meaning |
|---|---|
| `CARREL_PVE_URL` | `https://localhost:8006` unless set |
| `CARREL_PVE_TOKEN` | `PVEAPIToken=<user>!<token>=<secret>` |
| `CARREL_PVE_NODE` | the PVE node name |
| `CARREL_PVE_CA` | `/etc/carrel/plugins/freeze-ca.pem` unless set |
| `CARREL_BACKUP_STORAGE` | the backup storage to freeze to |
| `CARREL_GUEST_STORAGE` | the site's guest storage (the node agent's `storage`), where a thaw restores the disks |
| `CARREL_TENANT_POOL` | the PVE pool a thaw restores the machine into; `configure-freeze-plugin.py` creates `carrel-tenants` and writes it. Unset, a restore names no pool. PVE checks `VM.Allocate` on `/vms/<vmid>` or `/pool/<pool>` for it |
| `CARREL_SITE` | this carrel site's name, the site file's `site` (such as `b09`); every backup note names it |
| `CARREL_FREEZE_VERIFY_WAIT` | seconds to wait for a backup's verification on a Proxmox Backup Server, 0 to 3600, `1800` unless set |

Probe says unsupported when the node does not have the backup storage, when the storage is disabled
or does not hold the content type `backup`, or when it is local to each node on a cluster of more
than one node (a thaw runs on any node, and would not find the backup). It also asks the node to
list the backups on the storage and says unsupported when that takes more than 3 seconds: a freeze
reads that list as it goes, inside the 5 seconds a plugin has to answer. PVE checks a storage before
it lists it, and on NFS that check waits 10 seconds when the node cannot reach port 111 of the
server. When the plugin is supported, its `reason` says which of the 2 a freeze does here: wait for
the verification, or go on with none.
Probe also says unsupported when no backup storage, guest storage or site is set, or when the token lacks `VM.Audit`,
`VM.Backup`, `VM.Allocate` and `VM.Config.Options` on `/vms`, `Datastore.Audit`,
`Datastore.AllocateSpace` and `Datastore.Allocate` on the storage, `Datastore.AllocateSpace` on the
guest storage, `Sys.Audit` on `/nodes/<node>`, or `SDN.Use` on `/sdn/zones/tenants` and
`/sdn/zones/private`. `VM.Config.Options` clears the machine's `onboot` before the backup; `Sys.Audit`
lets the plugin see starts of the machine by any user, which prove it unchanged before removal;
`SDN.Use` lets a restore put the NICs back on their networks, which PVE checks for any user but
`root@pam`.

On a Proxmox Backup Server storage, the account PVE signs in to the PBS with must also be able to remove a
backup: `Datastore.Prune` (for example the role `DatastorePowerUser`) on the datastore, besides
`DatastoreBackup`. PVE removes a backup in a task, and without that privilege the task fails; the plugin
follows it, reports the backup as kept, puts its protection back, and the backup stays on the storage. PBS
also checks that the account owns the backup group, so after the account changes, `DatastorePowerUser`
alone may not be enough.

## Build

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=1.0.0" -o plugin ./plugins/freeze/cmd/freeze
tar -czf freeze.tar.gz plugin
```

## Test

```sh
go test -race ./plugins/freeze/
```
