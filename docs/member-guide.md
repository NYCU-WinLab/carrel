# Member guide

For lab members and their agents: connect, create machines, publish services, share and freeze them.

## Status and connection

The first B09 deployment is running at **https://carrel.winlab.tw/mcp** (Streamable HTTP,
OAuth through the WinLab Keycloak realm). Install for all projects in Claude Code:

```sh
claude mcp add --scope user --transport http carrel https://carrel.winlab.tw/mcp
claude mcp login carrel
```

Or install in Codex:

```sh
codex mcp add carrel --url https://carrel.winlab.tw/mcp --oauth-client-registration dcr
codex mcp login carrel --oauth-client-registration dcr
```

Run login in an interactive terminal, sign in with your WinLab account, and allow the application
in the browser. Complete each client's login before starting the next. Start a new client session
after setup so it loads the new MCP configuration.

Login persists across browser and Carrel restarts. Access tokens last five minutes; the client
automatically renews them with a Keycloak offline token. Carrel does not impose a fixed expiry on
that token or its authorized client registration. Keycloak still enforces its offline session idle
and revocation policies; revoking Carrel in the [WinLab account console](https://auth.winlab.tw/realms/winlab/account/)
ends renewal. Removing lab membership blocks renewal; issued access tokens expire after five minutes
(with a small clock-skew allowance).
Signing out of the browser alone does not revoke offline access. Client logout removes its saved credentials;
clients supporting OAuth revocation can also call the advertised revocation endpoint.
Existing logins created before 0.4.1 need one new login to obtain offline access.

Other MCP clients can use the same URL and OAuth discovery. Dynamic registration accepts
loopback callbacks and the explicitly configured ChatGPT and Claude callbacks. A new hosted client's callback
must be added by an administrator; arbitrary callback origins are refused.

Signing in accepts the lab use rules; eligible personal and project tenants are created automatically
on first use. There is no separate policy acknowledgement or registration step.
Use Carrel only for authorized lab work; abuse, scanning other tenants and outbound SMTP are prohibited.

A request for one machine needs only `machine_create` with a name and public key (or previously saved keys).
It defaults to a prepared **Debian 13 minimal VM with 1 vCPU, 1 GiB RAM, 10 GiB disk and 1 GiB swap**.
The `debian-13-minimal` image includes SSH, cloud-init, Python for Carrel management, QEMU guest
agent, unattended security updates, curl, rsync and growpart. Node, Docker and compilers are not
preinstalled. Build applications on a suitably sized development machine and deploy their runtime
artifacts, or request a larger development VM for builds and Docker stacks.

Choose `image="debian-13"` or `image="ubuntu-24.04"` for the prepared development environment.
These images default to `small` (2 vCPU, 2 GiB RAM, 20 GiB disk) and include GCC/G++, make, CMake, Python with pip/venv, Node.js 24 LTS with npm,
Docker with Compose, Git, curl, jq, unzip and pkg-config. Docker starts automatically; the VM user
belongs to the docker group (equivalent to root access within their own VM). Use a Python venv
for project dependencies. CTs default to Debian 13, `tiny`, and no swap; use a VM for Docker.

| Preset | vCPU | RAM (GiB) | Disk (GiB) |
| --- | ---: | ---: | ---: |
| `tiny` (minimal default) | 1 | 1 | 10 |
| `small` | 2 | 2 | 20 |
| `medium` | 4 | 8 | 40 |
| `large` | 8 | 16 | 80 |

An explicit `size` replaces the image's default preset; individual `cpu`, `memory_mb` and `disk_gb`
override that preset. VM swap defaults to 1024 MiB within the disk; `swap_mb=0` disables it.
Resource choice and image choice are independent: a larger minimal VM still has a minimal environment.
`catalog_get.images` reports each image's environment, default size and default swap.
`catalog_get.vm_environment` identifies the environment installed at the current site. Admission checks run within
creation, so discovery and previews are optional. The call waits up to 55 seconds for SSH and
initialization readiness. If still pending, use the returned operation ID to continue waiting.

VM `runcmd` accepts command argument arrays with up to 64 KiB of UTF-8 data per argument.
The complete MCP HTTP request remains limited to 256 KiB. Small bootstrap scripts can include
application files directly; transfer larger projects over SSH with scp or rsync after creation.
Oversized arguments are rejected before queueing or reserving resources, including in previews.

## Everyday requests

Use the known machine name directly. Normal member work does not need operator memories,
infrastructure runbooks, hypervisor access, or a preliminary list/quota/catalog call.
Choose the tenant only for project resources or an explicitly selected account.
For feature questions, use `catalog_get`. Its `sites` list each site's features (snapshot, machine_freeze, machine_migrate, image_import, domains, srv_names, site_names, services) with `available` and, where missing, the `reason`; a tool of a missing feature fails with `unsupported` and names the sites that have it. If tool discovery is necessary, list names first and
inspect only the relevant tool definitions instead of dumping every description and repeated instructions.

| Request | Direct tool call |
|---|---|
| Create a sandbox | `machine_create(name="sandbox")`, using saved keys or an inline public key |
| Show status or connect | `machine_get(machine="sandbox")` |
| Start or wake a VM | `machine_power(machine="sandbox", action="start")` |
| Gracefully turn it off | `machine_power(machine="sandbox", action="shutdown")` |
| Restart | `machine_power(machine="sandbox", action="reboot")` |
| Pause / continue a VM | `machine_power(machine="sandbox", action="pause" / "resume")` |
| Change RAM | `machine_resize(machine="sandbox", memory_mb=4096)` |
| Turn on nested virtualization (KVM, Mininet) | `machine_resize(machine="sandbox", nested_virt=true)`, then shut the VM down and start it |
| A PostgreSQL database | `machine_create` with `database: {name}`; the connection string is in `~/database.env` on the machine, read over SSH |
| A copy of a database to try things on | `machine_create` with `database: {branch_of: "<machine>"}`; a new machine with the parent's data as of now and its own password in `~/database.env` |
| Save / restore disk contents | `snapshot_create` / `snapshot_rollback` with the machine and snapshot name |
| Back up every day / restore a backup | `backup_enable` with `schedule: daily`, then `backup_list` and `backup_restore` with the backup's time |
| Publish a running service | `domain_add` for HTTPS, `port_open` for TCP/UDP |
| Permanently remove it | `machine_delete(machine="sandbox", confirm="sandbox")` |

A database keeps its data directory (`/var/lib/postgresql`) on a data disk of its own. A branch is a
clean machine with a copy of that disk, so it has the parent's databases, roles and rows, and nothing
else from the parent:

- Packages and files outside the data disk are not copied. Install extensions that came from `apt`
  again, and repeat edits under `/etc/postgresql`.
- The branch has its own address, SSH host keys, server certificate and password. The parent's
  password does not work on it, and the parent's `database_access` grants do not carry over.
- The data disk of the parent can be at most 100 GiB, and the branch keeps its size.
- A database made before the data disk has none. Its branch is a copy of the whole disk (at most
  100 GiB), which then takes its own identity at first boot.

Member infrastructure mutations wait up to 55 seconds by default, so quick actions finish in one
call. Inspect the returned operation. A successful result needs no extra poll/list/quota call.
Only pending jobs need `operation_get`. Set `wait_seconds=0` for immediate submission.
Successful responses default to a concise outcome, machine/access details and nonempty resource
delta. Use `detail="full"` for complete accounting and internal identifiers; durable results always
retain those details. Successful deployment summaries omit internal allocation bindings and cleanup
receipts; machine access, declared connections and public endpoints remain. Previews, errors, partial
cleanup and recovery instructions are preserved.
`machine_list` reports recorded state without probing every guest. `machine_get` observes power
and SSH now. Guest reports expire after 120 seconds; stale or previous-boot reports become unknown.
Live power or an SSH banner alone cannot imply healthy applications. Bootstrap failures remain
immediate; application checks get a 120-second warm-up window after initialization completes.
The deadline persists across control restarts. An explicit retry starts a new verification window.

Start also resumes a paused VM. Start, resume and reboot wait for SSH and initialization readiness;
reboot and a stopped-to-running transition require a fresh boot report. Repeating start, shutdown,
pause or resume in the requested state is safe. A repeated reboot is another reboot unless the same
idempotency key identifies a lost submission.

Pause freezes VM execution in RAM. It retains memory allocation, disks and quota, and cannot
survive host power loss. It sets automatic boot off until resume/start. CT pause/resume is
unsupported because PVE's CT suspension is experimental disk checkpointing. Graceful shutdown/reboot resume a paused VM as needed within the same operation. `stop` force-powers off and is only for explicit force-stop
requests; graceful shutdown never falls back to it. Shutdown preserves disks and reservations.
Deletion permanently removes disks, snapshots and grants, and must represent explicit deletion
intent. Its `confirm` field records that authorization; it does not require a redundant preview.

Only send the resource fields requested when resizing. CPU/RAM reductions require a stopped guest;
do not stop running work without authorization. Running guests may require a restart for configured
CPU/RAM changes. Disk shrinking is unsupported. `machine.resize` separates confirmed allocation
from unverified guest capacity and supplies owner SSH inspection/growth steps. VM disk growth does
not prove that the partition and filesystem grew; verify them before reporting usable space. Snapshot rollback restores disk contents, not a
paused process or RAM; resume or shut down a paused VM before disk rollback. Publishing configures routing; verify the actual application separately.

Save the client's chosen public key once with `ssh_key_add` to omit `ssh_keys` on future creations.
If no saved key is known, read only the known default public key and pass it inline. Do not inspect
unrelated SSH aliases or scan private keys. Inline public keys are not saved automatically.

A creation takes its keys from the first of three places that has one: `ssh_keys` in the request,
the keys saved in the tenant with `ssh_key_add`, then the creator's key on the lab portal's Keys
page (`portal.winlab.tw/keys`). A member who keeps a key on the portal creates machines without
passing or saving one. The portal picks which of the member's keys it serves; a portal that cannot
be reached reads as no key, and the creation asks for one.

The key is copied at creation. Removing it on the portal later does not remove it from machines
that already exist. Through the jump host, an inline or portal key reaches only the machines whose
record holds it, the ones created with it. A key you add by hand to another machine's
`authorized_keys`, or to a machine created with no key, gets no jump host forward to it. To reach
every machine of the tenant through the jump host, save the key with `ssh_key_add`.

With the lab SSH CA set (`ssh_user_ca`, below), every new VM and CT also trusts a lab certificate
that names its creator: run `step ssh login --provisioner winlab` once a day (the `lab-ssh` skill in
`nycu-winlab/marketplace` automates it) and ssh in with no key on the machine. The keys above still
work. The machine's `/etc/ssh/principals/<login user>` lists who may log in with a certificate,
one Keycloak username per line; Carrel writes it at creation and will manage it later, so edit it
knowing a later Carrel change may rewrite it.

## Shared machines in a group tenant

A machine trusts only its creator's key at first. To let every member of the tenant in, the owner
installs carrel-keys once over SSH:

```sh
f=$(mktemp) && curl -fsSL https://carrel.winlab.tw/apps/v1/keys/install.sh -o "$f" && sudo sh "$f"; rm -f "$f"
```

Every minute the machine pulls the keys saved in its tenant with `ssh_key_add`. sshd accepts them
for `user`, after the key files it already reads. A key removed with `ssh_key_remove` stops working
within a minute, unless it is also in `~/.ssh/authorized_keys`: the keys a machine got at creation
live there, and only the owner removes them. Each line names the member who saved it. Pass `--user NAME` for another login user, and `--remove` to
uninstall. Installing it means trusting Carrel with the machine's logins: a key saved in the tenant
gets in.

Use `whoami` for the running `service.version`, your default tenant, capabilities and all personal/project quotas, including
used, limit and remaining. `catalog_get` also returns the version, images, size presets and VM/CT restrictions; `capacity_get` reports
shared physical capacity and admission headroom without exposing other tenants' machines.
`quota_get` refreshes one tenant. `memory_mb` and `swap_mb` mean **MiB**; `disk_gb` means **GiB**.
`machine_get` returns readiness, access rules, SSH and timestamped `runtime` power state/uptime;
it does not return the raw hypervisor payload. Use `machine_metrics` for detailed usage.

Personal and project tenants default to **8 machines / 8 IPs**, with aggregate limits of 16 vCPU,
32 GiB RAM and 200 GiB disk. Eight `tiny` VMs use 8 vCPU, 8 GiB RAM and 80 GiB disk. Increasing
CPU after filling that allocation requires releasing CPU quota or an approved quota increase.
Stopping or pausing a VM retains its reservations. Available quota does not reserve physical
capacity; creation and growth also pass the node's admission checks.
Each machine's SSH occupies one of 10 tenant public ports, so eight machines leave two ports for
additional TCP/UDP publications. A machine created with `public_ssh=false` takes no port: it is
reached through the platform jump host (`ssh -J jump@carrel.winlab.tw user@<address>`, and the
returned `ssh_config` sets `ProxyJump`), so a tenant can have more machines than ports. Tenant HTTPS domains use the gateway without consuming these ports.
`vip_add(name="api", machines=["cp1", "cp2", "cp3"])` keeps a virtual address (`.251` to `.254`
of the tenant network) that those machines may hold, for keepalived or kube-vip. Use unicast peers:
VRRP multicast is dropped. `port_open(vip="api", ...)` and `domain_add(vip="api", ...)` publish the
address instead of one machine, so the public entry follows whichever machine holds it.
`domain_add(sub="*")` is a catch-all: every single-label name under the tenant without a domain of
its own goes to one machine and port, so an ingress controller can route by Host. It counts as one
domain. The gateway ends TLS and forwards plain HTTP with the original `Host` header,
`X-Forwarded-For` and `X-Forwarded-Proto`; WebSockets pass through.
Defaults for domains (10), networks (4), snapshots (4) and snapshot space (200 GiB) are unchanged.

When a preview is wanted, dry-run `machine_create` for one VM, or use the read-only `deployment_plan` for a group of new
machines, allowed connections and public endpoints. Plans resolve names within the selected tenant and check
their aggregate quota and capacity. Previews return `quota_before`, `delta`, `quota_after`,
`requirements` and `ready_to_apply`; they reserve nothing and write no resources. They record an
audit entry. No follow-up list or quota call is needed to establish that a preview did not create anything.
Missing SSH keys are reported as a requirement, so resource planning can still finish.
`next_action` identifies missing requirements or directs the agent to `deployment_apply`.
`deployment_plan` is the complete preview; `deployment_apply` has no dry run.

For example, “an app and a database; only the app can connect to database TCP 5432;
publish the app over HTTPS” becomes this `deployment_plan` specification:

```json
{
  "machines": [
    {"name": "app", "kind": "vm", "image": "ubuntu-24.04", "network_access": "restricted"},
    {"name": "db", "kind": "vm", "image": "debian-13", "network_access": "restricted"}
  ],
  "connections": [{"from": "app", "to": "db", "protocol": "tcp", "port": 5432}],
  "publications": [{"machine": "app", "protocol": "https", "port": 80, "sub": "web"}]
}
```

Use that same specification with `deployment_apply` after supplying a public SSH key and the
application setup (`packages`, `runcmd`, optional `health_checks`). No application is installed by
this networking example. Publications can also reference an existing machine, or use `tcp`/`udp`
to request an assigned public port. Machine names belong to the selected tenant; no host, bridge,
VLAN, gateway or proxy selection is needed. The result includes SSH commands, connection rules and
public endpoints. `verification: routing_configured` means routing and TLS setup succeeded;
the agent must still test the actual application from its intended client.

`network_access=restricted` accepts declared connections, public port/domain grants and platform
access. Internet egress remains available. It filters the primary NIC only: private experiment
NICs stay unfiltered, so any machine the member attaches to the same private network reaches it
there. The compatible default, `tenant`, allows traffic within the tenant.
Choose `restricted` explicitly when only designated callers should reach a service.

For an existing database, submit the authorized ingress change together with its allowed caller:

```json
{
  "access": [{"machine": "db", "network_access": "restricted", "confirm": "db"}],
  "connections": [{"from": "app", "to": "db", "port": 5432, "protocol": "tcp"}]
}
```

Use `deployment_plan` for a requested preview, or `deployment_apply` for an authorized change.
The preview explains lost or added same-tenant connectivity. Machine identity and disks remain;
SSH routes, publications and existing explicit peer grants are preserved and visible in the result.
Remove unwanted old grants explicitly.
Changing back to `tenant` grants same-tenant ingress again. Rollback restores only a policy still
owned by that operation, never a newer edit or a replacement machine.

Managed NICs attached to stopped/paused VMs return `pending_guest_start` or `pending_guest_resume`
without starting them. The next authorized start/resume verifies a new interface report.
NIC removal from a paused VM requires an authorized resume or shutdown first, because the guest
cannot acknowledge hot unplug while paused. The request fails before changing its configuration. Running guests
require the reported address and MTU. Summaries retain private IPs, named NICs and ingress rules.
Route lists resolve machine names and endpoints; confirmed removals return `state=deleted`.

Follow typed recovery guidance before retrying: revise input, resolve capacity or prerequisites,
repair the retained guest, finish cleanup, or retry infrastructure. Deterministic input conflicts
are not requeued unchanged. Quota requests specify total limits, enforce fixed address ceilings,
and deduplicate tenant-scoped idempotency keys. Approval rechecks expiry and current limits.

HTTPS certificate preparation uses a durable stage outside the infrastructure writer, allowing
unrelated work during DNS propagation. Changes to the same machine remain ordered.


For creation, pass your **public** key inline or save it with `ssh_key_add`. Only actual creation
returns allocated identifiers and the public SSH command. VM user: `user`; CT user: `root`.
For an authorized group, call `deployment_apply` directly, or apply the same specification as a previous
`deployment_plan`. Creation returns a durable `operation` and waits up to 55 seconds by default.
Set `wait_seconds=0` for immediate submission. Other member infrastructure mutations also wait up to 55 seconds.
**Queued is not a capacity reservation or success**. A completed creation includes SSH and readiness in
`operation.result`; no polling call is needed. Otherwise, `operation_get` with an ID waits up to 55 seconds
(set `wait_seconds=0` for an immediate status). Poll at the returned interval, inspect the terminal state,
and follow `next_action`. Certificate-budget waits return `waiting` and `ready_at`, release the
infrastructure writer and resume automatically. Use `operation_retry` to resume a failure.
`done` is true once an operation has finished. `operation_cancel` ends an operation that has changed
nothing yet (still queued, or waiting its turn), and asks a running plugin operation to cancel; `operation_retry` runs it again later.
If a machine migrated to another node while a plugin operation was unfinished, a retry still waits for the node that ran it, because running it on a second node could run the work twice. When the retry fails with `unsupported`, submit the request again.
An invalid request with no remaining reservations returns `next_action=revise_request` instead:
correct the input, preview it and submit a new request. Retrying the old operation repeats its original arguments.
Supply a stable `idempotency_key` when submitting;
resending identical arguments with that key returns the original job. Changing only `wait_seconds`
does not change the operation identity. `on_failure=rollback` (default)
cleans up only resources introduced by a deployment; `keep` preserves them for diagnosis. Failed
cleanup retains allocations and reports the remaining resources. Retry `cleanup_failed` to finish
cleanup, then retry the resulting `rolled_back` job if a fresh deployment is wanted.

A successful result may carry `suggestions`: at most one Carrel feature that fits the task but is
not in use yet, as `{tool, why, args}`. The rules live in `internal/carrel/suggestions.go`:

| Trigger | Suggestion |
| --- | --- |
| `domain_add` or `machine_get` on a machine that serves HTTPS and has no app | `app_link` |
| `machine_create` with an inline key that is not saved | `ssh_key_add` |

Each machine also returns `ssh_config` and `ssh_short`. For a local CLI agent, completing a creation
or connection request includes installing this stanza in the client's `~/.ssh/config` (or an included
file), preserving existing entries. Use the returned tenant-qualified alias, check its HostName/User/Port
with `ssh -G <machine>.<tenant>`, and present `ssh_short` as the primary connection command. This setup
is part of the request; do not wait for a separate request for an alias. Status-only requests need no
local changes. If local file access is unavailable, the user excludes setup, or setup fails, return the
direct `ssh -p ... user@carrel.winlab.tw` command and explain why the alias is not ready.
The alternate `ssh <machine>.<tenant>.winlab.tw` uses the same stanza. These are local client aliases,
not DNS routes. Machine deletion and name reuse can change the port and host key; refresh the relevant
stanza and verify the new host identity. Never disable host-key checking or replace unrelated aliases.
A bare SSH connection does not provision machines; creation remains authenticated through MCP.

Read-only tools do not wait for the infrastructure writer. The Go scheduler serializes admission and
shared network changes, then releases the writer while guests boot. Independent creations can overlap
that wait; edits to the same machine remain ordered. One writer serves every node: placement reads
all nodes at once, and after the first node the other nodes reconcile at the same time.
`capacity_get` coalesces concurrent reads and caches physical observations for two seconds, with an
observation timestamp. Allocation always reads fresh capacity and includes pending reservations.
Jobs and node-side request receipts survive service restarts. Cancellation of a client connection
does not cancel an accepted job. Each retry remains bound to its original resource allocation.

For current VM images, readiness requires SSH **and** completed cloud-init, assigned managed
private NICs, and any requested `health_checks` (`service`, localhost `http`, or localhost `tcp`).
Without application checks, the result explicitly says `not_checked`. The fixed guest reporter
sends only status, check indices and an optional failed command index; no guest command output
or generic guest execution endpoint is exposed. Failed initialization leaves a standalone VM
available for owner diagnosis; a deployment follows its chosen failure policy.
CTs do not support `packages`, `runcmd`, `health_checks` or nested virtualization; configure their
applications over SSH after creation, or choose a VM for automatic application setup and checks.

Private networks default to `mode=managed`: an RFC1918 /24 or /25, fixed DHCP leases, MTU 1450,
and no default gateway or DNS override. DHCP runs in a separate unrouted namespace per network;
private bridge traffic cannot enter the host. New VM images auto-configure matching private NICs;
CT addresses are applied through Proxmox. Existing raw networks retain their behavior. Select
`mode=raw_l2` for experiments that manage their own addressing/DHCP, such as Mininet.
These topology tools are for routing experiments; ordinary app-to-database connections use the
deployment specification above.

CPU/RAM admission counts every allocated Carrel machine, including stopped machines. Deleting or shrinking CPU/RAM while stopped releases the corresponding reservation only after the
hypervisor confirms the change.
Tenant quota remains an upper limit, not pre-reserved capacity for uncreated VMs. vCPU is shared,
not a dedicated physical core. Direct administrator changes outside Carrel can invalidate admission
assumptions; the capacity endpoint includes unmanaged running infrastructure in its accounting.
When a temporary quota grant expires, the limit returns to its previous value and `over_limit`
reports any excess. Existing machines keep running. Growth in the exceeded dimension is blocked;
cleanup and reductions remain available. Administrator suspension is a separate explicit action.

Snapshots use separate `snapshot_gb` (default 200 GiB) and `snapshots` (default 4) limits. A daily backup schedule counts 7 times the machine's disk in `backups_gb` (default 200 GiB).
`snapshot_gb` counts the space that only the tenant's snapshots hold, as the nodes last measured
it: a 40 GiB VM with two snapshots that differ from the disk by 3 GiB uses 40 GiB `disk_gb` and
3 GiB `snapshot_gb`. A new snapshot holds nothing, so it is refused only while the tenant is already
over its limit; being over it blocks nothing else. Without a measurement from the last 15 minutes each snapshot counts at the size of
its disk; `snapshot_storage.snapshot_gb_counts` says which applies (`held` or `declared`). Node
admission counts snapshots the same way, at the bytes they hold now (ZFS `usedbysnapshots`, read
with every check); a node that does not report it counts each snapshot at the size of its disk. A new
snapshot is refused when its disk would not fit in the node's physical headroom, or when the node's
storage is above the admission ceiling. `capacity_get` reports the storage watermark (`ok`,
`warning` above 70 percent real use, `blocked` above 80, `critical` above 85). `quota_get` and
`snapshot_list` expose timestamped actual snapshot-retained bytes, sampled from ZFS
`usedbysnapshots`. Shared blocks are counted once. A node that keeps guests on an LVM thin pool
does not measure snapshot bytes, so there each snapshot counts at the size of its disk.
Accounting sample failure does not release quota charges. Rollback can briefly stop a VM, restores
its previous power state, and waits for readiness if it was running. It is still a disk-only rollback.

## Freeze a machine you do not need now

`machine_freeze` parks a **stopped** machine: carrel backs it up to the site's backup storage and only
then removes the machine from the cluster. On a Proxmox Backup Server it first waits until the server
has verified the backup. A failed or unverified backup leaves the machine as it was. A frozen machine appears in `machine_list` with `state=frozen`; it frees `vcpu`,
`memory_mb`, `disk_gb` and `machines`, keeps its name, internal address, domains, ports and peers, and
charges its configured disk size to `frozen_gb` (default 200 GiB, like `disk_gb`; `quota_request` raises
it) and its address to `ips`. `machine_thaw` restores it with the same name and address; it needs the
normal quota, like `machine_create`, and fails with `quota_exceeded` when it is short. The machine comes
back stopped. `machine_delete` on a frozen machine deletes its backup.

Freeze is refused while the machine runs, has disk snapshots (delete them first; they are not in the
backup) or holds a bound public IP, a fixed public port or a special domain. Release those first; they
are shared and scarce. The backup is the only copy: freezing is not an off-site backup.

Admins set this up by hand; carrel does not manage the backup storage. Any PVE storage that holds
backups works. With a Proxmox Backup Server, add the datastore to Proxmox VE as a PBS storage (use a
namespace of its own for frozen machines) and turn on **Verify New Snapshots** for the datastore: a
machine is removed only after PBS reports its backup verified, so without it every freeze fails and the
machine stays. A storage of any other type (a directory, NFS) verifies no backup: there the machine is
removed once the backup task ended well and the backup is on the storage with a size, so nothing has
read the backup back. On a cluster of more than one node the storage must be shared, since a thaw runs
on any node. Then install the freeze plugin on every node ("The freeze plugin" in
[`operator-handbook.md`](operator-handbook.md)); its environment names the storage and the wait for the
verification. `/etc/carrel/config.json` keeps two settings:

```json
{ "freeze_release": ["public_ips", "special_ports", "special_domains"], "frozen_total_gb": 100 }
```

`freeze_release` is optional and lists what a machine must have released first (these three by default).
`frozen_total_gb` caps the frozen disk space across every tenant. carrel marks each backup protected once
PBS has verified it, so PBS prune jobs skip it from then on; still keep prune jobs off the frozen
namespace, and never delete its backups by hand: `machine_delete` and `machine_thaw` remove them.
The PBS account that PVE signs in with needs `Datastore.Prune` on the datastore (for example the role
`DatastorePowerUser`) as well, or the removal fails and the backup is kept.

The cluster may also run scheduled backups of the same machines, into this storage or another. carrel
tells its own backups apart by their notes (`carrel-freeze <site> <run>`) and never reads, reuses, counts or
removes any other: scheduled backups of a frozen machine stay as they are, outside `frozen_gb`, and
follow the retention of their job. A freeze always takes a backup of its own of the stopped machine. The
plugin turns off start-at-boot before the backup and checks again, once PBS has verified it, that the
machine has not been started or changed since (any start PVE logs counts); a machine that ran in between
keeps running and the backup is removed. A freeze whose plugin could not be asked how it went is retried
under the same run, so the retry finds the backup it made. If the removal of the machine fails after the
backup, the backup is kept as the only whole copy, the machine names it, and an admin decides. Power,
resize and delete requests for the machine wait while a freeze or a thaw runs.

A freeze or a thaw copies for minutes to hours without holding carrel's writer lock, so other tenants'
requests go on. A thaw that is cut off is finished by retrying it (`operation_retry`), on the node where it
began; `machine_delete` of that machine discards the half-restored one first.
While no node reports the freeze plugin as supported, `machine_freeze` fails with `unsupported` and `catalog_get` reports `machine_freeze: false` with the plugin's reason under `sites`, such as a missing storage or a token privilege.

See the [0.3 reliability acceptance](evaluations/2026-10-01-reliability.md) for live recovery,
networking, snapshot and native Codex test results.
The [0.4 intent acceptance](evaluations/2026-10-01-intent.md) records the composed deployment
and restricted connectivity checks.
The [0.4.2 native agent acceptance](evaluations/2026-10-01-agent-intent.md) records natural-language
discovery, previews, actual VM/publication/connection workflows and independent connectivity probes.
The [0.5 direct creation acceptance](evaluations/2026-10-02-fast-create.md) records 42-second Debian
and 46-second Ubuntu creation, prepared development environments and linked-clone isolation/rollback.
The [0.5.1 PVE operations acceptance](evaluations/2026-10-02-pve-operations.md) records fresh
inventory at 1.44 seconds, unchanged node network reconciliation at 2.02 seconds and one Debian
creation at 34.70 seconds, with live private-network, DNS, HTTPS and cleanup checks.
The [Python/Rust read-path experiment](evaluations/2026-10-02-pve-language-benchmark.md)
compares both languages with CLI and direct HTTPS access, including fresh-process and reused-client timings.

The [0.6 Go acceptance](evaluations/2026-10-02-go-control-plane.md) records a 29-second
single-call Debian VM, two overlapping VM creations in 39 seconds, persisted-job recovery
across restart, existing login continuity and live network/snapshot/backup checks.

The [0.7 common actions acceptance](evaluations/2026-10-02-common-actions.md) records
single-call power operations, VM memory pause/resume, concise results, direct publication endpoints
and live lifecycle/snapshot/publication checks with cleanup.

The [v0.7.2 scope audit](evaluations/2026-10-02-scope-audit.md) records baseline gaps in readiness,
offline NIC configuration, recovery, result presentation and quota requests, with isolated
reproductions and a proposed implementation order. Version 0.8 addresses A1 through A8; see the [scope fix acceptance](evaluations/2026-10-02-scope-fixes.md).

Guest boot, package execution and connectivity are never verified by a plan. Never put private SSH keys or tokens in tool
arguments. Registration requires current `lab-member` membership or exact `winlab-admin` membership.
Project membership selects shared project tenants. All administrator tools check the admin group.

The server offers tools and empty MCP resource discovery. `catalog_get` lists images and sizes.
Custom image storage is not yet
supported, so `images_gb` is hidden from quota responses and requests; stored limits are preserved.
GPU allocation is unsupported; hardware GPU inventory is unknown.

Implemented: VM/CT lifecycle, stable image templates, public SSH/port grants, tenant HTTPS domains,
private L2 networks and NICs, explicit cross-tenant TCP grants, snapshots, quota requests/approval,
audit records, and reconciliation. [The rollout record](b09-rollout-record.md#154-member-platform-deployment) records the
implementation and remaining milestones. Custom images/imports, console/access recovery, special
names, skills and PBS/observability remain to be implemented.

The B09 site is the four-node PVE cluster `carrel` ([sites/b09/cluster.json](../sites/b09/cluster.json)),
on ZFS `local-zfs`. Its first exit node, `carrel01`, holds the public address `140.113.60.184`,
CT 100 (the control plane) and CT 101 (the TLS gateway and tenant DNS). Tenant SSH does not use the
management jump account. [sites/b09/ssh-config.example](../sites/b09/ssh-config.example) contains
administrator aliases. Hypervisor administrators can technically read disks; Carrel exposes no general guest
execution or file-reading API. Verification uses disposable guests and their owner's SSH key.

## When you leave the lab

When your account is disabled or moved to `lab-member/alumni`, your machines keep running for 30
days. After that carrel stops them and suspends your tenant; disks stay, and an admin can resume it.
A project tenant follows its Keycloak group: the same happens when the group is gone or none of its
members is still in the lab. Copy what you need off your machines before the 30 days end.

## Install from an ISO

`machine_create` with `iso` boots a VM from an ISO you imported, and the machine reports
`state: installing` with an `install` block. Carrel runs no DHCP on the primary network, so the
installer finds no address by itself. In the installer choose manual network configuration and type
the four values from `install`: `address` (for example `10.200.1.5/24`), `gateway`, `dns` and `mtu`.
When the install finishes, eject the ISO with `machine_media` (`action: eject`).

## Saved keys

Saved SSH keys apply to future creations, and to existing machines only where carrel-keys is
installed; elsewhere removing one does not rotate existing guest keys.

## No key logs in

When none of your keys opens a VM any more (you deleted `~/.ssh/authorized_keys`, or lost the private
key), `machine_reset_access` adds keys again. Pass `ssh_keys`, or leave them out to use the tenant's saved
keys, and `confirm` with the machine's name. Carrel writes the keys into the VM's cloud-init file and
shuts down and starts a running VM; a stopped VM takes them at its next start.

A VM made before the lab SSH CA also starts to trust lab certificates after a reset: you log in with
`step ssh login` and no saved key, as on a new VM.

- Keys already on the machine stay. Remove the ones you no longer trust from `~/.ssh/authorized_keys`.
- A key already there with `command=` or `from=` is rewritten without its options. Re-add them by hand after the reset.
- A reset reruns the per-instance modules `lock_passwd`, `timezone` and `ssh_pwauth` with their creation values. If you changed them in the guest, you see the old values again.
- The SSH host key does not change, so your client shows no warning.
- Commands, packages, files and apt sources from creation are not applied again.
- A VM that does not shut down is never forced off: the keys wait for its next start.
- A reset with the same keys as the last one works too, and a machine holds at most 50 keys.
- It works on a VM that Carrel configures. A CT, a machine installed from an ISO and one that serves its
  own ports are refused.
- Every reset is recorded in the audit log.

## Environment sets

Store an app's secrets once and give them to several apps, instead of copying them by hand into
each machine's `/srv/apps/<app>/env`:

1. `env_upload` with `set`: it creates the set and returns an upload line.
2. `env_access` with `set` and `grant`: the apps that may read the set.
3. Run the upload line where the `.env` file is. Each granted app gets the values at its next
   poll and restarts with them.

- `PORT` and `HOME` are set by the platform and refused in a set.

- The values are sealed to a key that each app's `carrel-deployd` made on its machine, so carrel
  itself cannot read them back. Tools show names and versions, never values.
- A newly granted app gets the values at the next upload: upload the file again after granting.
- `env_access` with `revoke` stops an app from getting later versions, and the app drops the set.
- After a machine is rebuilt, `app_get` shows that its agent has a new key. Copy the fingerprint
  from `journalctl -u carrel-deployd@<app>` on the machine into `env_trust`, then upload again.
- Before you store a long-lived cloud key, check whether the service takes OIDC federation from
  GitHub Actions (AWS, GCP and others do). Then there is no key to store.

## Tools over HTTP

Every tool is also an HTTP route, for a script or client without MCP. Use the same OAuth access
token as the MCP connector:

```sh
curl -s -X POST https://carrel.winlab.tw/v1/tools/machine_get \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"machine":"web"}'
```

- The body is the tool's arguments, and the answer is its result, as MCP `tools/call` returns it.
- An error answers with the status of its code: 400 `invalid`, 403 `forbidden`, 404 `not_found`,
  409 `conflict`, 503 `unavailable`.
- `GET /v1/tools` lists the tools you may run. Core tools come with their input schemas; plugin tools carry only their name.
- A long-running tool returns an operation; read it with `GET /v1/operations/<id>`.
- `GET /openapi.json` has a path for every tool.

## Events

Carrel tells you when a deploy finishes, so you do not need to poll `app_get` or `service_get`.
The events are:

| Event | When |
|---|---|
| `app.release.live` | A release is serving. |
| `app.release.failed` | A release failed its start or health check; `rolled_back` says whether the previous one is back. |
| `app.build.failed` | A pull-mode app's build failed on its machine. |
| `service.version.ready` | A service version is built; `live` says whether it now serves. |
| `service.version.failed` | A service version failed to build or pull. |
| `machine.operation.succeeded` | A machine or snapshot operation finished; `tool` and `machine` say which. |
| `machine.operation.failed` | A machine or snapshot operation failed; `error` says why. |
| `quota.warning` | A quota dimension reached 90% of its limit; it warns again only after falling below 80%. |

To get them as HTTP POSTs, add a webhook:

1. Run `webhook_add` with an https URL (no query string: check the signature, do not put a token in the URL), and `types` to pick events (empty sends all).
2. Save the `secret` it returns: it is shown once.
3. Run `webhook_test` to send one `webhook.test` event.

Each POST follows [Standard Webhooks](https://www.standardwebhooks.com): check the
`webhook-signature` header with the secret, using any Standard Webhooks library. Carrel sends one
event at a time, in order, and retries a failed delivery for about 8 hours. `webhook_list` shows
the last delivery. `webhook_rotate` replaces the secret: for 24 hours each POST carries a
signature from both secrets.

To read events without a URL, stream them with the same token as the tools:

```sh
curl -N https://carrel.winlab.tw/v1/events -H "Authorization: Bearer $TOKEN"
```

Reconnect with the `Last-Event-ID` header to get the events you missed, from the last 7 days.
