# Writing a carrel plugin

A plugin adds tools to carrel without a change to the control plane (#564). It is a small gRPC
service on each node. carrel lists its operations as MCP tools, checks the caller and the quota,
and relays each call to the plugin through the node agent.

This guide is for plugin authors. It covers the contract, idempotency, long work as Proxmox
tasks, packaging, the systemd unit and testing. The contract itself is
[`proto/plugin/v1/plugin.proto`](../proto/plugin/v1/plugin.proto); read it beside this guide.
`plugins/snapshot` is the reference plugin. Operators install plugins as "Installing plugins" in
[`operator-handbook.md`](operator-handbook.md) describes.

## How a call flows

1. A member calls the tool `<plugin>_<operation>` on `/mcp`.
2. carrel checks the arguments against the operation's JSON Schema, checks the caller owns the
   `machine`, and for an object operation charges the quota and records the object.
3. carrel queues an operation. The worker sends `StartOperation` to the plugin on the machine's
   node, through `carrel-agent`, with an idempotency key `<operation id>-<run>`.
4. carrel polls `GetOperation` with the same key until `done`, and keeps `progress` and
   `message` on its operation for the caller.
5. carrel adds the plugin's `result` keys to its answer and settles the object record.

A read (`read_only`) and a dry run skip the queue: carrel sends one start and expects `done` in
the first reply.

## The contract

The service has 5 calls.

| Call | What it must do |
|---|---|
| `Describe` | Name the plugin, its version, the contract revision (`contract: 1`), its operations, quota dimensions and object kinds. Answer from constants: no network, no state. |
| `Probe` | Say whether this node can run the plugin. Check the API answers and the token holds every privilege the operations need. Put the fix in `reason`, such as the script to run. A supported plugin may use `reason` to say how it runs on this node; `node_list` shows it. |
| `StartOperation` | Start the operation once per key. The same key again returns the same operation. |
| `GetOperation` | Read the operation of a key. `NOT_FOUND` only when the plugin never had the key. |
| `Cancel` | Stop an operation that is not done. A done one is returned as it is. |

The agent refuses a plugin built against a contract revision it does not serve
(`PluginContracts`, the current and the previous one). Build against the current revision.

### Operations

Each `OperationType` becomes a tool. Its fields decide how carrel treats it:

- `params_schema`: a JSON Schema object. carrel checks every call against it, so the plugin may
  trust the shape but must still check meaning (a name PVE refuses, a value out of range). The
  schema may not declare `tenant`, `idempotency_key`, `dry_run`, `detail` or `wait_seconds`, and
  may not use `$ref` outside itself. Set `additionalProperties: false`.
- `member`: members may call it on their own machines. The schema must then require a top-level
  string `machine`. carrel checks it and sends the plugin the VMID, never the name: `params.machine`
  becomes the VMID as a string, and `StartRequest.machine` carries the facts (`vmid`, `allocation_id`,
  `kind`, `node`, `cpu`, `memory_mb`, `disk_gb`, `power_state`, `configuration`). `allocation_id`
  is carrel's id of the machine: a later machine on the same VMID has another one. `node` is carrel's name for the
  node, which can differ from the PVE node name: read the PVE name from your environment.
- `read_only`: it changes nothing. It is also listed on `/mcp/read-only`.
- `dry_run`: the plugin honours `StartRequest.dry_run`. Without it carrel answers a dry run
  itself and never sends one.
- `destructive`, `idempotent`: hints for clients.
- `toolset`: also list the tool under a toolset of the tool contract, such as `machines`.
- `stopped`: the machine must be stopped while it runs. carrel shuts a running guest down
  first and starts it again after. The plugin must refuse a start whose `machine` does not say
  `power_state` stopped.
- `rewinds`: the operation may bring the disk back to an earlier state. It must also be
  `stopped`. On a kind with `disk`, carrel refuses it when the machine's resources or NICs
  changed since the object; on another kind, the plugin compares them itself. Before the
  guest runs again, carrel writes its current firewall file and SSH principals.
- `confirm`: the schema takes a string `confirm` that repeats the object's name. carrel checks
  it before anything changes.

A core tool's name wins over a plugin tool of the same name. `catalog_get` lists every operation
carrel left out, with the reason, under `sites[].plugins.left_out`.

### Objects and quota

An operation can make, use or remove an object carrel keeps a record of, such as a snapshot.
carrel then counts it in the tenant's quota and in the core actions it blocks.

- Declare each `QuotaDimension` with a default limit. Its name may not be one carrel counts
  itself (`vcpu`, `memory_gb`, `machines` and the like).
- Declare each `ObjectKind`: what one object charges (`amount`, or `amount` times the machine's
  `cpu`, `memory_mb` or `disk_gb`), what it `holds` (`freeze`, `migrate`, `backfill`, `delete`),
  and `disk` when it holds space on the node's storage.
- An object operation names `object_kind`, `object_effect` (`create`, `delete`, `use` or
  `list`) and `object_param`, the required string parameter that names the object. A `list`
  is `read_only` and names no parameter.
- Before a create starts, carrel charges the quota, records the object as `creating` and sends
  the record's id as `StartRequest.reservation`. Refuse a `create`, `delete` or `use` without a
  reservation as `INVALID_ARGUMENT`, dry runs included: an older agent drops the field, and carrel
  would not have counted the object. A `list` carries none.
- A dry run carries the id the record would get, but no record exists for it. Never read it as
  an object that exists (#680).
- carrel drops a record only on proof the object does not exist: a refused first start of the
  run that made it, a delete that fails with `not_found`, or a failed `create` or `delete` that
  answers `error_details` with `{"made_nothing": true}` (see Errors). Any other failure keeps it
  charged.

### Errors

A refused start is a gRPC status. A failed operation is `state: failed` with `error`,
`error_code` and `error_details`.

- Refuse with `INVALID_ARGUMENT` or `FAILED_PRECONDITION` only when nothing ran. carrel reads a
  refused first start as proof that the run never began.
- Answer `UNAVAILABLE` when the plugin cannot tell, such as an API that does not answer or a
  state directory it cannot read. carrel asks again with the same key.
- Give an `error_code` the caller can act on: `invalid`, `conflict`, `not_found`,
  `quota_exceeded`, `capacity_exhausted` or `unsupported`. The caller then sees that code and
  your `error`. Any other failure reaches the caller as `plugin_failed`.
- `error_details` is a JSON object whose keys carrel adds to the error, such as
  `{"recovery": "revise_request"}`.
- A failed `create` or `delete` that answers `error_details` with `{"made_nothing": true}` proves
  the plugin changed nothing, so carrel drops the record. Send it only after you checked that
  nothing was made. Plugins that never send it (snapshot, freeze) keep today's behaviour: the
  record stays charged.
- `result` is a JSON object. carrel never takes its own keys (`ok`, `error`, `operation`,
  `state` and the like) from it.

## Idempotency

carrel sends the same key on every start and every `GetOperation` of one run. That holds across
carrel's restarts, a re-queue and a retry while the run may still be going. Only a run known to
have ended gives way to a new key.

1. Answer a key you know before any other check. A start of a known key returns that run's
   operation, even if the machine changed since.
2. Refuse a known key sent for another operation as `INVALID_ARGUMENT`.
3. Save the run under its key before you send any request that changes something. Write a
   temporary file, sync it, rename it over the old one, then sync the directory
   (`plugins/snapshot/state.go`).
4. Keep a done run with its outcome, so a later call answers the same.
5. Keep runs in `$STATE_DIRECTORY`, never in memory alone. systemd keeps that directory across
   restarts and upgrades.

A plugin that loses a key answers `NOT_FOUND`. carrel then fails the operation as
`plugin_failed`, and a retry starts the same key again, so the work may run twice. A plugin that
cannot keep its keys cannot promise a single run.

## Long work as Proxmox tasks

A plugin that changes a guest should start a Proxmox task through the HTTP API, never a `qm` or
`pct` command. A CLI task dies with its caller (#563); an API task outlives the plugin.

1. Save the run, with the time and the task IDs of the same type already on the guest, before
   the request (`Before`).
2. Send the request. PVE answers with the task's UPID. Save it on the run.
3. On every `GetOperation`, read the task's status by its UPID. Answer `running` with a progress
   until it stops, then `succeeded` or `failed` from its exit status.
4. If the answer to the request was lost, find the task: the one of the same type on the guest,
   started within a few seconds of the request, not in `Before`. If more than one could be the
   run's, mark it ambiguous and fail it for a person to look at.
5. Send the request again only when PVE shows no such task after a grace time (30 s in the
   snapshot plugin). Sending it sooner may run the work twice.
6. Check every precondition (the object exists, the name is free, the guest is stopped) before
   the request, and refuse if one fails. After the request, failures are operation failures.

A short synchronous API call, such as a config update that PVE answers at once, needs no task.
Save the run before it and the outcome after it, and answer `done` in the first reply.

- If the plugin finds a run saved without an outcome (it crashed, or the answer was lost), read the
  guest again: the change shows, so the run succeeded, or it does not, so send the call again.
- Send a config change with the `digest` PVE gave on the read, so a concurrent change fails instead
  of being overwritten.
- Serialize the calls of one plugin (one mutex around start, get and cancel) unless you have
  shown two runs on one guest cannot interleave.
- Do not save reads and dry runs: they change nothing and answer at once.

### The PVE API token

- Use a privilege separated token with only the privileges the operations need, on the paths
  they need. The snapshot plugin asks for `VM.Audit`, `VM.Snapshot` and `VM.Snapshot.Rollback`
  on `/vms`.
- Power stays with carrel. Do not ask for `VM.PowerMgmt`.
- Read the token, the API URL, the node name and the CA path from the environment. Never read
  carrel's own config.
- The API is under `https://<host>:8006/api2/json`. Send the token as
  `Authorization: PVEAPIToken=<user>@<realm>!<token>=<secret>`, and a write as a form-encoded body.
  `plugins/snapshot/pve.go` is a working client to copy.
- `Probe` reads the token's permissions (`/access/permissions`) and names every missing one.
- Ship a `scripts/configure-<name>-plugin.py` that makes the token, writes
  `/etc/carrel/plugins/<name>.env` (root's, mode 0600) and copies the cluster CA where the
  plugin's dynamic user can read it.

## Packaging

The artifact is a `.tar.gz` with an executable named `plugin` at its top.

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=1.0.0" -o plugin ./plugins/<name>/cmd/plugin
tar -czf <name>.tar.gz plugin
```

- Put the plugin in `plugins/<name>/`: the package, `cmd/plugin/main.go`, `README.md`,
  `CHANGELOG.md` and the tests.
- The package exports what `main.go` calls: `Version` (set at build time), `Describe()`,
  `NewServer()`, which reads the environment, and `Problem(server) string`, which says why the
  plugin cannot run here (logged at start; `Probe` answers it too).
- `main.go` serves the contract on the socket systemd passes as fd 3 (`LISTEN_FDS=1`,
  `LISTEN_PID` its own), or on `-socket <path>` for a test run. Copy
  `plugins/snapshot/cmd/plugin/main.go`.
- The plugin has its own release, tagged `<name>-v<version>`, with SemVer versions.
- A site lists it in its site file with the URL and the `sha256` of the artifact.

## The unit

carrel writes the units, not the artifact. The plugin cannot change them.

- `carrel-plugin-<name>.socket` holds `/run/carrel/plugins/<name>.sock`, root's, mode 0600.
- `carrel-plugin-<name>.service` starts on the first connection, as a dynamic user that can
  write only its state directory.
- Without `network: true` in the site file, the plugin has unix sockets only. A plugin that calls
  the PVE API needs it.
- `env_file: true` reads `/etc/carrel/plugins/<name>.env`.
- The service is capped at `TasksMax=256`, `MemoryMax=512M` and `CPUQuota=100%`. A failing
  plugin restarts every 5 s.
- After an upgrade, the plugin must answer `Describe` and `Probe` (`carrel-agent -check-plugin`),
  or carrel returns to the previous version.

## Testing

1. Unit test the plugin against a fake PVE API over TLS, as `plugins/snapshot/snapshot_test.go`
   does. The fake keeps guests and tasks and can lose an answer, refuse a request, hold a task
   running and fail a task.
2. Cover at least these cases:
   - a start, polled to `succeeded`, and the same key again answering the same;
   - a known key sent for another operation, refused;
   - a restart of the plugin mid task, which finds the task by its saved UPID;
   - a lost answer, where the plugin finds the task and does not send the request again;
   - a request PVE refuses, which fails the operation and leaves nothing behind;
   - a missing reservation, refused as `INVALID_ARGUMENT`;
   - a dry run, answered `done` and changing nothing;
   - `Probe` with a missing privilege, naming it;
   - `Describe` passing carrel's own checks. Add a test in `internal/carrel`, as
     `snapshot_plugin_test.go` does: turn `Describe()` into a `PluginInfo` (copy
     `snapshotPluginInfo`), run `pluginSchemaProblem`, `pluginPowerProblem` and
     `pluginObjectProblem` on every operation, then `fixture`, `withPlugin` and `reportPlugins`,
     and check `pluginRegistry` lists every tool. Name the test after the plugin, so
     `go test -run <Name>Plugin` runs it.
   - For a synchronous plugin, the task cases become: a crash after the save, and a lost answer,
     both settled by reading the guest again.
3. Run `go test -race ./plugins/<name>/`.
4. Run the plugin by hand: `plugin -socket <dir>/<name>.sock`, then
   `carrel-agent -check-plugin <name> -plugin-dir <dir>` checks that it answers `Describe` and
   `Probe`, and prints nothing when it does; a plugin whose `Probe` says unsupported still passes.
   The directory and every parent up to `/` must be root's or yours and writable by nobody else,
   (a sticky directory such as `/tmp` is accepted), so a shared directory below it may fail; use a
   directory under your home.
5. On staging, list it in the site file, deploy, and call its tools through `/mcp`.

## Checklist

- [ ] `Describe` answers from constants, with `contract: 1`.
- [ ] `Probe` names every missing privilege and the script that fixes it.
- [ ] Every start answers a known key first, and saves the run before it changes anything.
- [ ] Work on a guest runs as a Proxmox task through the API, found again after a restart.
- [ ] Preconditions are checked before the request; refusals mean nothing ran.
- [ ] Object operations refuse a start without a reservation.
- [ ] The token holds only what the operations need, and no power privilege.
- [ ] The tests cover the cases above and pass with `-race`.
