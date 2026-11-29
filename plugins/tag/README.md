# tag

A carrel plugin that lets members label their own machines with Proxmox VE tags. Each tag is an
object carrel records and charges to the tenant's quota.

It follows the [plugin guide](../../docs/plugins.md) and the contract in
[`proto/plugin/v1/plugin.proto`](../../proto/plugin/v1/plugin.proto).

## Tools

All 3 are member tools under the `machines` toolset. They take the machine's name and, for `add`
and `remove`, the tag.

| Tool | Does | Notes |
|---|---|---|
| `tag_add` | Adds a tag to a machine | Object `create`, honours `dry_run` |
| `tag_remove` | Removes a tag from a machine | Object `delete`, honours `dry_run` |
| `tag_list` | Lists the machine's tags | `read_only`, no quota, no record |

- A tag name matches `^[a-z][a-z0-9-]{1,31}$`.
- The quota dimension is `tags`, default limit 8. Each tag charges 1.
- A tag holds no core action and no disk. It goes with its machine.
- The tags PVE already shows on a machine are kept and listed as they are.

## What a call does

Every operation is one short synchronous PVE call, so no Proxmox task starts.

1. Read the guest config: `GET /nodes/{node}/{qemu|lxc}/{vmid}/config`. Its `tags` field holds the
   tags, separated by `;`, and its `digest` names the version read.
2. Check the request against what was read, and refuse before anything is saved.
3. Save the run in `$STATE_DIRECTORY` under its idempotency key.
4. Write the tags: `PUT .../config` with `tags=` and the `digest`. PVE refuses the write when the
   config changed since the read, so a concurrent change fails and is never overwritten. The last
   tag goes with `delete=tags`.
5. Save the outcome. A done run keeps it, and a later call with the key answers the same.

A run that is saved and not done (a crash, or a write whose answer was lost) is settled by reading
the guest again: the tags show whether the write landed. The plugin writes again only when they do
not.

## Refusals and failures

| Case | Answer |
|---|---|
| Name does not match, no reservation, unknown operation, bad machine | `INVALID_ARGUMENT` |
| `add` of a tag the machine has, a machine PVE does not know | `FAILED_PRECONDITION` |
| PVE does not answer | `UNAVAILABLE` |
| `remove` of a tag the machine does not have | failed, `not_found`, `made_nothing` |
| A write PVE refuses because the config changed | failed, `conflict`, `made_nothing` for `add` only |
| A write PVE refuses as malformed | failed, `invalid` and `recovery: revise_request`, `made_nothing` for `add` only |
| Any other refusal, such as a missing privilege | failed, `plugin_failed`, `made_nothing` for `add` only |

The `made_nothing` key in `error_details` says the guest was not changed, so carrel drops the record of a failed `add` and of a `remove` that found no tag. The plugin sends it only when PVE refuses an `add` or a `remove` finds the tag absent; a refused `remove` leaves the tag on the guest, so it never carries `made_nothing` and carrel keeps the record; an unreachable PVE or an unknown outcome never carries it. The `not_found` of `remove` lets carrel drop a record for a tag someone removed in the PVE console.

## Environment

| Variable | Default | |
|---|---|---|
| `CARREL_PVE_URL` | `https://localhost:8006` | PVE API address |
| `CARREL_PVE_TOKEN` | none | `USER@REALM!TOKENID=SECRET` |
| `CARREL_PVE_NODE` | none | The node name PVE knows, which can differ from carrel's name for it |
| `CARREL_PVE_CA` | `/etc/carrel/plugins/tag-ca.pem` | The cluster CA, PEM |

The site file needs `network: true` and `env_file: true` for this plugin.

## The token

A privilege separated token with these on `/vms`, and nothing else:

- `VM.Audit`: read the guest config.
- `VM.Config.Options`: write the tags.

`Probe` reads `/access/permissions?path=/vms` and names every privilege that is missing. It never
asks for `VM.PowerMgmt`: power stays with carrel.

## Build

```sh
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=0.1.0" -o plugin ./plugins/tag/cmd/plugin
tar -czf tag.tar.gz plugin
```

The release is tagged `tag-v<version>`.

## Test

```sh
go test -race ./plugins/tag/
go test -run TagPlugin ./internal/carrel/
```

The plugin tests run against a fake PVE API over TLS. The core test checks that carrel accepts the
plugin's `Describe`.

## Status

An example: it proves the plugin guide (#665) and has no release of its own. No site lists it.
