# Minimal install measured against OpenNebula's miniONE

Closes #1256. Feeds #570. Date: 2026-12-03.

**On the same blank hardware, carrel's minimal install reached a first machine over SSH in about
4.5 minutes; OpenNebula's miniONE took 6.5 to 8 minutes.** Carrel asks for more: 14 commands and
20 values against miniONE's 5 commands and none. The difference is what each one sets up. Carrel
ends with a public HTTPS endpoint, a certificate, a DNS record, sign-in through an identity
provider and a machine reachable from the internet through a public port. miniONE ends with a
front-end, a local KVM host, a NAT network and a VM that only the host itself can reach, signed in
as `oneadmin` with a generated password.

## Setup

Both ran on anvil (B09), as nested guests of the same size, one at a time so they did not share
load.

| | carrel | OpenNebula |
| --- | --- | --- |
| VM | 1118 `carrel-min`: 8 vCPU (`host`), 16 GiB, 64 GB system disk, 240 GB `local-lvm` | 1119 `one-min`: 8 vCPU (`host`), 16 GiB, 64 GB disk |
| Starting point | Proxmox VE 9.3.1 (kernel 7.0.14-31-pve) on Debian 13, snapshot `blank-pve` | Ubuntu 26.04.1 LTS (kernel 7.0.0-44-generic) cloud image, snapshot `blank-ubuntu` |
| Software | carrel v0.31.0, as released | OpenNebula 7.4.1 (`27b39092`) from miniONE (`VERSION='7.4'`, script SHA-256 `69364d6d...f197840`) |
| Guide | [Minimal install](../operator-handbook.md#minimal-install), as written | miniONE README: `wget .../minione`, `sudo bash minione` |
| First machine | `machine_create` over MCP after OAuth sign-in, then the `ssh` line `machine_get` returns | `onetemplate instantiate` of the template miniONE made, then `ssh root@<ip>` from the host |

Each run started from its snapshot. Times are wall clock from the first command to a shell on the
first machine, taken by a script on the host (`date +%s` after each step).

The Proxmox host itself is not counted: turning the Debian image into Proxmox VE took 214 seconds
(89 for the repository and kernel, 124 for `proxmox-ve`, 1 for storage), plus 2 reboots. An
operator who installs from the Proxmox ISO starts at `blank-pve`.

## Results

Seconds from the start, 3 runs each:

| Step | carrel 1 | carrel 2 | carrel 3 | | Step | ONE 1 | ONE 2 | ONE 3 |
| --- | ---: | ---: | ---: | --- | --- | ---: | ---: | ---: |
| Release fetched and checked (step 1) | 11 | 3 | 3 | | `minione` fetched | 1 | 1 | 1 |
| Config checked (step 2) | 11 | 3 | 3 | | | | | |
| Dry run (step 4) | 13 | 5 | 5 | | | | | |
| Installed (step 4) | 253 | 202 | 202 | | Installed | 300 | 209 | 293 |
| `/healthz` answers (step 5) | 275 | 216 | 216 | | VM instantiated | 302 | 211 | 294 |
| Signed in (step 6) | 287 | 227 | 226 | | VM running | 464 | 384 | 462 |
| **Shell on the first machine** | **324** | **272** | **271** | | **Shell on the first machine** | **479** | **398** | **479** |

- Carrel: median 272 seconds (4.5 minutes), range 271 to 324.
- OpenNebula: median 479 seconds (8 minutes), range 398 to 479.
- Where the time goes:
  - Carrel spends 200 seconds in `install.sh`, most of it creating CT 100 and CT 101 and importing
    the VM image. The first machine takes 45 seconds from sign-in to a shell.
  - miniONE spends 210 to 300 seconds installing packages and services. Then the VM waits 90 to
    170 seconds in `pending` while the new KVM host finishes its first monitoring pass.
- Carrel run 1 is not clean: the timing script asked `machine_get` for the wrong argument and did
  not see the first machine come up. Its last row adds the measured time of a second machine on the
  same install (37 seconds from sign-in to a shell) to the sign-in time. Runs 2 and 3 are clean.
  Run 1's install was also the first fetch from GitHub of the day (step 1 took 11 seconds, not 3).

## Commands and values

What an operator types, counted from each guide. Commands exclude the measuring script.

| | carrel | OpenNebula |
| --- | ---: | ---: |
| Commands to a running service | 12: 6 for step 1, 3 to fetch the example files, the config check, then `install.sh` (dry run and real run) | 2: `wget`, `sudo bash minione` (it asks one yes or no question) |
| Commands to a first machine | 2: `claude mcp add`, then the agent's `machine_create` and its `ssh` line | 3: `onetemplate instantiate`, `onevm show` for the address, `ssh` |
| Values filled in | 20 (see below) and one public key file | 0 |

The 20 values carrel needs:

- `cluster.json`, 7 that differ from the example: the site name, the node's name and address, the
  exit node, the public address, its gateway and its VLAN.
- `config.json`, 13: `origin`, `domain`, `issuer`, `oidc.admin_groups`, `oidc.member_groups`,
  `site`, `public_address`, the node's name and SSH target, `oidc.client_id` and `oidc.audience`
  (this lab's Keycloak client is not called `carrel-mcp`), and the optional `cloudflare_zone` and
  `cloudflare_token`.

Outside both guides, carrel also needs an OpenID Connect client with the callback URL registered,
and (here) a Cloudflare token. miniONE needs nothing outside the host.

## What each install gives

| | carrel | miniONE |
| --- | --- | --- |
| Endpoint | `https://carrel.min.zhanyongxiang.com/mcp`, Let's Encrypt certificate, DNS record written by carrel | Sunstone on `http://<host>/` and FireEdge on port 2616, no TLS |
| Who may sign in | Members of the issuer's groups, through OAuth | `oneadmin` with a generated password |
| First machine | Debian 13, reachable from the internet as `ssh -p 20010 user@carrel.min.zhanyongxiang.com` | Alpine Linux 3.20 on `172.16.100.2`, reachable only from the host (NAT network `vnet`) |
| Interface for an agent | MCP, by design | None from the install; one-mcp is a separate project |

The comparison is therefore not like for like. miniONE is a sandbox installer: it chooses every
value for you and gives a single-user cloud on one host. Carrel's minimal install is the
production path for one host. A fair reading is that carrel's extra values buy the endpoint, the
sign-in and the public reach, and still finish sooner.

## Staging only

These were part of the setup and are not counted:

- The public address is simulated: `sites/stg/edge.sh`, set to VLAN 62 and `198.18.62.0/24`, puts
  a gateway in a network namespace and NATs both ways. `nftables` was installed first for it. The
  host resolves the origin name through `/etc/hosts`.
- miniONE ran with `--yes` under `systemd-run`, which answers its one question.
  - The first attempt failed with `no implicit conversion of nil into String`: the unit had no
    `HOME`, which the OpenNebula CLI needs.
  - The rerun set `HOME=/root` and is run 1. It is not counted against OpenNebula.
- The issue asked for one KVM host. miniONE installs the front-end and the KVM host together, on
  the same machine.

## Found and fixed on the way

The first from-scratch install (v0.30.0, #1253) answered nothing on 443 for about 5 minutes and
had no DNS record for about 10: issuing, handing the pair to the gateway and writing the record each
waited for a 5-minute maintenance pass. #1281 starts the next pass as soon as each step is done.
With v0.31.0, `/healthz` answered 14 to 22 seconds after `install.sh` finished.

## Reproduce

- The snapshots `blank-pve` (VM 1118) and `blank-ubuntu` (VM 1119) on anvil hold the starting
  points.
- The carrel script runs steps 1, 2 and 4 of the handbook and waits for step 5. A second script
  signs in, calls `machine_create` and runs the returned `ssh` line.
- The OpenNebula script runs `minione`, instantiates the first template and waits for SSH.
