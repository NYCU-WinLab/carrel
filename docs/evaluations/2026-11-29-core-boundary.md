# Core boundary: what every carrel must run, tested against 4 deployment shapes

Follows #564 and #664. Feeds #189, #217, #567, #568 and #570. Date: 2026-11-29.

**The line between core and optional cannot be drawn per feature alone. It needs 2 axes:
whether every deployment shape needs the feature, and where its code has to run.** Tested that way,
the main work is not moving more features into plugins. It is removing optional dependencies that
the core hard-codes today. A single spare machine cannot join carrel at all: 14 points in the
install, connect and run path stop it, and 11 stop a standalone install (21 distinct points, since
4 are shared).

The owner's rule (2026-11-29): whatever keeps the most basic cluster unit running is core; whatever
not every self-hosted carrel needs is optional. The product goal: anyone can turn an unused machine
into a private carrel and join it to the lab's control plane, and several machines can form one
cluster.

## Sources and method

- 3 read-only surveys on 2026-11-29, each by a separate agent:
  1. Code and installers at `4ff5127` (v0.22.0): the install scripts, `node-agent.py`,
     `internal/carrel`, `cmd/carrel-agent`, `sites/b09`, `sites/stg`.
  2. Documents and issues: `PLAN.md` (2282 lines, all), the handbook, the member and plugin guides,
     `AGENTS.md`, all 57 open issues, all of milestones 8 and 9, and the closed dependencies of
     milestone 8.
  3. Prior art from primary documentation: Kubernetes, k3s, k0s, KubeEdge, OpenYurt, Nomad,
     OpenStack, Proxmox VE, Incus, Harvester, CloudStack, Fleet, Azure Arc and 12 others.
- Spot checks by the lead, in a fresh clone: `install.sh:72-73`, `domains.go:54-57`,
  `configure-nodes.py:87`, `install-control.py:339-340`, `plugins/freeze/freeze.go:446-466`,
  `PLAN.md:1743-1764` and `2171`, and the owner comments on #567 and #217. These matched. One
  citation was wrong and is corrected here: the jump host rule of A9 is at `platform.go:497`.
- Grades use the Admiralty code: source A to F, confirmation 1 to 6. "The file says X" is A2. A cell
  that says what a shape needs is an inference and is 3 unless stated.
- No Proxmox host was touched. Nothing here was tested live; the last section lists the tests.

## The 4 deployment shapes

| Shape | What it is | What it lacks |
|---|---|---|
| A | 1 spare machine with Proxmox, paired into the lab's control plane (#568) | A public address, Cloudflare, PBS, NetBox, its own identity provider. It sits behind NAT and its owner has root |
| B | Several spare machines as one private cluster, joined like A | The same, plus a second network link and a quorum device |
| C | A site the lab runs (#217), like B09 | Nothing |
| D | An outsider installs carrel alone on blank Proxmox, with a control plane of their own (#570) | The lab's Keycloak, step-ca, Cloudflare zone and backup host |

A and B run no control plane: the lab's control plane serves them. C and D run one.

## Finding 1: a spare machine cannot join today

Class i means the core hard-codes something optional. Class ii means a feature that should move
out. Class g is a gap that is neither. All rows are A2 unless marked.

| ID | Stage | Class | What stops shape A | Where |
|---|---|---|---|---|
| A1 | install | i | Guest storage must be a ZFS pool | `scripts/install.sh:72-73`, `node-agent.py:72-76` |
| A2 | install | i | An exit node, a public address and a VLAN are required; private ranges are refused | `install-network.py:212-213, 267-272, 293-294` |
| A3 | install | i | Bootstrap asserts an exit node, then always builds CT 100, CT 101 and Caddy | `bootstrap-platform.py:438-468` |
| A4 | install | i | Install always sets up frr, dnsmasq, WireGuard and the EVPN controller and zones | `install-network.py:338-385` |
| A5 | install | i | CT 100 at `10.200.0.3` is assumed, prepared templates are required, the backup timer is on | `install-control.py:36, 333-347, 368, 569` |
| A6 | connect | g | One site only: a flat node list, one `public_address`, no site in the store | `config.go:22-175`, `capabilities.go:43-62` |
| A7 | connect | i | The agent dials the constant `10.200.0.3:8443`, its unit is pushed over SSH from the first exit node, and its source address is pinned | `configure-nodes.py:87-94, 321-330`, `agent_http.go:195-206` |
| A8 | connect | i | The control plane dials guests, and guests report to `10.200.0.3` | `lifecycle.go:361-370`, `guest-report.py:112`, `PLAN.md:1786` |
| A9 | run | i | A machine gets a public SSH port; with `public_ssh` false, create fails unless the site has the jump host | `lifecycle.go:48-53`, `platform.go:497` |
| A10 | run | i | Machine egress exists only as SNAT to the public VLAN address (C3) | `install-network.py:163, 409`, `node-agent.py:585-588` |
| A11 | run | i | The tenant DNS resolver shares CT 101 with Caddy at the fixed `10.200.0.2` | `bootstrap-platform.py:469`, `node-agent.py:1975, 2378` |
| A12 | run | i | The gateway sync is always built and sent | `network.go:504-506` |
| A13 | run | ii | ZFS usage accounting sits inside inventory and capacity | `node-agent.py:3483-3494`, `capacity.go:80` |
| A14 | run | ii | Freeze goes on only when the backup's verification state is `ok`, which only PBS sets; a wait of 0 aborts at once | `plugins/freeze/freeze.go:446-466` |

Shape D meets 11 points by the survey's count. 4 are shared with A: A1, A2 (for D it also means
one address cannot serve both management and public entry, C3), the prepared template rule of A5
(`install-control.py:339-340`) and A9. A11 to A14 apply to D as well. 7 are its own:

| ID | Class | What stops shape D | Where |
|---|---|---|---|
| D4 | i | The only example config holds WinLab values; the default domain is the lab's | `sites/b09/config.example.json`, `config.go:179` |
| D5 | i | `Validate` requires a public IPv4 and an origin under the domain | `config.go:253-270` |
| D6 | i | Agent identity needs a step-ca | `configure-nodes.py:215-240` |
| D7 | i | An off-cluster backup host is assumed and the backup timer is on | `configure-nodes.py:54`, `backup.go:183` |
| D9 | i | Tenant registration fails without Cloudflare: "DNS ownership checks are not configured; registration is paused" | `platform.go:286`, `domains.go:54-57` |
| D10 | i | The origin certificate is Cloudflare DNS-01 only and runs every maintenance pass | `origin.go:111-125`, `acme.go:53` |
| D11 | ii | DNS owner tags name `b09` (#828) | `domains.go:76`, `special_domains.go:56` |

18 of the 21 distinct rows are class i or g. Moving features out of the core clears only A13, A14
and D11.

## Finding 2: the documents hold 2 tiers and practise 3

| What the documents say | What is true | Grade |
|---|---|---|
| "The core is what every site must run ... Every other feature is a plugin that runs next to the site agent" (`PLAN.md:1745-1746`) | IPv6, NetBox, the SSH user CA, telemetry and the portal keys are optional and run inside the control plane, switched by a config key. PLAN 8.5 lists several of them as plugins | A2 |
| A plugin is the optional tier | The plugin mechanism was chosen for crash isolation, its own release cadence and the systemd sandbox, not for optionality (`docs/evaluations/2026-11-26-plugin-mechanism.md`). "Optional" and "separate process" are 2 independent axes | A2 |
| Plugins are independent of the core | The core keeps each plugin's object ledger, holds, quota dimensions and the frozen machine record (#663, #664) | A2 |
| "Plugins loaded into the control plane process" are not planned (`PLAN.md:2171`), and the contract is per node and per machine (`docs/plugins.md`) | So public entry, NetBox, deploy and the alumni schedule cannot be plugins as the contract stands | A2 text, 3 inference |

Conflicts inside the plan that this boundary has to settle:

| # | One side | Other side |
|---|---|---|
| 1 | `node_drain` is in the "Migrate and drain" plugin (`PLAN.md:1760`) | Upgrades drain one node at a time (`PLAN.md:2035`), and several nodes are core work (`PLAN.md:90`) |
| 2 | Public entry is a plugin (`PLAN.md:1761`) | Publishing an application is a first release outcome (`PLAN.md:80-82`), and `deployment_apply`, which is core, builds public entries |
| 3 | One quota per tenant across sites (#217) | A private site's quota counts only there (#568, `PLAN.md:1734`) |
| 4 | A private site has "no EVPN" (#567) | Core tenant networks need the EVPN and VXLAN zones "from the first host on" (`PLAN.md:492`, `1755`). Whether "no EVPN" means between sites only is not written |
| 5 | A private site can be the second installation of #570 | The handbook install builds a control plane; #568 installs only Proxmox and the agent |
| 6 | "Plugin" reads as low risk | PLAN 8.5 puts DNS, certificates, public ports and root node work in plugins, which `AGENTS.md:47-49` rates high risk |
| 7 | Scheduled backups of running machines are out of scope (`PLAN.md:2027`) | #572 plans them as a plugin in milestone 9 |

Decided by the owner but not yet in the plan: the hybrid address model (#567, 2026-11-27: lab sites
stretch `10.200.N.0/24` over EVPN; a private site uses `10.<site>.<tenant>.0/24` over a WireGuard
star and is untrusted), and calls without `site` (#217, 2026-11-11: filled in while the tenant can
use exactly 1 site, refused with the list of sites after that).

Two numbering schemes are in use: GitHub milestones 1 to 9 are themes, and PLAN 11.3 rows M0 to M11
are acceptance rows. #856, #892 and #848 use the PLAN numbers.

## Finding 3: what other platforms do

Each row is B2 for the facts. The reading of them as a rule is the lead's inference, C3.

| Pattern | Evidence | What it says for carrel |
|---|---|---|
| The core is small and runs without the hub or a vendor | Kubernetes moved the cloud providers and their volume plugins out of tree (KEP-2395, KEP-625); k0s builds "providerless"; Harvester ships add-ons "to maintain a minimal installation footprint" | Cloudflare, PBS, NetBox and Keycloak specifics leave the always-on path |
| Optional has 2 mechanisms | Bundled and switched by a flag: k3s `--disable traefik`, Incus member roles, Harvester add-ons. A separate process: CSI, CNI, Nomad drivers. The stated reason for a separate process is another release cadence or third-party code | An optional feature is not a plugin by default. A plugin is for per-node work with its own cadence |
| The node dials out with a short-lived token | k3s agent, k0s (outbound 8132 and 6443), Fleet ("does not initiate connections to downstream clusters"), Azure Arc (outbound 443), GitHub runners (token valid 1 hour), Incus (single-use join token). Hub dials in: Coolify, CapRover, oVirt, EKS Hybrid Nodes | Shape A fits the first group only. The agent already connects out; pairing and the path are missing |
| The hub owns what decides placement | Kubernetes NodeRestriction forbids self-set role labels; a Nomad introduction token pins the node pool; ECS Anywhere stamps `ecs.capability.external` itself | A private site's id, owner and placement rule are set by the control plane, never by what the site reports |
| The node owner bounds privileged code the hub pushes | Azure Arc `extensions.allowlist`; Docker's privilege prompt for managed plugins | On shape A the owner trusts the lab, not the other way round |

No system read here protects the hub from a node owner with root by technical means. Proxmox and
Incus cluster members trust each other fully, which supports "one private cluster joins as one site".

## Proposed boundary

A feature is placed by 3 tests, in order:

1. Do shapes A, B, C and D all need it? Then it is core and always on.
2. If not, does it run on every node against one machine, with value in its own release cadence or
   in third-party authorship? Then it is a node plugin (a separate process, the #564 contract).
3. Otherwise it stays in the carrel code and is switched: by a site capability when it needs
   something the site has or lacks, or by a control plane setting when it integrates an outside
   service.

| Placement | Features | A | B | C | D |
|---|---|---|---|---|---|
| Core, always on | Tenants, quota, requests, keys, audit, sign-in through any OIDC provider | lab's | lab's | yes | yes |
| | Operations, reconcile, capacity, the outbound node agent and its protocol | yes | yes | yes | yes |
| | Machine lifecycle on the storage the node has, platform images | yes | yes | yes | yes |
| | Tenant addressing, isolation (`peer_*`, `vip_*`, `deployment_apply`), machine egress through the site's own uplink, the tenant DNS resolver | yes | yes | yes | yes |
| | A path into a machine over SSH. The mechanism follows the site: a public port, or the main site's jump host | via lab | via lab | yes | yes |
| Core, switched by a site fact | `machine_migrate`, `node_drain`: 2 or more nodes | no | yes | yes | may |
| | Control plane backup: where a control plane runs | no | no | yes | yes |
| Site capability | Public entry: ports, HTTPS domains and Caddy, public IPs, IPv6. Needs an exit node and a public address | via lab or none | via lab or none | yes | may |
| | Client VPN, the jump host, a service host for services | no | no | may | may |
| Control plane module, off by default | The DNS provider and ACME, NetBox sync, the lab SSH user CA, portal keys, the alumni schedule, telemetry, `machine_import`, apps and runners | lab's | lab's | may | may |
| Node plugin | Snapshot, freeze, tag, scheduled backups (#572) | may | may | may | may |

What changes against PLAN 8.5:

- Migrate and drain return to the core, switched by node count (conflict 1).
- Public entry, connectivity, deploy and NetBox are optional but are not plugins. They are site
  capabilities or control plane modules (conflicts 2 and 6, and `PLAN.md:2171`).
- `peer_*` and `vip_*` are isolation and stay core.
- The SSH path is core as an outcome; the public port is one way to provide it.
- Freeze should accept any storage vzdump can write to, so a site without PBS can use it. The
  Proxmox documentation says vzdump writes to file-level storage and that verification is "only
  useful for PBS storages" (B2).

Does a plugin get root on a node? The earlier reason, tenant isolation, holds only on shape C, where
other tenants and lab secrets share the nodes. On A, B and D the owner already has root, so the rule
is hygiene. The recommendation stays the same for a different reason: privileged work stays in the
node agent's closed set of operations, so one rule fits every shape and a third-party plugin never
needs root (C3).

## Order of work

| Step | Work | Clears | Needs an owner decision |
|---|---|---|---|
| 0 | Write the decided address model and the `site` rule into PLAN 8.4; replace the PLAN 8.5 table with the placement above; fix the #217 body | conflicts 1, 2, 6 | the placement table |
| 1 | Remove hard-coded options that need no decision: any guest storage; tenant registration without Cloudflare; a resolver that is not tied to Caddy; no gateway sync where there is no gateway; freeze without PBS verification; site names instead of `b09` | A1, A11, A12, A13, A14, D9, D10, D11 | no |
| 2 | Give the control plane a site dimension: config, store, capabilities, placement and plugin ledger keys | A6 | quota per site |
| 3 | Pair a private site: a single-use token, admin approval, an agent path that works behind NAT, guest probes through the agent, egress through the node's uplink, the SSH path | A2 to A5, A7 to A10 | the agent path; the scope of "no EVPN" |
| 4 | Operate a private site: upgrade, unpair, what its owner sees, a site with no backup storage | the gaps below | no |
| 5 | Standalone install (#570) on the same site files | D4 to D7 | whether shape D is a goal |

The generic plugin call (replacing the 2 hand-written ones in `freeze_plugin.go` and
`snapshot_drift.go`) and #572 can go at any time; they depend on none of the steps.

## Unfinished milestones against this boundary

What each open item becomes under the placement, what optional thing it assumes, and the step it
waits on. Sources are the issue texts (A2); the placement column is this report's proposal.

| Milestone | Item | Placement | Assumes | Waits on |
|---|---|---|---|---|
| 8 | #217 several lab clusters as sites | Core: the site dimension | An exit node, a gateway and backup storage per site, each a site capability | Step 2 |
| 8 | #567 address and trust model | Core: addressing | Decided 2026-11-27; open boxes are limits, IPv6 for private sites, ids, the threat model | Step 0, then 3 |
| 8 | #568 private sites (no sub-issues yet) | Core: pairing and placement | "A private site runs the core only unless it installs plugins", yet it also lists public entry as a choice | Steps 3 and 4 |
| 9 | #570 a second site from the handbook alone | Core: the installer | A private site "can be this second installation", but the handbook builds a control plane | Step 3 or 5, by decision 6 |
| 9 | #571 control plane restore drill | Core, where a control plane runs | An off-cluster backup host | None |
| 9 | #572 scheduled backups | Node plugin | Backup storage; "sites without backup storage report the capability as missing" | None |
| 9 | #644 managed Postgres | A service on machines, not core | PBS for backups and the lab step-ca for certificates | #572 and the certificate module |
| 9 | #856 and #861 to #865 alumni schedule | Control plane module | The lab's Keycloak group | None, lab only |
| 9 | #892, #897, #898, #907 `machine_import` | Control plane module | A source Proxmox host the control plane can reach | None, a single move for B09 |
| 9 | #821, #827 `machine_reset_access` notice | Core | The notice rides an optional alert channel: "carrel has no mail sender" | A notification seam, not planned here |
| 4 | #189 extract `netbox`, `acme`, `cloudflare` packages | Control plane modules | Milestone 6 complete, which it now is | Step 1 |
| 4 | #142, #350 site IPv6 | Site capability, off by default today | A routed prefix | None |
| 4 | #443 SSH CA backfill | Control plane module | The lab SSH user CA | None, lab only |
| 4 | #280, #236, #242, #260 function host tails | Site capability: a service host | A service host installed by hand | None |
| none | #89 several exit nodes | Site capability: public entry | More than 1 public address | Step 2 |
| none | #103 network model in AWS terms | Core: addressing | Regions and zones, which #217 introduces | Step 2 |
| none | #848 skills | Not placed by PLAN 8.5 | Nothing from a site | A row in the table |
| none | #882 VXLAN and BGP trust any host on the node network | Core: isolation | A node network shared with other hosts, which shapes B and C have | None |
| none | #965, #966, #968 plugin token scope and a resource pool | Node plugin, with a core pool | Infra guests outside the pool | None |
| none | #670, #680, #943 plugin limits, records, `made_nothing` | Node plugin contract | Nothing | None |

Read against the shapes: milestone 8 is entirely core work, and none of it is plugin work. Milestone
9 mixes 3 placements, and 2 of its items (#644, #821) lean on optional services without saying so.

## Decisions that are the owner's

| # | Decision | Options | What it fixes | Decided 2026-11-29 |
|---|---|---|---|---|
| 1 | How a control-plane-level optional feature is packaged | a. A setting that switches a module (what IPv6 and NetBox do today). b. A new plugin point in the control plane, which `PLAN.md:2171` rules out | Whether public entry, NetBox and deploy can ever be "plugins" | a |
| 2 | How a private site's agent reaches the control plane | a. A public HTTPS listener and a pairing token. b. Through the WireGuard star, which needs the tunnel before pairing | Steps 2 and 3 | a |
| 3 | Quota across sites | a. One per tenant (#217). b. A private site's quota counts only there (#568). c. Split by dimension: compute per site, shared names and ports per tenant | The quota key in the core | c |
| 4 | "No EVPN" on a private site | a. Between sites only. b. Also inside a private cluster of several nodes | Whether shape B needs a second link, and whether tenant networks stay one design | a |
| 5 | Who may be placed on a private site | a. The owner's personal tenant only. b. Also project tenants the owner belongs to, whose data the owner's root can then read | The promise in PLAN 7.7 | a |
| 6 | Shape D | a. A goal: the licence (`README.md:58`, "Private to NYCU WinLab") and the handbook ("For lab admins") change. b. Not a goal: #570 covers lab sites and private sites only | Step 5 | a |

The owner answered all 6 on 2026-11-29, and `PLAN.md` sections 1.1, 1.5, 8.4 and 14 carry the
answers. The owner also restated what carrel is: one MCP API for AI agents, a control plane and a
data plane, private hardware under the same API, sites that differ in purpose (servers, GPUs,
DPUs) and plugins written to a contract. "Zone" and "cluster" in that statement both mean a site,
so the boundary above stands and only the vocabulary changed. Decision 6 means the licence line in
the README and the handbook's audience change in step 5.

## Gaps no issue covers

Each rests on a search of 417 issue titles and bodies that found nothing, so each is grade 4.

- Pairing from behind NAT, and who mints the first credential: a step-ca token needs the
  provisioner key, which a member does not hold.
- The agent as a proxy for what the control plane dials today (readiness probes, guest reports).
- An untrusted agent holding the global writer lock: `create` and `action` run under it (C3).
- Upgrading a private site's agent and plugins. The control plane serves protocol N and N-1 and "a
  site must not skip a release", so the slowest owner paces lab releases.
- Unpairing, revoking and an owner who switches the machine off: the 10 minute silence alert pages
  lab admins.
- What a private site's owner may see and do.
- A site with no backup storage: who protects its disks.
- Plugin ledger keys carry no site, while VMIDs are unique per site only (C3).
- Shape B: one network port for underlay and tenants, and a quorum device outside the cluster.
- The `10.<site>.<tenant>.0/24` plan sits inside `10.0.0.0/8`, where `10.200/16`, `10.201/16`,
  `10.251/16` and member networks already live, and guests drop all of `10.0.0.0/8` (C3).

## Not tested

Run these on staging before treating a grade 3 cell as fact:

1. Freeze against a directory storage, and read the verification state.
2. `install-network.py` with no public address, and read the nft output for egress.
3. Tenant registration with Cloudflare unset.
4. An EVPN zone on a single node. The Proxmox documentation gives no minimum and calls the EVPN
   controller a technology preview.
