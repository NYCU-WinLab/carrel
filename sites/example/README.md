# Example site

The smallest configuration the control plane starts with. It holds no WinLab value: copy
`config.json` to `/etc/carrel/config.json` in the control plane container and replace each value
with your own. Every optional feature of the control plane (DNS provider and certificates, NetBox,
telemetry and the rest) stays off until you add its keys. A node plugin's features, such as freeze
and snapshots, come on when a node reports that plugin.

| Key | What it is |
|---|---|
| `origin` | The URL members and their agents reach carrel at. Its host must be under `domain`. |
| `domain` | The DNS zone carrel names hosts under, such as `<machine>.<tenant>.example.org`. Required, with no default. |
| `issuer` | The OpenID Connect issuer members sign in with, as an https URL. |
| `oidc.admin_groups` | Group patterns whose members are admins. Required with `issuer`. |
| `oidc.member_groups` | Group patterns whose members may sign in. Required with `issuer`. A token in none of these groups is refused. |
| `database` | The SQLite file that holds carrel's state. |
| `site` | A short name for this site, one DNS label. It tags the DNS records carrel owns. |
| `public_address` | The public IPv4 address of the first exit node. |
| `nodes` | The Proxmox nodes: a name and the SSH target that reaches it. |

`oidc` also takes `audience` and `client_id` (default `carrel-mcp`), `username_claim` (default
`preferred_username`), `groups_claim` (default `groups`) and `project_group_prefix`. With no
`project_group_prefix` there are no project tenants.

The values for WinLab's B09 site are in [`../b09/config.example.json`](../b09/config.example.json).
