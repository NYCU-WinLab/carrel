package carrel

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
)

// privateMachineDrops are the machine fields a private site never gets, on
// top of the ones no node gets (#1119): its owner has root there, so a
// credential or another site's backup detail would leave carrel's hands.
var privateMachineDrops = []string{"ssh_keys", "runcmd", "user_data", "readiness_token", "ca_principals",
	"ca_grants", "ca_applied", "ca_sync", "thaw_backup", "freeze_backup", "freeze_runs", "disk_volume",
	"resize_from", "access_operation"}

// siteState is the state a site's nodes get. A lab site gets the lab
// state as it is. A private site gets its owner's rows only (PLAN 8.4,
// #1119, #1120): the owner's tenant entry, the owner's machines on that
// site's nodes, and the owner's networks, ports, peers, domains, virtual
// addresses, public addresses and VPN clients. It never gets the fetch
// network, certificates, domain grants or delegated names.
func (e *Execution) siteState(lab D, st site) D {
	if st.Kind != siteKindPrivate {
		return lab
	}
	owner := st.Owner
	out := e.S.Desired(owner)
	// Lab public addresses bind lab machines only, on the lab's uplink.
	delete(out, "public_ips")
	tenants := []D{}
	for _, t := range dicts(out["tenants"]) {
		if integer(t["n"]) == owner {
			tenants = append(tenants, D{"n": t["n"], "slug": t["slug"], "status": t["status"]})
		}
	}
	out["tenants"] = tenants
	machines := []D{}
	for _, m := range dicts(out["machines"]) {
		if integer(m["tenant_n"]) == owner && st.has(str(m["node"])) {
			machines = append(machines, without(m, privateMachineDrops...))
		}
	}
	out["machines"] = machines
	// A peer admits another tenant's address into the owner's network:
	// that address would point the site at the other tenant, so it stays off.
	peers := []D{}
	for _, g := range dicts(out["peers"]) {
		if ownsSource(str(g["source"]), owner, st) {
			peers = append(peers, g)
			continue
		}
		slog.Warn("private_site_peer_left_out", "site", st.Name, "peer", str(g["id"]))
	}
	out["peers"] = peers
	// The lab list already holds the frozen machines' names and the ready
	// state; only the owner's rows go.
	domains := []D{}
	for _, d := range dicts(lab["domains"]) {
		if integer(d["tenant_n"]) == owner {
			domains = append(domains, d)
		}
	}
	out["domains"] = domains
	// The node's tenant range, 10.O.N.0/24 (#1185).
	out["site_prefix"] = st.Prefix
	if peer := e.labPeer(st); peer != nil {
		out["lab_peer"] = peer
	}
	return out
}

// ownsSource reports whether a peer source is inside the owner's own
// addresses: its lab /24 or its /24 on the private site.
func ownsSource(source string, owner int, st site) bool {
	if !strings.Contains(source, "/") {
		source += "/32"
	}
	p, err := netip.ParsePrefix(source)
	if err != nil {
		return false
	}
	for _, own := range []string{fmt.Sprintf("10.200.%d.0/24", owner), privateTenantPrefix(st.Prefix, owner)} {
		if n, err := netip.ParsePrefix(own); err == nil && n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// privateTenantPrefix is tenant n's /24 in a private site's 10.O.0.0/16
// (PLAN 8.4), or "" for a prefix that is not one.
func privateTenantPrefix(prefix string, n int) string {
	p, err := netip.ParsePrefix(prefix)
	if err != nil || !p.Addr().Is4() || p.Bits() != 16 {
		return ""
	}
	a := p.Addr().As4()
	return fmt.Sprintf("%d.%d.%d.0/24", a[0], a[1], n)
}

// withoutPrivateMachines is the lab state with no machine of a private
// site: a lab node, the gateway's hosts and the jump host never hold one,
// and its address is in another site's pool (#1098). Reconcile builds every
// lab request from it.
func (e *Execution) withoutPrivateMachines(state D) D {
	machines := []D{}
	for _, m := range dicts(state["machines"]) {
		if e.P.siteOf(m).Kind != siteKindPrivate {
			machines = append(machines, m)
		}
	}
	state["machines"] = machines
	return state
}
