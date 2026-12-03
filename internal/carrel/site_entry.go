package carrel

import (
	"fmt"
	"log/slog"
	"strconv"
)

// A private site's machine can take a port of the lab's public address
// (PLAN 8.4, #1102). An admin approves the target first, through
// port_request with machine and port, as the lab's address must not lead to
// a host its owner controls without that.
//
// The exit node DNATs the public port to the machine as for a lab machine,
// and gives the flow siteEntryAddress as its source before it enters the
// tenant VRF: the guest's default route leaves by its owner's uplink, so an
// answer to the client's own address would never come back through the
// tunnel. The guest sees siteEntryAddress, not the client.

// siteEntryAddress is the source of public flows to private sites. No host
// holds it; it lives in the exit node's conntrack only.
const siteEntryAddress = "10.200.0.5"

// siteGatewayAddress is the platform gateway's, which proxies a name to a
// private site's machine (#1102); the guest sees it, not the client.
const siteGatewayAddress = "10.200.0.2"

// liveSiteMachines maps each machine of an active private site whose agent
// reported its tunnel key to that site: only those can be reached.
func (e *Execution) liveSiteMachines() map[int]site {
	out := map[int]site{}
	for _, s := range e.P.privateSites(siteActive) {
		if str(e.S.SiteGet(siteKeysKind, str(s.ID))["key"]) == "" || !e.ownerActive(s) {
			continue
		}
		for _, m := range e.S.Objects("machines", s.Owner) {
			if s.has(str(m["node"])) {
				out[integer(m["vmid"])] = s
			}
		}
	}
	return out
}

// ownerActive reports whether a private site's owner is active: a
// suspended owner's site keeps no tunnel and no lab entry.
func (e *Execution) ownerActive(s site) bool {
	t := e.S.TenantN(s.Owner)
	return t != nil && t["status"] == "active"
}

// labPorts is the lab state's port grants. A grant to a private site's
// machine goes only while that site is live, marked site_entry; otherwise it
// stays out, as the exit node refuses an address outside the lab.
func (e *Execution) labPorts(ports []D) []D {
	live := e.liveSiteMachines()
	private := map[int]bool{}
	for _, m := range e.S.Objects("machines") {
		if e.P.siteOf(m).Kind == siteKindPrivate {
			private[integer(m["vmid"])] = true
		}
	}
	out := []D{}
	for _, p := range ports {
		id := integer(p["vmid"])
		if !private[id] || p["vip"] != nil && p["vip"] != "" {
			out = append(out, p)
			continue
		}
		if _, ok := live[id]; !ok {
			slog.Info("site_entry_left_out", "port", str(p["id"]))
			continue
		}
		out = append(out, merge(p, D{"site_entry": true}))
	}
	return out
}

// siteEntries reports whether one of the owner's ports, and one of its
// domains, leads to a machine on st: its tunnel then carries
// siteEntryAddress, and the gateway's address.
func (e *Execution) siteEntries(st site) (port, name bool) {
	vmids := map[int]bool{}
	for _, m := range e.S.Objects("machines", st.Owner) {
		if st.has(str(m["node"])) {
			vmids[integer(m["vmid"])] = true
		}
	}
	for _, p := range e.S.Objects("ports", st.Owner) {
		port = port || p["state"] != "deleting" && vmids[integer(p["vmid"])]
	}
	for _, d := range e.S.Objects("domains", st.Owner) {
		name = name || d["state"] != "deleting" && vmids[integer(d["vmid"])]
	}
	return port, name
}

// labDomains is the lab state's domains. A domain of a private site's
// machine goes only while that site is live, with the machine's address and
// marked site_entry: the gateway proxies to it over the tunnel (#1102).
func (e *Execution) labDomains(domains []D) []D {
	live := e.liveSiteMachines()
	out := []D{}
	for _, d := range domains {
		m := e.S.Get("machines", str(d["vmid"]))
		if d["vip"] != nil && d["vip"] != "" || m == nil || e.P.siteOf(m).Kind != siteKindPrivate {
			out = append(out, d)
			continue
		}
		if _, ok := live[integer(m["vmid"])]; !ok {
			slog.Info("site_entry_left_out", "domain", str(d["id"]))
			continue
		}
		out = append(out, merge(d, D{"site_entry": true, "ip": m["ip"]}))
	}
	return out
}

// checkNameTarget checks a request for a lab name to a private site's
// machine (#1102): an exact name, and the machine the tenant's and on a
// private site.
func (e *Execution) checkNameTarget(a, t D, kind string) D {
	if a["machine"] == nil || a["target_port"] == nil {
		fail("invalid", "Give both machine and target_port", D{"recovery": "revise_request"})
	}
	if kind != "exact" {
		fail("invalid", "A private site's machine takes an exact name only", D{"recovery": "revise_request"})
	}
	m := e.Machine(t, a["machine"])
	if e.P.siteOf(m).Kind != siteKindPrivate {
		fail("invalid", "machine and target_port are for a private site's machine; a lab machine takes a name with domain_add", D{"recovery": "revise_request"})
	}
	port := integer(a["target_port"])
	if port < 1 || port > 65535 {
		fail("invalid", "Give a target_port from 1 to 65535", D{"recovery": "revise_request"})
	}
	return D{"machine": m["name"], "vmid": integer(m["vmid"]), "target": m["allocation_id"], "target_port": port, "site": e.P.siteOf(m).Name}
}

// checkNameGrant fails unless a name's grant may serve the target: a
// private site's machine only under a grant approved for it and its port,
// and such a grant for that target alone.
func (e *Execution) checkNameGrant(g domainGrant, vmid, port int, named bool) {
	m := e.S.Get("machines", strconv.Itoa(vmid))
	private := vmid != 0 && m != nil && e.P.siteOf(m).Kind == siteKindPrivate
	if private && (!named || g.Target == "" || g.Target != str(m["allocation_id"]) || g.TargetPort != port) {
		fail("forbidden", "A machine on a private site takes a lab name only after an admin approves it: file domain_request with name, machine and target_port",
			D{"recovery": "resolve_prerequisite"})
	}
	if !private && g.Target != "" {
		fail("conflict", "This name is approved for another target", D{"recovery": "revise_request"})
	}
}

// entryGrant finds the approval that lets port_open publish port/proto of
// a private site's machine vmid: on public_port, or on a port of the
// tenant's block when public is 0.
func (e *Execution) entryGrant(n, vmid, port int, proto string, public int) specialPort {
	m := e.S.Get("machines", strconv.Itoa(vmid))
	for _, g := range e.specialPorts(n) {
		if g.VMID == vmid && g.Port == port && g.Proto == proto && g.PublicPort == public && m != nil && g.Target == str(m["allocation_id"]) {
			return g
		}
	}
	what := "a port of your block"
	if public != 0 {
		what = fmt.Sprintf("public port %d", public)
	}
	fail("forbidden", "A machine on a private site takes a lab port only after an admin approves it: file port_request with machine, port and proto for "+what,
		D{"recovery": "resolve_prerequisite"})
	return specialPort{}
}
