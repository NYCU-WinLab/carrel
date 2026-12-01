package carrel

import (
	"fmt"
	"log/slog"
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

// liveSiteMachines maps each machine of an active private site whose agent
// reported its tunnel key to that site: only those can be reached.
func (e *Execution) liveSiteMachines() map[int]site {
	out := map[int]site{}
	for _, s := range e.P.privateSites(siteActive) {
		if str(e.S.SiteGet(siteKeysKind, str(s.ID))["key"]) == "" {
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

// siteHasEntry reports whether one of the owner's ports leads to a machine
// on st: its tunnel then carries siteEntryAddress too.
func (e *Execution) siteHasEntry(st site) bool {
	vmids := map[int]bool{}
	for _, m := range e.S.Objects("machines", st.Owner) {
		if st.has(str(m["node"])) {
			vmids[integer(m["vmid"])] = true
		}
	}
	for _, p := range e.S.Objects("ports", st.Owner) {
		if p["state"] != "deleting" && vmids[integer(p["vmid"])] {
			return true
		}
	}
	return false
}

// entryGrant finds the approval that lets port_open publish port/proto of
// a private site's machine vmid: on public_port, or on a port of the
// tenant's block when public is 0.
func (e *Execution) entryGrant(n, vmid, port int, proto string, public int) specialPort {
	for _, g := range e.specialPorts(n) {
		if g.VMID == vmid && g.Port == port && g.Proto == proto && g.PublicPort == public {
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
