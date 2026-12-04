package carrel

import (
	"fmt"
	"log/slog"
	"runtime"
	"sort"
	"sync"
	"time"
)

func (e *Execution) sameOperation(o D) bool { return e.Op != nil && o["operation_id"] == e.Op["id"] }
func (e *Execution) NetworkAction(tool string, a, t D) D {
	n := integer(t["n"])
	switch tool {
	case "network_list":
		return D{"networks": e.S.Objects("networks", n)}
	case "port_list":
		r := D{"ports": e.PublicGrants("ports", n)}
		if grants := e.publicSpecialPorts(n); len(grants) > 0 {
			r["special_ports"] = grants
		}
		if own := e.publicOwnEntries(n); len(own) > 0 {
			r["own_address_ports"] = own
		}
		return r
	case "peer_list":
		return D{"peers": e.PublicGrants("peers", n)}
	case "vip_list":
		return D{"vips": e.PublicGrants("vips", n)}
	case "vip_add", "vip_remove":
		return e.VIPAction(tool, a, t)
	case "network_create":
		return e.networkCreate(a, t)
	case "network_delete":
		return e.networkDelete(a, t)
	case "machine_nic_attach":
		return e.nicAttach(a, t)
	case "machine_nic_detach":
		return e.nicDetach(a, t)
	case "port_open":
		return e.portOpen(a, t)
	case "port_close":
		return e.portClose(a, t)
	case "peer_allow":
		return e.peerAllow(a, t)
	case "peer_revoke":
		return e.peerRevoke(a, t)
	}
	fail("invalid", "Unknown network tool")
	return nil
}

func (e *Execution) networkCreate(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	nets := e.S.Objects("networks", n)
	old := find(nets, func(v D) bool { return v["name"] == a["name"] })
	if old != nil && !e.sameOperation(old) {
		fail("conflict", "Network name already exists", D{"recovery": "revise_request"})
	}
	delta := D{}
	if old == nil {
		delta["networks"] = 1
	}
	e.Quota(t, "", delta)
	network := old
	if network == nil {
		// The network belongs to the site siteFor picks, as a machine does.
		at := e.siteFor(t, a)
		network = e.NetworkSpec(t, a, nil)
		network["site"] = at.Name
	}
	if !dry {
		e.Put("networks", network["id"], n, network)
		e.Reconcile()
	} else {
		network = without(network, "id", "serial", "tenant_n")
		network["state"] = "planned"
	}
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, "", delta)
	}
	return D{"network": network, "dry_run": dry, "quota_after": q}
}

func (e *Execution) networkDelete(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	nets := e.S.Objects("networks", n)
	network := find(nets, func(v D) bool { return v["name"] == a["network"] || v["id"] == a["network"] })
	if network == nil {
		fail("not_found", "Network not found")
	}
	delta := D{"networks": -1}
	if a["confirm"] != network["name"] {
		fail("invalid", "confirm must equal the network name")
	}
	for _, m := range e.S.Objects("machines", n) {
		for _, nic := range dicts(m["nics"]) {
			if nic["network"] == network["id"] {
				fail("conflict", "Network still has attached NICs", D{"recovery": "resolve_prerequisite"})
			}
		}
	}
	if !dry {
		network["state"] = "deleting"
		e.Put("networks", network["id"], n, network)
		e.Reconcile()
		e.S.Remove("networks", network["id"])
		network["state"] = "deleted"
	}
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, "", delta)
	}
	return D{"network": network, "dry_run": dry, "quota_after": q}
}

func (e *Execution) nicAttach(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	m := e.Machine(t, a["machine"])
	nics := dicts(m["nics"])
	network := find(e.S.Objects("networks", n), func(v D) bool { return v["id"] == a["network"] || v["name"] == a["network"] })
	if network == nil {
		fail("not_found", "Network not found in this tenant")
	}
	// A network reaches only machines on its own site; a network from before
	// sites were recorded belongs to the home site.
	if at, home := e.P.siteOf(m).Name, e.P.home().Name; or(str(network["site"]), home) != at {
		fail("invalid", "This network belongs to site "+or(str(network["site"]), home)+" and this machine is on "+at+"; cross-site traffic uses the primary network", D{"recovery": "revise_request", "site": at})
	}
	existing := find(nics, func(v D) bool { return v["network"] == network["id"] })
	if existing != nil && !e.sameOperation(existing) {
		fail("conflict", "Machine already attached to this network", D{"recovery": "revise_request"})
	}
	i := 0
	if existing != nil {
		i = integer(existing["index"])
	} else {
		i = nextNIC(nics)
	}
	if i == 0 {
		fail("quota_exceeded", "Machine already has 8 NICs")
	}
	nic := existing
	if nic == nil {
		nic = e.NICSpec(m, network, i)
		nics = append(nics, nic)
	}
	request := D{"action": "nic_attach", "index": i, "serial": network["serial"], "nic": nic}
	if !dry {
		m["nics"] = nics
		e.Put("machines", m["vmid"], n, m)
		e.Reconcile()
		e.Call(merge(D{"op": "action", "machine": m}, request))
		m["nics"] = nics
		e.NICReadiness(m, nic)
		e.Put("machines", m["vmid"], n, m)
	}
	return e.nicResult(m, nics, dry, t)
}

func (e *Execution) nicDetach(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	m := e.Machine(t, a["machine"])
	nics := dicts(m["nics"])
	i := integer(a["nic"])
	if !dry && m["kind"] == "vm" && powerState(obj(e.Call(D{"op": "status", "machine": m}))) == "paused" {
		fail("conflict", "Resume or shut down the VM before detaching a NIC; a paused guest cannot acknowledge hot unplug", D{"recovery": "resolve_prerequisite"})
	}
	if i == 0 || find(nics, func(n D) bool { return integer(n["index"]) == i }) == nil {
		if e.Op != nil && i != 0 {
			e.Reconcile()
			return D{"nics": nics, "quota_after": e.Quota(t, "")}
		}
		fail("invalid", "Only attached private NICs can be detached")
	}
	request := D{"action": "nic_detach", "index": i}
	nics = filter(nics, func(n D) bool { return integer(n["index"]) != i })
	if !dry {
		e.Call(merge(D{"op": "action", "machine": m}, request))
		m["nics"] = nics
		if len(nics) == 0 {
			delete(m, "network_verification")
		}
		e.Put("machines", m["vmid"], n, m)
		e.Reconcile()
	}
	return e.nicResult(m, nics, dry, t)
}

// nicResult is the reply both machine_nic tools share.
func (e *Execution) nicResult(m D, nics []D, dry bool, t D) D {
	r := D{"nics": nics, "dry_run": dry, "quota_after": e.Quota(t, "")}
	if !dry {
		r["machine"] = e.PublicMachine(m, e.ports(integer(t["n"])))
	}
	return r
}

func (e *Execution) portOpen(a, t D) D {
	if a["address"] != nil {
		// The owner's own address: recorded only (#1102).
		return e.ownEntryOpen(a, t)
	}
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	vmid, ip, vip := e.publishTarget(t, a, true)
	// public_port asks for a special port the tenant was granted.
	special := a["public_port"] != nil
	var reserved specialPort
	if vip.ID == "" && e.P.siteOf(e.Machine(t, a["machine"])).Kind == siteKindPrivate {
		// Only a target an admin approved (#1102).
		reserved = e.entryGrant(n, vmid, integer(a["port"]), str(a["proto"]), integer(a["public_port"]))
	} else if special {
		reserved = e.specialPortFor(n, integer(a["public_port"]), str(a["proto"]))
	}
	for _, p := range e.ports(n) {
		if special && p.PublicPort == reserved.PublicPort && p.Proto == reserved.Proto && (p.VMID != vmid || p.VIP != vip.ID || float64(p.Port) != num(a["port"])) {
			fail("conflict", "This special port already forwards to another target; close it with port_close first", D{"recovery": "resolve_prerequisite"})
		}
		if p.VMID == vmid && p.VIP == vip.ID && float64(p.Port) == num(a["port"]) && p.Proto == a["proto"] && p.Special == special && (!special || p.PublicPort == reserved.PublicPort) {
			if p.State == "deleting" {
				fail("conflict", "Finish removing this port before reopening it", D{"recovery": "finish_cleanup"})
			}
			if !dry {
				e.Reconcile()
			}
			return D{"port": e.PublicGrant("ports", p.D(), n), "quota_after": e.Quota(t, "")}
		}
	}
	requireHolder(vip)
	delta := D{"public_ports": 1}
	e.Quota(t, "", delta)
	public := reserved.PublicPort
	if !special {
		public = e.AllocatePort(t)
	}
	opened := portGrant{ID: fmt.Sprintf("%d-%d-%s", n, public, str(a["proto"])), TenantN: n, VMID: vmid, VIP: vip.ID, IP: ip, PublicPort: public, Port: integer(a["port"]), Proto: str(a["proto"]), Special: special, Site: e.targetSite(t, vmid, vip)}
	grant := opened.D()
	if !dry {
		e.Put("ports", opened.ID, n, opened)
		e.Reconcile()
	} else {
		grant = D{"port": a["port"], "proto": a["proto"], "state": "planned"}
		if vip.ID != "" {
			grant["vip"] = vip.ID
		} else {
			grant["machine"] = e.Machine(t, a["machine"])["name"]
		}
	}
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, "", delta)
	}
	return D{"port": e.PublicGrant("ports", grant, n), "dry_run": dry, "quota_after": q}
}

func (e *Execution) portClose(a, t D) D {
	if out, ok := e.ownEntryClose(a, t); ok {
		return out
	}
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	var closing portGrant
	ok := false
	for _, p := range e.ports(n) {
		if p.ID == a["id"] {
			closing, ok = p, true
			break
		}
	}
	if !ok {
		fail("not_found", "Port grant not found")
	}
	delta := D{"public_ports": -1}
	if !dry {
		closing.State = "deleting"
		e.Put("ports", closing.ID, n, closing)
		e.Reconcile()
		e.S.Remove("ports", closing.ID)
		closing.State = "deleted"
	}
	grant := closing.D()
	q := e.Quota(t, "")
	if dry {
		q = e.Quota(t, "", delta)
	}
	return D{"port": e.PublicGrant("ports", grant, n), "dry_run": dry, "quota_after": q}
}

func (e *Execution) peerAllow(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	var peer peerGrant
	m := e.Machine(t, a["machine"])
	e.refusePrivateEntry(m)
	source := find(e.S.Tenants(), func(t D) bool { return t["slug"] == a["from_tenant"] })
	if source == nil || source["status"] != "active" {
		fail("not_found", "Source tenant not found")
	}
	src := fmt.Sprintf("10.200.%d.0/24", integer(source["n"]))
	if a["from_machine"] != nil {
		src = str(e.Machine(source, a["from_machine"])["ip"]) + "/32"
	}
	found := false
	for _, p := range e.peers(n) {
		if p.Source == src && p.Target == m["ip"] && float64(p.Port) == num(a["port"]) && p.protocol() == "tcp" {
			peer, found = p, true
			break
		}
	}
	if !found {
		peer = peerGrant{ID: randomID()[:16], TenantN: n, Source: src, Target: str(m["ip"]), Port: integer(a["port"]), Proto: "tcp"}
	}
	if peer.State == "deleting" {
		fail("conflict", "Finish removing this peer grant before reusing it", D{"recovery": "finish_cleanup"})
	}
	grant := peer.D()
	if !dry {
		e.Put("peers", peer.ID, n, peer)
		e.Reconcile()
	} else {
		grant = without(grant, "id", "tenant_n")
	}
	return D{"peer": e.PublicGrant("peers", grant, n), "dry_run": dry, "quota_after": e.Quota(t, "")}
}

func (e *Execution) peerRevoke(a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	var peer peerGrant
	found := false
	for _, p := range e.peers(n) {
		if p.ID == a["id"] {
			peer, found = p, true
			break
		}
	}
	if !found {
		fail("not_found", "Peer grant not found")
	}
	if !dry {
		peer.State = "deleting"
		e.Put("peers", peer.ID, n, peer)
		e.Reconcile()
		e.S.Remove("peers", peer.ID)
		peer.State = "deleted"
	}
	return D{"peer": e.PublicGrant("peers", peer.D(), n), "dry_run": dry, "quota_after": e.Quota(t, "")}
}

// VIPAction keeps a tenant's virtual addresses (issue #96). carrel only lets
// each holder's NIC use the address; keepalived or kube-vip in the guests
// decides which holder answers for it.
func (e *Execution) VIPAction(tool string, a, t D) D {
	dry, n := boolean(a["dry_run"]), integer(t["n"])
	vips := e.vips(n)
	var vip vipRecord
	found := false
	for _, v := range vips {
		if v.Name == a["name"] {
			vip, found = v, true
		}
	}
	if tool == "vip_add" {
		if found && vip.State == "deleting" {
			fail("conflict", "Finish removing this address before reusing its name", D{"recovery": "finish_cleanup"})
		}
		holders, seen := []int{}, map[int]bool{}
		for _, name := range arr(a["machines"]) {
			holder := e.Machine(t, name)
			e.refusePrivateEntry(holder)
			id := integer(holder["vmid"])
			if seen[id] {
				fail("invalid", "A machine is listed twice", D{"recovery": "revise_request"})
			}
			seen[id] = true
			holders = append(holders, id)
		}
		sort.Ints(holders)
		if !found {
			used := map[string]bool{}
			for _, v := range vips {
				used[v.Address] = true
			}
			for _, host := range vipHosts {
				if address := fmt.Sprintf("10.200.%d.%d", n, host); !used[address] {
					vip = vipRecord{ID: randomID()[:16], TenantN: n, Name: str(a["name"]), Address: address}
					if e.Op != nil {
						vip.OperationID = str(e.Op["id"])
					}
					break
				}
			}
			if vip.Address == "" {
				fail("conflict", fmt.Sprintf("A tenant keeps at most %d virtual addresses", len(vipHosts)), D{"recovery": "revise_request"})
			}
		}
		vip.VMIDs, vip.State = holders, "ready"
	} else {
		if !found {
			fail("not_found", "Virtual address not found")
		}
		// A public port or domain at the address would point nowhere (issue #146).
		for _, p := range e.ports(n) {
			if p.VIP == vip.ID {
				fail("conflict", fmt.Sprintf("Public port %d targets this address; close it with port_close first", p.PublicPort), D{"recovery": "resolve_prerequisite"})
			}
		}
		for _, d := range e.domains(n) {
			if d.VIP == vip.ID {
				fail("conflict", d.Name+" targets this address; remove it with domain_remove first", D{"recovery": "resolve_prerequisite"})
			}
		}
		vip.State = "deleted"
	}
	if dry {
		vip.State = "planned"
		if tool == "vip_remove" {
			vip.State = "deleted"
		}
		return D{"vip": e.PublicGrant("vips", without(vip.D(), "id", "tenant_n", "operation_id"), n), "dry_run": true, "quota_after": e.Quota(t, "")}
	}
	if tool == "vip_add" {
		e.Put("vips", vip.ID, n, vip)
		e.Reconcile()
	} else {
		// Holders drop the address before the record goes, so a failed
		// reconcile leaves it visible and retryable.
		vip.State = "deleting"
		e.Put("vips", vip.ID, n, vip)
		e.Reconcile()
		e.S.Remove("vips", vip.ID)
		vip.State = "deleted"
	}
	return D{"vip": e.PublicGrant("vips", vip.D(), n), "dry_run": false, "quota_after": e.Quota(t, "")}
}

func nextNIC(nics []D) int {
	for i := 1; i < 8; i++ {
		if find(nics, func(n D) bool { return integer(n["index"]) == i }) == nil {
			return i
		}
	}
	return 0
}

// reconcileKey is the store key of a site's sent state: the home site keeps
// the key it always had, another site adds its name (#1118).
func (p *Platform) reconcileKey(s site) string {
	if s.Name == p.home().Name {
		return "sent"
	}
	return "sent:" + s.Name
}

func (e *Execution) Reconcile() D {
	state := e.withoutPrivateMachines(e.S.Desired())
	// Left out when empty: node-agent reads a missing list as none, and
	// a lab with no private site sends what it sent before.
	if peers := e.sitePeers(); len(peers) > 0 {
		state["site_peers"] = peers
	}
	state["ports"] = e.labPorts(dicts(state["ports"]))
	domains := e.labDomains(withFrozenDomains(dicts(state["domains"]), e.S.Objects("domains"), frozenRows(e.S)))
	for _, d := range domains {
		if d["state"] == "configuring" {
			d["state"] = "ready"
		}
	}
	state["domains"] = domains
	state["certificates"] = append(e.CertificateBundles(domains), e.grantBundles(domains)...)
	// The control plane asks a delegated route's target before the gateway
	// obtains a certificate (delegated.go), so its guest firewall admits it.
	for _, g := range e.grants() {
		if g.Kind == "delegated" {
			for _, d := range domains {
				if d["grant"] == g.ID {
					d["delegated"] = true
				}
			}
		}
	}
	// Special domain grants route their names at the gateway (PLAN 6.10).
	if grants := e.S.Objects("domain_grants"); len(grants) > 0 {
		state["domain_grants"] = grants
	}
	// Delegated names agreed to, which the gateway answers itself.
	var agreed []any
	for _, n := range rowsOf[delegatedName](e.S, "delegated_names") {
		if t := e.S.TenantN(n.TenantN); !n.Pending && t != nil && t["status"] == "active" {
			agreed = append(agreed, D{"id": n.ID, "grant": n.Grant})
		}
	}
	if len(agreed) > 0 {
		state["delegated_names"] = agreed
	}
	machines := []D{}
	for _, m := range dicts(state["machines"]) {
		machines = append(machines, without(m, "ssh_keys", "runcmd", "user_data"))
	}
	state["machines"] = machines
	// Every node reconciles: SDN and guest firewalls are cluster-wide, while
	// rate limits and connection tracking live on each node. The first
	// node goes first; it holds the infra gateway and creates new VNets.
	if e.P.home().Fetch {
		// The fetch network and its container's firewall (PLAN 7.8).
		state["fetch"] = true
	}
	sites := []site{}
	// The lab sites, then each active private site with its owner's rows
	// (#1123). A private site that fails is logged and left for the next
	// pass: its owner's computer may be off, and the lab must not wait for it.
	// A private site whose agent is not polling is skipped, not waited for:
	// the pass holds the writer (#1170 follow-up).
	for _, st := range append(e.P.Sites(), e.P.privateSites(siteActive)...) {
		if len(st.Nodes) == 0 {
			continue
		}
		if st.Kind == siteKindPrivate && (e.P.Hub == nil || !e.P.Hub.Live(st.first().Name, time.Now())) {
			continue
		}
		sites = append(sites, st)
	}
	// One snapshot of the sites for the whole pass, so a site that changes
	// meanwhile is neither half sent nor sent as a follower only.
	nodes := []nodeRef{}
	for _, st := range sites {
		nodes = append(nodes, st.refs()...)
	}
	home := e.P.home().Name
	// Each site gets its own state (#1119): a lab site the lab state, a
	// private site its owner's rows only. The node stores the state with its
	// revision and replays its own part at boot (#603); inventory reports it
	// back. Recorded before sending: a node whose reconcile fails keeps an
	// older revision and shows as lagging.
	requests := map[string]D{}
	siteRequest := func(st site) {
		request := D{"op": "reconcile", "state": without(e.siteState(state, st), "certificates", "domain_grants", "delegated_names")}
		request["revision"] = digest(string(encoded(request["state"])))
		requests[st.Name] = request
		for _, n := range st.refs() {
			e.P.desired.Store(n.Name, str(request["revision"]))
		}
	}
	for _, st := range sites {
		// A private site's state holds the exit node's hub key, which the
		// home site's reply may change: built after it (below).
		if st.Kind != siteKindPrivate {
			siteRequest(st)
		}
	}
	// Each site keeps its own sent state, and its first node applies SDN
	// there (#1118). A site whose first node fails gets nothing more this
	// pass; the other sites still get their followers. The gateway, the jump
	// host and IPv6 follow the home site's first node, so they wait for it.
	// Only the home site's failure is raised, at the end (#1140): another
	// site's first node down is reported under unreachable_sites, with its
	// nodes under unreachable_nodes, as a follower down is (PLAN 8.3).
	var result D
	var homeFailure any
	var downSites []site
	firsts, sentTo := D{}, map[string]bool{}
	var private []site
	for _, st := range sites {
		if st.Kind == siteKindPrivate {
			private = append(private, st)
			continue
		}
		// The database that sent this state, so a site with no tenant can later
		// tell its own nodes from nodes another database configured (#569).
		// Recorded before sending, beside the last revision the first node
		// acknowledged: a lost reply leaves the node at the new revision, a
		// failed send leaves it at the previous one, and both stay accepted
		// (#806). previous holds until a reply acknowledges a revision.
		key := e.P.reconcileKey(st)
		request, revision := requests[st.Name], str(requests[st.Name]["revision"])
		sent := obj(e.S.SiteGet("reconcile", key))
		if str(sent["revision"]) != revision {
			previous, pending := sent["previous"]
			if !pending {
				previous = sent["revision"]
			}
			e.S.SitePut("reconcile", key, D{"revision": revision, "previous": previous})
		}
		var reply any
		if failure := attempt(func() { reply = e.Call(request, st.first().Target) }); failure != nil {
			if st.Name == home || !siteDown(failure) {
				if homeFailure == nil {
					homeFailure = failure
				}
				continue
			}
			slog.Warn("site_reconcile_failed", "site", st.Name, "node", st.first().Name, "error", describe(failure))
			downSites = append(downSites, st)
			continue
		}
		if _, pending := obj(e.S.SiteGet("reconcile", key))["previous"]; pending {
			e.S.SitePut("reconcile", key, D{"revision": revision})
		}
		firsts[st.first().Name] = reply
		sentTo[st.Name] = true
		if st.Name == home {
			result = D{"node": reply}
			// Before the private sites, which come after the lab ones,
			// so a new hub key reaches them in this same pass.
			e.recordSiteHub(reply)
		}
	}
	// The private sites after the lab's first nodes, off the pass: an
	// owner's host that answers slowly or never must not hold the lab.
	for _, st := range private {
		siteRequest(st)
	}
	privateDone := e.reconcilePrivateSites(private, requests)
	// A private site that answers at once is done within the pass, on
	// every way out of it; a slow one finishes in the background.
	defer func() {
		select {
		case <-privateDone:
		case <-time.After(privateSiteGrace):
			slog.Info("private_site_reconcile_continues", "sites", len(private))
		}
	}()
	homeOK := result != nil
	if !homeOK {
		if homeFailure == nil {
			fail("backend_unavailable", "The home site has no node to reconcile", D{"recovery": "retry_infrastructure"})
		}
		result = D{}
	}
	var gatewayDone sync.WaitGroup
	var buildFailure any
	var jump any
	if homeOK {
		e.homeFollowUps(state, &gatewayDone, &buildFailure, &jump, result)
	}
	// Followers only of the sites whose first node took this state.
	var rest []nodeRef
	restRequest := []D{}
	for _, st := range sites {
		if sentTo[st.Name] {
			for _, n := range st.refs()[1:] {
				rest = append(rest, n)
				restRequest = append(restRequest, requests[st.Name])
			}
		}
	}
	if len(nodes) > 1 {
		// The other nodes reconcile at once and catch up on the next pass: one
		// node down for an upgrade (PLAN 8.3) must not stop every change.
		results, failures := make([]any, len(rest)), make([]any, len(rest))
		var wg sync.WaitGroup
		for i, n := range rest {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Not first: the site's first node already applied this pass's SDN.
				failures[i] = attempt(func() { results[i] = e.Call(merge(restRequest[i], D{"first": false}), n.Target) })
			}()
		}
		wg.Wait()
		each, unreachable := firsts, []any{}
		for i, n := range rest {
			if f := failures[i]; f != nil {
				if _, ok := f.(Failure); !ok {
					panic(f)
				}
				unreachable = append(unreachable, n.Name)
				continue
			}
			each[n.Name] = results[i]
		}
		result["nodes"] = each
		if len(unreachable) > 0 {
			result["unreachable_nodes"] = unreachable
		}
	}
	if len(downSites) > 0 {
		names, unreachable := []any{}, arr(result["unreachable_nodes"])
		for _, st := range downSites {
			names = append(names, st.Name)
			for _, n := range st.refs() {
				unreachable = append(unreachable, n.Name)
			}
		}
		result["unreachable_sites"], result["unreachable_nodes"] = names, unreachable
	}
	gatewayDone.Wait()
	if homeFailure != nil {
		panic(homeFailure)
	}
	if buildFailure != nil {
		panic(buildFailure)
	}
	if jump != nil {
		result["jump"] = jump
	}
	return result
}

// siteDown reports whether a first node's failure is the node's own (a
// refusal or an error from the call), not a fault in carrel, which is
// raised as before.
func siteDown(failure any) bool {
	switch f := failure.(type) {
	case Failure:
		return true
	case runtime.Error:
		return false
	case error:
		return f != nil
	}
	return false
}

// homeFollowUps runs what follows the home site's first node: its IPv6
// record, the gateway (after the first node, whose guest firewalls admit
// it) and the jump host, beside the other nodes.
func (e *Execution) homeFollowUps(state D, gatewayDone *sync.WaitGroup, buildFailure, jump *any, result D) {
	e.recordIPv6(result["node"])
	// The gateway goes after the first node, whose guest firewalls admit it,
	// and together with the other nodes.
	// The build reads the store, so it stays under the writer. A build failure
	// (an expired or missing pair) panics only after the other nodes and the
	// jump host have their state, as before. The send runs off the lock
	// (#800): Reconcile does not report delivery failures; the maintenance
	// pass retries them.
	var g gatewaySync
	*buildFailure = attempt(func() { g = e.BuildGatewaySync(state) })
	if *buildFailure == nil {
		e.P.gateway.Submit(g)
	}
	if e.jumpEnabled() && !e.deferJump {
		// Store reads stay on this goroutine; only the request runs beside.
		// jumpMu is taken before the read and released after the send, so an
		// older map cannot follow a newer one (syncJumpNow).
		keys, certs, gen := e.lockJumpState()
		gatewayDone.Add(1)
		go func() {
			defer gatewayDone.Done()
			defer e.P.jumpMu.Unlock()
			*jump = e.syncJumpResending(keys, certs, gen)
		}()
	}
}

// RefreshStorage asks each node about the machines it holds and adds a
// tenant's samples across the nodes of one site, one row per tenant and site
// (#1048). The home site keeps the tenant number as its row key; another
// site's row is "<tenant>:<site>".
func (e *Execution) RefreshStorage() {
	_ = attempt(func() {
		type key struct {
			tenant int
			site   string
		}
		samples := map[key]D{}
		add := func(old, sample D) D {
			if len(old) == 0 {
				return clone(sample)
			}
			out := clone(sample)
			for _, k := range []string{"retained_snapshot_bytes", "unique_total_bytes"} {
				out[k] = num(old[k]) + num(sample[k])
			}
			out["available"] = boolean(old["available"]) && boolean(sample["available"])
			return out
		}
		for _, n := range e.P.Nodes() {
			name := e.P.siteOfNode(n.Name).Name
			// lookupNode, not nodeOf: a machine on a private site's node is no
			// lab node's, and must not stop the pass for every other node.
			machines := filter(e.S.Objects("machines"), func(m D) bool {
				at, ok := e.P.lookupNode(m)
				return ok && at.Name == n.Name
			})
			if e.P.storedKind(n.Target) == siteKindPrivate {
				machines = usageMachines(machines)
			}
			for _, sample := range dicts(e.Call(D{"op": "storage_usage", "machines": machines}, n.Target)) {
				k := key{integer(sample["tenant_n"]), name}
				samples[k] = add(samples[k], sample)
			}
		}
		// Dated by this clock, not a node's: the snapshot quota trusts a
		// sample by its age (heldSample).
		at := now()
		for k, sample := range samples {
			sample["sampled_at"] = at
			sample["site"] = k.site
			e.Put("storage_usage", e.P.storageKey(k.tenant, k.site), k.tenant, sample)
		}
	})
}

// usageFields are the machine fields a private node gets with storage_usage
// (#1121): enough to find and name its disks, nothing its owner should not see.
var usageFields = []string{"vmid", "tenant_n", "host", "name", "kind", "ip", "mac"}

// usageMachines keeps only usageFields of each machine.
func usageMachines(machines []D) []D {
	out := []D{}
	for _, m := range machines {
		r := D{}
		for _, k := range usageFields {
			if v, ok := m[k]; ok {
				r[k] = v
			}
		}
		out = append(out, r)
	}
	return out
}
