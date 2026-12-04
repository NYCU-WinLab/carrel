package carrel

import (
	"fmt"
	"strings"
)

// unnamedSite names a site whose config has no site key: the name every
// site had before sites were named, and B09's name (#828, #1035).
const unnamedSite = "b09"

// site is one Proxmox cluster the control plane manages (PLAN 2, 8.4): its
// nodes, its public address and what it has. The flat config describes
// the only one until a config lists several (#1036).
type site struct {
	Name          string
	PublicAddress string
	Nodes         []NodeConfig
	Fetch         bool
	NoGateway     bool
	ServiceHosts  []ServiceHostConfig
	IPv6Prefix    string
	// Kind, Owner, ID and State are set for a site kept in the store
	// (#1088): its kind ("lab" or "private"), its owner tenant, its serial
	// id and its state. A config site leaves them empty.
	Kind   string
	Owner  int
	ID     int
	State  string
	Prefix string
}

// Sites lists the lab sites the control plane manages: the config's sites,
// or the one its flat keys describe, then the active stored lab sites
// (#1088). A config site comes first, so the first site stays the home site.
// A private site is never listed: everything that walks Sites (reconcile,
// plugins, backups, quota, agent routes) is lab-wide (PLAN 8.4).
func (p *Platform) Sites() []site {
	out := p.configSites()
	for _, s := range p.storedSites() {
		if s.Kind == siteKindLab && s.State == siteActive {
			out = append(out, s)
		}
	}
	return out
}

// configSites are the sites of config.json.
func (p *Platform) configSites() []site {
	c := p.Config
	out := []site{}
	if len(c.Sites) == 0 {
		out = append(out, site{Name: or(c.Site, unnamedSite), PublicAddress: c.PublicAddress, Nodes: c.Nodes,
			Fetch: c.Fetch, NoGateway: c.NoGateway, ServiceHosts: c.ServiceHosts, IPv6Prefix: c.IPv6Prefix})
	}
	for _, s := range c.Sites {
		out = append(out, site{Name: s.Name, PublicAddress: s.PublicAddress, Nodes: s.Nodes, Fetch: s.Fetch,
			NoGateway: s.NoGateway, ServiceHosts: s.ServiceHosts, IPv6Prefix: s.IPv6Prefix})
	}
	return out
}

// home is the first site: what serves a request that does not name a site
// yet, until placement takes one (#1038).
func (p *Platform) home() site { return p.Sites()[0] }

// siteOf is the site of a machine record, through its node.
func (p *Platform) siteOf(m D) site { return p.siteOfNode(str(m["node"])) }

// siteOfNode is the site a node belongs to. A private site's node belongs
// to its site in every state, so its machines never count on the lab
// (#1098). Any other node no site lists belongs to the first, as every node
// did before sites had names.
func (p *Platform) siteOfNode(node string) site {
	for _, s := range p.Sites() {
		if s.has(node) {
			return s
		}
	}
	for _, s := range p.privateSites(sitePending, siteActive, siteRevoked) {
		if s.has(node) {
			return s
		}
	}
	return p.home()
}

// nodeConfigs is every node of every site.
func (p *Platform) nodeConfigs() []NodeConfig {
	out := []NodeConfig{}
	for _, s := range p.Sites() {
		out = append(out, s.Nodes...)
	}
	return out
}

// first is the node that serves what belongs to the whole site: image
// files, the fetcher and the desired state's revision.
func (s site) first() nodeRef {
	return nodeRef{Name: s.Nodes[0].Name, Target: s.Nodes[0].Target, Private: s.Kind == siteKindPrivate}
}

// refs is the site's nodes as node references.
func (s site) refs() []nodeRef {
	out := []nodeRef{}
	for _, n := range s.Nodes {
		out = append(out, nodeRef{Name: n.Name, Target: n.Target, Private: s.Kind == siteKindPrivate})
	}
	return out
}

// has is whether a node is one of the site's.
func (s site) has(node string) bool {
	for _, n := range s.Nodes {
		if n.Name == node {
			return true
		}
	}
	return false
}

// privateNamed is whether name is a private site. Every other name, listed
// or not, is a lab site.
func (p *Platform) privateNamed(name string) bool {
	for _, s := range p.privateSites(sitePending, siteActive, siteRevoked) {
		if s.Name == name {
			return true
		}
	}
	return false
}

// privateOwnedBy is whether name is a private site of tenant n, in any state.
func (p *Platform) privateOwnedBy(name string, n int) bool {
	for _, s := range p.privateSites(sitePending, siteActive, siteRevoked) {
		if s.Name == name && s.Owner == n {
			return true
		}
	}
	return false
}

// sameQuotaSite is whether two site names are charged to one per-site quota
// (#1406): the lab sites share one per tenant, a private site counts only on
// itself. private says whether a name is a private site.
func sameQuotaSite(private func(string) bool, a, b string) bool {
	if a == b {
		return true
	}
	return !private(a) && !private(b)
}

// siteNamed is the site with this name, and whether there is one.
func (p *Platform) siteNamed(name string) (site, bool) {
	for _, s := range p.Sites() {
		if s.Name == name {
			return s, true
		}
	}
	return site{}, false
}

// objectSite is the site a plugin record belongs to: its machine's while
// the machine is here, else the site recorded with it (#1037).
func (e *Execution) objectSite(o pluginObject) site {
	if m := e.S.Get("machines", str(o.VMID)); m != nil {
		return e.P.siteOf(m)
	}
	// An empty or unknown name is the first site, as every record from before
	// sites had names.
	if s, ok := e.P.siteNamed(o.Site); ok {
		return s
	}
	return e.P.home()
}

// storageKey is the row key of a tenant's storage sample on a site: the
// tenant number on the home site, as before sites had names, and
// "<tenant>:<site>" on another (#1048).
func (p *Platform) storageKey(tenant int, site string) string {
	if site == "" || site == p.home().Name {
		return fmt.Sprint(tenant)
	}
	return fmt.Sprintf("%d:%s", tenant, site)
}

// HomeSite is the name of the config's first site.
func (c Config) HomeSite() string { return (&Platform{Config: c}).home().Name }

// recordSite is the site a plugin record belongs to: a record from before it
// had a site reads as home (#1037).
func recordSite(o pluginObject, home string) string { return or(o.Site, home) }

// usableSites are the sites tenant t may place machines on: every lab site
// its access rule admits (siteOpenTo, #1409), and the tenant's own active
// private site (PLAN 8.4, #1098). A private site's owner is a personal
// tenant, so a group tenant never has one. A call with no tenant
// (capacity_get) sees the open lab sites only.
func (e *Execution) usableSites(t D) []site {
	out := []site{}
	for _, s := range e.P.Sites() {
		if t == nil {
			if e.siteAccessOf(s.Name).Mode == siteOpen {
				out = append(out, s)
			}
		} else if e.siteOpenTo(s.Name, t) {
			out = append(out, s)
		}
	}
	if t == nil {
		return out
	}
	for _, s := range e.P.privateSites(siteActive) {
		if s.Owner == integer(t["n"]) {
			out = append(out, s)
		}
	}
	return out
}

// refusePrivateEntry fails a call that would publish a machine of a private
// site: a port, a name, a virtual or public address or another tenant's
// peer. The lab's public address must not lead to a host its owner
// controls, and a private site's own entry is #1102.
func (e *Execution) refusePrivateEntry(m D) {
	if m != nil && str(m["node"]) != "" && e.P.siteOf(m).Kind == siteKindPrivate {
		fail("invalid", "A machine on a private site cannot be published yet", D{"machine": m["name"], "site": e.P.siteOf(m).Name, "recovery": "revise_request"})
	}
}

// siteFor is the site a call that places machines uses (PLAN 8.4): the one
// it names, or the only one the tenant can use. Naming none while the
// tenant can use 2 or more is refused with the list. An operation keeps the
// site it chose, so a retry places on the same one; the arguments stay as
// sent, so an idempotency key still matches them.
func (e *Execution) siteFor(t, a D) site {
	usable := e.usableSites(t)
	if e.Op != nil && e.Op["site"] != nil {
		// A private site is found among the tenant's own sites only; a lab
		// site the configuration dropped is refused as before.
		for _, s := range usable {
			if s.Kind == siteKindPrivate && s.Name == str(e.Op["site"]) {
				return s
			}
		}
		return e.P.savedSite(str(e.Op["site"]))
	}
	names := []string{}
	for _, s := range usable {
		names = append(names, s.Name)
	}
	var chosen site
	switch name := str(a["site"]); {
	case name != "":
		i := slicesIndex(names, name)
		if i < 0 {
			fail("invalid", "Unknown site "+name+"; this tenant can use "+strings.Join(names, ", "), D{"sites": names, "recovery": "revise_request"})
		}
		chosen = usable[i]
	case len(usable) == 1:
		chosen = usable[0]
	default:
		fail("invalid", "Name a site with site: this tenant can use "+strings.Join(names, ", "), D{"sites": names, "recovery": "revise_request"})
	}
	if e.Op != nil {
		e.Op["site"] = chosen.Name
	}
	return chosen
}

// recordSite saves the site an operation acts on, before its backend call, so
// a failure names it (#1302). Placement that chose a site keeps its choice.
func (e *Execution) recordSite(at site) {
	if e.Op != nil && e.Op["site"] == nil {
		e.Op["site"] = at.Name
	}
}

func slicesIndex(list []string, v string) int {
	for i, x := range list {
		if x == v {
			return i
		}
	}
	return -1
}

// frozenSite is the site a frozen machine thaws on: the site it froze on,
// or, for a row from before rows named it, the site of its last node. A node
// no site lists is refused, as a gone site is: with two or more sites a guess
// could act on the wrong site's storage. A row with neither site nor node
// falls back to the only site, and only when exactly one is configured.
func (p *Platform) frozenSite(f D) site {
	if name := str(f["site"]); name != "" {
		return p.savedSite(name)
	}
	if node := str(f["node"]); node != "" {
		for _, s := range p.Sites() {
			if s.has(node) {
				return s
			}
		}
		fail("conflict", "Node "+node+" is no longer configured", D{"node": node})
	}
	if sites := p.Sites(); len(sites) == 1 {
		return sites[0]
	}
	fail("conflict", "The frozen record names neither a site nor a node", D{})
	return site{}
}

// savedSite is the site a record names. A name the configuration no longer
// lists is refused: placing the record on another site would move it to
// another cluster.
func (p *Platform) savedSite(name string) site {
	if s, ok := p.siteNamed(name); ok {
		return s
	}
	fail("conflict", "Site "+name+" is no longer configured", D{"site": name})
	return site{}
}

// namedSite is the site of the node node_drain acts on; none for any other
// tool, whose handler checks the site it acts on (a migrate's node is its
// target, not where the machine is).
func (e *Execution) namedSite(tool string, a D) []site {
	if name := str(a["node"]); name != "" && tool == "node_drain" {
		for _, s := range e.P.Sites() {
			if s.has(name) {
				return []site{s}
			}
		}
	}
	return nil
}
