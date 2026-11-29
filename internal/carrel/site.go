package carrel

import "fmt"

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
}

// Sites lists the sites the control plane manages: the config's sites, or
// the one its flat keys describe.
func (p *Platform) Sites() []site {
	c := p.Config
	if len(c.Sites) == 0 {
		return []site{{Name: or(c.Site, unnamedSite), PublicAddress: c.PublicAddress, Nodes: c.Nodes,
			Fetch: c.Fetch, NoGateway: c.NoGateway, ServiceHosts: c.ServiceHosts, IPv6Prefix: c.IPv6Prefix}}
	}
	out := []site{}
	for _, s := range c.Sites {
		out = append(out, site(s))
	}
	return out
}

// home is the first site: what serves a request that does not name a site
// yet, until placement takes one (#1038).
func (p *Platform) home() site { return p.Sites()[0] }

// siteOf is the site a node belongs to; a node no site lists belongs to the
// first, as every node did before sites had names.
func (p *Platform) siteOf(node string) site {
	for _, s := range p.Sites() {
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
	return nodeRef{s.Nodes[0].Name, s.Nodes[0].Target}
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

// siteNamed is the site with this name; an empty or unknown name is the
// first site, as every record from before sites had names.
func (p *Platform) siteNamed(name string) site {
	for _, s := range p.Sites() {
		if s.Name == name {
			return s
		}
	}
	return p.home()
}

// objectSite is the site a plugin record belongs to: its machine's while
// the machine is here, else the site recorded with it (#1037).
func (e *Execution) objectSite(o pluginObject) site {
	if m := e.S.Get("machines", str(o.VMID)); m != nil {
		return e.P.siteOf(str(m["node"]))
	}
	return e.P.siteNamed(o.Site)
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
