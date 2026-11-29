package carrel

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

// siteOf is the site of a machine record, through its node.
func (p *Platform) siteOf(m D) site { return p.siteOfNode(str(m["node"])) }

// siteOfNode is the site a node belongs to; a node no site lists belongs to
// the first, as every node did before sites had names.
func (p *Platform) siteOfNode(node string) site {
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

// refs is the site's nodes as node references.
func (s site) refs() []nodeRef {
	out := []nodeRef{}
	for _, n := range s.Nodes {
		out = append(out, nodeRef{n.Name, n.Target})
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
