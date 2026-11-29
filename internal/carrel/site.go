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

// Sites lists the sites the control plane manages.
func (p *Platform) Sites() []site { return []site{p.home()} }

// home is the control plane's only site until a second one joins.
func (p *Platform) home() site {
	c := p.Config
	return site{Name: or(c.Site, unnamedSite), PublicAddress: c.PublicAddress, Nodes: c.Nodes,
		Fetch: c.Fetch, NoGateway: c.NoGateway, ServiceHosts: c.ServiceHosts, IPv6Prefix: c.IPv6Prefix}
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
