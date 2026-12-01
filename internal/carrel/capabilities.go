package carrel

import "fmt"

// A feature is a group of tools a site may lack (PLAN 8.5). check names why
// this site lacks it, or returns "" when it has it. Every site has the core.
type feature struct {
	name  string
	tools []string
	check func(p *Platform, s site) string
	// onMachine is a feature used on the site of the machine a call names:
	// the tool's handler checks that site (requireAt), and the gate before
	// it only needs some site to have the feature.
	onMachine bool
}

// features are decided from the configuration and the plugins the nodes
// last reported, so catalog_get and the gate never call a node.
var features = []feature{
	// Guest storage is a ZFS pool or an LVM thin pool (node-agent.py), and
	// both take snapshots, so every site has it.
	{"snapshot", []string{"snapshot_create", "snapshot_list", "snapshot_delete", "snapshot_rollback"}, func(*Platform, site) string { return "" }, true},
	// Freezing runs in the freeze plugin (#720): its Probe says why a node
	// cannot, such as no backup storage or a token that lacks a privilege.
	{"machine_freeze", []string{"machine_freeze", "machine_thaw"}, func(p *Platform, s site) string { return p.freezeProblem(s) }, true},
	// node_undrain stays open: it undoes a drain made when there were more nodes.
	{"machine_migrate", []string{"machine_migrate", "node_drain"}, func(p *Platform, s site) string {
		if len(s.Nodes) < 2 {
			return "The site has one node, so there is nowhere to move a machine"
		}
		return ""
	}, true},
	{"image_import", []string{"image_import", "iso_import"}, func(p *Platform, s site) string {
		if !s.Fetch {
			return "The site has no image fetcher (fetch)"
		}
		return ""
	}, false},
	// Every published name is served by the HTTPS gateway, a name in an
	// added zone too. Listing and removing stay open.
	{"domains", []string{"domain_add", "domain_request", "domain_transfer", "domain_proxy", "zone_add"}, func(p *Platform, s site) string {
		if s.NoGateway {
			return "The site has no HTTPS gateway (no_gateway), so it cannot serve a name"
		}
		return ""
	}, false},
	// No tool is closed by this one: a name in a zone an admin added
	// (zone_add) needs no site zone, and a name that does fails where it
	// is refused where it is planned (requireSiteNames).
	{"site_names", []string{}, func(p *Platform, s site) string {
		if p.Config.dnsOff() {
			return noDNSProvider
		}
		return ""
	}, false},
	{"services", []string{"service_deploy"}, func(p *Platform, s site) string {
		if len(s.ServiceHosts) == 0 {
			return "The site has no service host (service_hosts)"
		}
		return ""
	}, false},
}

// reason is why site s lacks f, or "". A private site has none of these
// yet (PLAN 8.4, #1098): each needs a node plugin, a gateway or a fetcher
// that only the lab runs, and its host is its owner's.
func (f feature) reason(p *Platform, s site) string {
	if s.Kind == siteKindPrivate {
		return "A private site does not offer this"
	}
	return f.check(p, s)
}

// noDNSProvider is why a site cannot publish names under its own domain.
const noDNSProvider = "The site has no DNS provider (cloudflare_zone, cloudflare_token), so it cannot publish a name under its own domain"

// sites is what catalog_get shows: each site and, for every feature, whether
// it has it and why not.
func (p *Platform) sites() []D {
	list := []D{}
	for _, s := range p.Sites() {
		out := D{}
		for _, f := range features {
			if reason := f.reason(p, s); reason != "" {
				out[f.name] = D{"available": false, "reason": reason, "tools": f.tools}
			} else {
				out[f.name] = D{"available": true, "tools": f.tools}
			}
		}
		list = append(list, D{"name": s.Name, "features": out, "plugins": p.pluginCatalog(s)})
	}
	return list
}

// siteChoices are the features a site lacks because its operator chose so,
// not because something broke: a refusal for one is the member's to act on
// and stays out of the alerts (failureLevel).
var siteChoices = map[string]bool{"domains": true, "site_names": true}

// requireFeature fails a tool whose feature the site lacks, naming the
// sites that have it.
func (p *Platform) requireFeature(tool string, at ...site) {
	for _, f := range features {
		for _, t := range f.tools {
			if t == tool {
				p.require(f, at...)
			}
		}
	}
}

// requireNamed is requireFeature for what no tool name decides: a request
// that reaches the feature through another tool or an HTTP endpoint.
func (p *Platform) requireNamed(name string, at ...site) {
	for _, f := range features {
		if f.name == name {
			p.require(f, at...)
		}
	}
}

// requireAt fails when site s lacks the named feature: the check a
// handler makes once it knows the machine's site.
func (p *Platform) requireAt(name string, s site) { p.requireNamed(name, s) }

// require checks f on the site given; with none, on the home site, or for a
// feature used on a machine's site, on any site, since the handler checks
// the machine's own.
func (p *Platform) require(f feature, at ...site) {
	s := p.home()
	if len(at) > 0 {
		s = at[0]
	} else if f.onMachine {
		for _, each := range p.Sites() {
			if f.reason(p, each) == "" {
				return
			}
		}
	}
	reason := f.reason(p, s)
	if reason == "" {
		return
	}
	have := []string{}
	for _, s := range p.sites() {
		if obj(obj(s["features"])[f.name])["available"] == true {
			have = append(have, str(s["name"]))
		}
	}
	fail("unsupported", fmt.Sprintf("This site does not support %s: %s", f.name, reason),
		D{"feature": f.name, "site": s.Name, "sites_with_feature": have, "recovery": "revise_request"})
}

// GatewayConflict names what a site configured with no gateway still holds
// that only a gateway serves. The service does not start with it: a name
// nobody serves would stay listed as published (#991). Grants and the names
// a delegated grant agreed to are not counted: no tool removes them, nothing
// serves or publishes them with no gateway, and they lapse with their grant.
func GatewayConflict(s *Store, c Config) string {
	if !c.NoGateway {
		return ""
	}
	if n := len(s.Objects("domains")); n > 0 {
		return fmt.Sprintf("no_gateway is set and %d published names remain; remove them with domain_remove first, or unset no_gateway", n)
	}
	return ""
}
